// SPDX-License-Identifier: GPL-2.0-or-later
/**
 * bgp_updgrp_packet.c: BGP update group packet handling routines
 *
 * @copyright Copyright (C) 2014 Cumulus Networks, Inc.
 *
 * @author Avneesh Sachdev <avneesh@sproute.net>
 * @author Rajesh Varadarajan <rajesh@sproute.net>
 * @author Pradosh Mohapatra <pradosh@sproute.net>
 */

#include <zebra.h>

#include "prefix.h"
#include "frrevent.h"
#include "buffer.h"
#include "stream.h"
#include "command.h"
#include "sockunion.h"
#include "network.h"
#include "memory.h"
#include "filter.h"
#include "routemap.h"
#include "log.h"
#include "plist.h"
#include "linklist.h"
#include "workqueue.h"
#include "hash.h"
#include "queue.h"
#include "mpls.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_errors.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_advertise.h"
#include "bgpd/bgp_updgrp.h"
#include "bgpd/bgp_fanout.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_addpath.h"
#include "bgpd/bgp_trace.h"
#include "bgpd/bgp_ls_nlri.h"

/********************
 * PRIVATE FUNCTIONS
 ********************/

/********************
 * PUBLIC FUNCTIONS
 ********************/
struct bpacket *bpacket_alloc(void)
{
	struct bpacket *pkt;

	pkt = XCALLOC(MTYPE_BGP_PACKET, sizeof(struct bpacket));

	return pkt;
}

void bpacket_free(struct bpacket *pkt)
{
	int i;

	/* its own reference, and those that no peer took */
	stream_free_n(pkt->buffer, pkt->buffer_refs + 1);
	pkt->buffer = NULL;
	pkt->buffer_refs = 0;
	for (i = 0; i < BPACKET_MED_VARIANTS; i++) {
		stream_free(pkt->med_variant[i]);
		pkt->med_variant[i] = NULL;
	}
	XFREE(MTYPE_BGP_PACKET, pkt);
}

void bpacket_queue_init(struct bpacket_queue *q)
{
	TAILQ_INIT(&(q->pkts));
}

/*
 * bpacket_queue_add_packet
 *
 * Internal function of bpacket_queue - and adds a
 * packet entry to the end of the list.
 *
 * Users of bpacket_queue should use bpacket_queue_add instead.
 */
static void bpacket_queue_add_packet(struct bpacket_queue *q,
				     struct bpacket *pkt)
{
	struct bpacket *last_pkt;

	if (TAILQ_EMPTY(&(q->pkts)))
		TAILQ_INSERT_TAIL(&(q->pkts), pkt, pkt_train);
	else {
		last_pkt = bpacket_queue_last(q);
		TAILQ_INSERT_AFTER(&(q->pkts), last_pkt, pkt, pkt_train);
	}
	q->curr_count++;
	if (q->hwm_count < q->curr_count)
		q->hwm_count = q->curr_count;
}

/*
 * "bgp shared-update-buffer": the packets of a queue are kept back to back in
 * chunks, so that the I/O pthread can write the packets that it has for a
 * peer as one piece, see bgp_writev_streams(). Returns the stream to keep,
 * which is the one given when there is no chunk to be had.
 */
static struct stream *bpacket_queue_share(struct bpacket_queue *q, struct stream *s)
{
	struct update_subgroup *subgrp = container_of(q, struct update_subgroup, pkt_queue);
	struct stream *shared = NULL;

	if (subgrp->peer_count < BGP_SHARED_BUF_MIN_PEERS)
		return s;

	if (q->chunk)
		shared = stream_chunk_dup(q->chunk, s);

	if (!shared) {
		stream_chunk_free(q->chunk);
		q->chunk = stream_chunk_new(MAX(bm->shared_buf_size, stream_get_endp(s)));
		if (q->chunk) {
			bm->shared_buf_chunks++;
			shared = stream_chunk_dup(q->chunk, s);
		}
	}

	if (!shared) {
		bm->shared_buf_failed++;
		return s;
	}

	stream_free(s);

	return shared;
}

/*
 * Adds a packet to the bpacket_queue.
 *
 * The stream passed is consumed by this function. So, the caller should
 * not free or use the stream after
 * invoking this function.
 */
struct bpacket *bpacket_queue_add(struct bpacket_queue *q, struct stream *s,
				  struct bpacket_attr_vec_arr *vecarrp)
{
	struct bpacket *pkt;
	struct bpacket *last_pkt;

	if (s && bm->shared_buf_size)
		s = bpacket_queue_share(q, s);

	pkt = bpacket_alloc();
	if (TAILQ_EMPTY(&(q->pkts))) {
		pkt->ver = 1;
		pkt->buffer = s;
		if (vecarrp)
			memcpy(&pkt->arr, vecarrp,
			       sizeof(struct bpacket_attr_vec_arr));
		else
			bpacket_attr_vec_arr_reset(&pkt->arr);
		bpacket_queue_add_packet(q, pkt);
		return pkt;
	}

	/*
	 * Fill in the new information into the current sentinel and create a
	 * new sentinel.
	 */
	last_pkt = bpacket_queue_last(q);
	assert(last_pkt->buffer == NULL);
	last_pkt->buffer = s;
	if (vecarrp)
		memcpy(&last_pkt->arr, vecarrp,
		       sizeof(struct bpacket_attr_vec_arr));
	else
		bpacket_attr_vec_arr_reset(&last_pkt->arr);

	pkt->ver = last_pkt->ver;
	pkt->ver++;
	bpacket_queue_add_packet(q, pkt);

	return last_pkt;
}

struct bpacket *bpacket_queue_first(struct bpacket_queue *q)
{
	return (TAILQ_FIRST(&(q->pkts)));
}

struct bpacket *bpacket_queue_last(struct bpacket_queue *q)
{
	return TAILQ_LAST(&(q->pkts), pkt_queue);
}

struct bpacket *bpacket_queue_remove(struct bpacket_queue *q)
{
	struct bpacket *first;

	first = bpacket_queue_first(q);
	if (first) {
		TAILQ_REMOVE(&(q->pkts), first, pkt_train);
		q->curr_count--;
	}
	return first;
}

unsigned int bpacket_queue_length(struct bpacket_queue *q)
{
	return q->curr_count - 1;
}

unsigned int bpacket_queue_hwm_length(struct bpacket_queue *q)
{
	return q->hwm_count - 1;
}

bool bpacket_queue_is_full(struct bgp *bgp, struct bpacket_queue *q)
{
	if (q->curr_count >= bgp->default_subgroup_pkt_queue_max)
		return true;
	return false;
}

void bpacket_add_peer(struct bpacket *pkt, struct peer_af *paf)
{
	if (!pkt || !paf)
		return;

	LIST_INSERT_HEAD(&(pkt->peers), paf, pkt_train);
	paf->next_pkt_to_send = pkt;
}

/*
 * bpacket_queue_cleanup
 */
void bpacket_queue_cleanup(struct bpacket_queue *q)
{
	struct bpacket *pkt;

	while ((pkt = bpacket_queue_remove(q))) {
		bpacket_free(pkt);
	}

	stream_chunk_free(q->chunk);
	q->chunk = NULL;
}

/*
 * bpacket_queue_compact
 *
 * Delete packets that do not need to be transmitted to any peer from
 * the queue.
 *
 * @return the number of packets deleted.
 */
static int bpacket_queue_compact(struct bpacket_queue *q)
{
	int num_deleted;
	struct bpacket *pkt, *removed_pkt;

	num_deleted = 0;

	while (1) {
		pkt = bpacket_queue_first(q);
		if (!pkt)
			break;

		/*
		 * Don't delete the sentinel.
		 */
		if (!pkt->buffer)
			break;

		if (!LIST_EMPTY(&(pkt->peers)))
			break;

		removed_pkt = bpacket_queue_remove(q);
		assert(pkt == removed_pkt);
		bpacket_free(removed_pkt);

		num_deleted++;
	}

	return num_deleted;
}

void bpacket_queue_advance_peer(struct peer_af *paf)
{
	struct bpacket *pkt;
	struct bpacket *old_pkt;

	old_pkt = paf->next_pkt_to_send;
	if (old_pkt->buffer == NULL)
		/* Already at end of list */
		return;

	LIST_REMOVE(paf, pkt_train);
	pkt = TAILQ_NEXT(old_pkt, pkt_train);
	bpacket_add_peer(pkt, paf);

	if (!bpacket_queue_compact(PAF_PKTQ(paf)))
		return;

	/*
	 * Deleted one or more packets. Peers that were waiting for room in
	 * the queue may be able to build packets again.
	 */
	subgroup_packet_queue_shrunk(paf->subgroup);

	/*
	 * Check if we can now merge this peer's subgroup into another
	 * subgroup.
	 */
	update_subgroup_check_merge(paf->subgroup, "advanced peer in queue");
}

/*
 * As bpacket_queue_advance_peer() for a peer that takes many packets in a row:
 * the peer has taken its next packet, and it stays on the list of the packet
 * that it was on. Each move from the list of a packet to the list of the next
 * one writes to the peers next to it on both lists, which are not in the cache
 * of the CPU. bpacket_queue_advance_peer_done() is to be called before anything
 * else looks at the queue.
 */
void bpacket_queue_advance_peer_lazy(struct peer_af *paf)
{
	struct bpacket *old_pkt = paf->next_pkt_to_send;

	if (old_pkt->buffer == NULL)
		/* Already at end of list */
		return;

	paf->next_pkt_to_send = TAILQ_NEXT(old_pkt, pkt_train);
}

/*
 * The peer goes on the list of the packet that it is at, after
 * bpacket_queue_advance_peer_lazy(); the packets that it was the last to take
 * are deleted.
 */
void bpacket_queue_advance_peer_done(struct peer_af *paf)
{
	LIST_REMOVE(paf, pkt_train);
	bpacket_add_peer(paf->next_pkt_to_send, paf);

	if (!bpacket_queue_compact(PAF_PKTQ(paf)))
		return;

	subgroup_packet_queue_shrunk(paf->subgroup);
	update_subgroup_check_merge(paf->subgroup, "advanced peer in queue");
}

/*
 * subgroup_packet_queue_resume
 *
 * Peers that have sent everything that is in the packet queue of their
 * subgroup, and that find the queue full while there is more to build, stop
 * asking for packets (see bgp_write_proceed_actions()). Schedule them again.
 *
 * This must be done when a packet is added to the queue. The packet takes
 * the place of the sentinel those peers are at, so they have something to
 * send, and nothing is removed from the queue until they have sent it.
 */
void subgroup_packet_queue_resume(struct update_subgroup *subgrp)
{
	if (CHECK_FLAG(subgrp->sflags, SUBGRP_STATUS_PKTQ_PAUSED))
		subgroup_trigger_write(subgrp);
}

/*
 * subgroup_packet_queue_shrunk
 *
 * Packets were removed from the packet queue of a subgroup. Schedule the
 * peers that wait for room in it, see subgroup_packet_queue_resume(), once
 * the queue is down to half of its limit: they then have a number of packets
 * to build and to send, instead of one for each packet that the slowest peer
 * of the subgroup takes.
 */
void subgroup_packet_queue_shrunk(struct update_subgroup *subgrp)
{
	struct bpacket_queue *q = SUBGRP_PKTQ(subgrp);

	if (q->curr_count <= SUBGRP_INST(subgrp)->default_subgroup_pkt_queue_max / 2)
		subgroup_packet_queue_resume(subgrp);
}

/*
 * bpacket_queue_remove_peer
 *
 * Remove the peer from the packet queue of the subgroup it belongs
 * to.
 */
void bpacket_queue_remove_peer(struct peer_af *paf)
{
	struct bpacket_queue *q;

	q = PAF_PKTQ(paf);
	assert(q);

	LIST_REMOVE(paf, pkt_train);
	paf->next_pkt_to_send = NULL;

	bpacket_queue_compact(q);
}

unsigned int bpacket_queue_virtual_length(struct peer_af *paf)
{
	struct bpacket *pkt;
	struct bpacket *last;
	struct bpacket_queue *q;

	pkt = paf->next_pkt_to_send;
	if (!pkt || (pkt->buffer == NULL))
		/* Already at end of list */
		return 0;

	q = PAF_PKTQ(paf);
	if (TAILQ_EMPTY(&(q->pkts)))
		return 0;

	last = TAILQ_LAST(&(q->pkts), pkt_queue);
	if (last->ver >= pkt->ver)
		return last->ver - pkt->ver;

	/* sequence # rolled over */
	return (UINT_MAX - pkt->ver + 1) + last->ver;
}

/*
 * Dump the bpacket queue
 */
void bpacket_queue_show_vty(struct bpacket_queue *q, struct vty *vty)
{
	struct bpacket *pkt;
	struct peer_af *paf;

	pkt = bpacket_queue_first(q);
	while (pkt) {
		vty_out(vty, "  Packet %p ver %u buffer %p\n", pkt, pkt->ver,
			pkt->buffer);

		LIST_FOREACH (paf, &(pkt->peers), pkt_train) {
			vty_out(vty, "      - %s\n", paf->peer->host);
		}
		pkt = bpacket_next(pkt);
	}
	return;
}

static uint8_t bpacket_nh_verdict(struct bpacket *pkt, struct peer_af *paf);

/*
 * EXPERIMENT: the run of a packet, see struct bpacket. It is the run of the
 * packet before it in the queue when the data of the two are next to each
 * other in a chunk and every peer is sent both as they are.
 */
static uint32_t bpacket_run(struct bpacket_queue *q, struct bpacket *pkt, struct peer_af *paf)
{
	struct stream *s = pkt->buffer;
	struct bpacket *prev;

	if (pkt->run)
		return pkt->run;

	if (pkt->nh_verdict == BPACKET_NH_UNDECIDED)
		pkt->nh_verdict = bpacket_nh_verdict(pkt, paf);

	prev = TAILQ_PREV(pkt, pkt_queue, pkt_train);
	if (prev && prev->run && prev->buffer && s->chunk && prev->buffer->chunk == s->chunk &&
	    prev->buffer->data + prev->buffer->endp == s->data &&
	    prev->nh_verdict == BPACKET_NH_SAME && pkt->nh_verdict == BPACKET_NH_SAME) {
		pkt->run = prev->run;
	} else {
		if (!++q->run_seq) {
			q->run_seq = 1;
			memset(q->run_end, 0, sizeof(q->run_end));
		}
		pkt->run = q->run_seq;
	}

	return pkt->run;
}

/*
 * EXPERIMENT: the packets that a peer can take as one piece of the chunk of
 * its subgroup, from the packet that it is at: that packet and the ones of
 * the same run after it. Returns how many they are, 0 when the packet is not
 * one that can be taken so; the data, its length and the packet after the
 * last one are returned for the caller, which moves the peer.
 */
uint32_t bpacket_range_for_peer(struct peer_af *paf, struct bpacket **nextp, unsigned char **data,
				size_t *len)
{
	struct bpacket_queue *q = PAF_PKTQ(paf);
	struct bpacket *pkt = paf->next_pkt_to_send;
	struct bpacket *last, *end, *nx;
	uint32_t run;

	if (!pkt->buffer->chunk)
		return 0;

	run = bpacket_run(q, pkt, paf);
	if (pkt->nh_verdict != BPACKET_NH_SAME)
		return 0;

	/* The last packet that was made: the one before the sentinel */
	last = TAILQ_LAST(&q->pkts, pkt_queue);
	if (!last->buffer)
		last = TAILQ_PREV(last, pkt_queue, pkt_train);

	if (last && last->run == run) {
		/* all that is left of the queue, without a look at the packets between */
		end = last;
	} else if (q->run_end[run % BPACKET_RUN_END_CACHE].run == run) {
		/* a run that is over: where it ends was looked up before */
		end = q->run_end[run % BPACKET_RUN_END_CACHE].end;
	} else {
		end = pkt;
		while ((nx = TAILQ_NEXT(end, pkt_train)) && nx->buffer &&
		       bpacket_run(q, nx, paf) == run)
			end = nx;
		if (nx && nx->buffer) {
			/* the run is over: it ends there for all the peers */
			q->run_end[run % BPACKET_RUN_END_CACHE].run = run;
			q->run_end[run % BPACKET_RUN_END_CACHE].end = end;
		}
	}

	*data = pkt->buffer->data;
	*len = end->buffer->data + end->buffer->endp - pkt->buffer->data;
	*nextp = TAILQ_NEXT(end, pkt_train);

	return end->ver - pkt->ver + 1;
}

/*
 * Get a reference on the buffer of a packet, for a peer that is sent it as it
 * is.
 *
 * The reference count of a stream is written by every thread that holds the
 * stream. Each reference that the main pthread takes, one for each peer of
 * the subgroup, costs it what it takes to get the count back from the I/O
 * pthreads that are sending the packet. The references for the peers of the
 * subgroup are therefore taken at once, when the first of them is sent the
 * packet, and those that no peer took are given back when the packet is freed.
 */
static struct stream *bpacket_buffer_ref(struct bpacket *pkt, struct peer_af *paf)
{
	if (!pkt->buffer_refs) {
		pkt->buffer_refs = MAX(PAF_SUBGRP(paf)->peer_count, 1);
		stream_ref_n(pkt->buffer, pkt->buffer_refs);
	}

	pkt->buffer_refs--;

	return pkt->buffer;
}

/*
 * Get the stream of a packet of a subgroup that has the given MED at the
 * given offset: its buffer, or a copy of its buffer with that MED.
 *
 * nexthop-fanout sends each peer one of two MEDs, so a copy is not made for
 * each peer: it is kept with the packet and returned again for the next peer
 * that is sent the same MED. The packet owns the stream that is returned. It
 * may be shared with peers already and must not be written to.
 */
static struct stream *bpacket_med_variant(struct bpacket *pkt, size_t offset, uint32_t med)
{
	struct stream *s;
	int i;

	if (stream_getl_from(pkt->buffer, offset) == med)
		return pkt->buffer;

	for (i = 0; i < BPACKET_MED_VARIANTS; i++) {
		s = pkt->med_variant[i];
		if (!s)
			break;
		if (stream_getl_from(s, offset) == med)
			return s;
	}

	/*
	 * More values than there is room for, which takes a change of the
	 * configuration while the packet is queued: give up the first copy.
	 * The peers it was queued for hold their own references on it.
	 */
	if (i == BPACKET_MED_VARIANTS) {
		i = 0;
		stream_free(pkt->med_variant[i]);
	}

	s = stream_dup(pkt->buffer);
	stream_putl_at(s, offset, med);
	pkt->med_variant[i] = s;

	return s;
}

/*
 * Whether the packet is sent as it is to every peer of its subgroup, or has
 * to be looked at for each peer.
 *
 * What bpacket_reformat_for_peer() does to a packet depends on the packet and
 * on the peer. Of the peer it reads whether it is an EBGP peer, its outbound
 * route-map, its next-hop-unchanged flag and whether extended next hop was
 * negotiated, which are all part of the key of an update group and so the
 * same for all the peers of the subgroup, and its own address, which is put
 * in the packet when the next hop has to change. So when the packet and these
 * say that the next hop does not change, it does not change for any of the
 * peers, and none of them has to be looked at.
 *
 * Only the IPv4 next hops are decided here; a packet with another one is
 * looked at for each peer, like before.
 */
static uint8_t bpacket_nh_verdict(struct bpacket *pkt, struct peer_af *paf)
{
	struct peer *peer = PAF_PEER(paf);
	bpacket_attr_vec *vec = &pkt->arr.entries[BGP_ATTR_VEC_NH];
	struct in_addr v4nh;
	size_t offset_nh;
	uint8_t nhlen;

	/* nexthop-fanout: the MED depends on the peer */
	if (pkt->fanout_key_valid &&
	    CHECK_FLAG(pkt->arr.entries[BGP_ATTR_VEC_MED].flags, BPKT_ATTRVEC_FLAGS_UPDATED))
		return BPACKET_NH_PER_PEER;

	/* No next hop to look at: a withdraw, an End-of-RIB */
	if (!CHECK_FLAG(vec->flags, BPKT_ATTRVEC_FLAGS_UPDATED))
		return BPACKET_NH_SAME;

	if (peer_cap_enhe(peer, paf->afi, paf->safi))
		return BPACKET_NH_PER_PEER;

	nhlen = stream_getc_from(pkt->buffer, vec->offset);
	if (nhlen == BGP_ATTR_NHLEN_IPV4)
		offset_nh = vec->offset + 1;
	else if (nhlen == BGP_ATTR_NHLEN_VPNV4)
		offset_nh = vec->offset + 1 + 8;
	else
		return BPACKET_NH_PER_PEER;

	/* "set ip next-hop peer-address": the address of the peer goes in */
	if (CHECK_FLAG(vec->flags, BPKT_ATTRVEC_FLAGS_RMAP_NH_PEER_ADDRESS))
		return BPACKET_NH_PER_PEER;

	/* No next hop yet: the address of the peer goes in */
	stream_get_from(&v4nh, pkt->buffer, offset_nh, IPV4_MAX_BYTELEN);
	if (v4nh.s_addr == INADDR_ANY)
		return BPACKET_NH_PER_PEER;

	/* The next hop that a route-map set stays */
	if ((CHECK_FLAG(vec->flags, BPKT_ATTRVEC_FLAGS_RMAP_IPV4_NH_CHANGED) ||
	     CHECK_FLAG(vec->flags, BPKT_ATTRVEC_FLAGS_RMAP_VPNV4_NH_CHANGED)) &&
	    (peer->sort != BGP_PEER_EBGP || ROUTE_MAP_OUT(&peer->filter[paf->afi][paf->safi])))
		return BPACKET_NH_SAME;

	/*
	 * Any other stays for a peer that is not EBGP, and for an EBGP one that
	 * is to be sent the next hop unchanged; else it depends on the network
	 * that the peer is on.
	 */
	if (peer->sort != BGP_PEER_EBGP ||
	    CHECK_FLAG(vec->flags, BPKT_ATTRVEC_FLAGS_RMAP_NH_UNCHANGED) ||
	    peer_af_flag_check(peer, paf->afi, paf->safi, PEER_FLAG_NEXTHOP_UNCHANGED))
		return BPACKET_NH_SAME;

	return BPACKET_NH_PER_PEER;
}

/*
 * Get the packet to send to a peer out of a packet of its subgroup.
 *
 * The packet of the subgroup carries the next hop that the attributes had
 * when it was built. Most peers are sent that packet as it is, and share its
 * buffer with the subgroup and with each other. A peer that has to be sent a
 * next hop of its own gets a private copy that carries it.
 *
 * A peer that nexthop-fanout sends another MED than the one in the packet
 * is sent a copy of the packet with that MED, which it shares with the other
 * peers that are sent the same MED.
 *
 * Either way the caller owns a reference on the stream that is returned, and
 * may read it only.
 */
struct stream *bpacket_reformat_for_peer(struct bpacket *pkt,
					 struct peer_af *paf)
{
	/* what the peer is sent unless its next hop has to be changed */
	struct stream *base = pkt->buffer;
	struct stream *s;
	bpacket_attr_vec *vec;
	struct peer *peer;
	struct bgp_filter *filter;
	bool same = false;

	/*
	 * Nearly every packet is sent as it is to every peer of the subgroup.
	 * That is decided once for the packet, and nothing of the peer is read
	 * for the others. With update debugging on, each peer is looked at as
	 * before, which also checks what was decided.
	 */
	if (pkt->nh_verdict == BPACKET_NH_UNDECIDED)
		pkt->nh_verdict = bpacket_nh_verdict(pkt, paf);
	if (pkt->nh_verdict == BPACKET_NH_SAME) {
		if (!BGP_DEBUG(update, UPDATE_OUT) && !BGP_DEBUG(update, UPDATE_PREFIX))
			return bpacket_buffer_ref(pkt, paf);
		same = true;
	}

	peer = PAF_PEER(paf);

	/*
	 * Per-peer MED rewrite for nexthop-fanout.
	 * The partial hash key (nexthop only) was pre-computed at packet
	 * build time.  Finalize with this peer's address and pick the
	 * packet that has the resulting 4-byte MED value in it.
	 */
	if (pkt->fanout_key_valid) {
		bpacket_attr_vec *med_vec =
			&pkt->arr.entries[BGP_ATTR_VEC_MED];

		if (CHECK_FLAG(med_vec->flags, BPKT_ATTRVEC_FLAGS_UPDATED)) {
			uint32_t med = bgp_fanout_med_for_peer(
				peer->bgp, peer, pkt->fanout_partial_key);

			if (med != UINT32_MAX)
				base = bpacket_med_variant(pkt, med_vec->offset, med);
		}
	}

	s = base;
	vec = &pkt->arr.entries[BGP_ATTR_VEC_NH];

	if (!CHECK_FLAG(vec->flags, BPKT_ATTRVEC_FLAGS_UPDATED))
		return s == pkt->buffer ? bpacket_buffer_ref(pkt, paf) : stream_ref(s);

	uint8_t nhlen;
	afi_t nhafi;
	int route_map_sets_nh;

	nhlen = stream_getc_from(s, vec->offset);
	filter = &peer->filter[paf->afi][paf->safi];

	if (peer_cap_enhe(peer, paf->afi, paf->safi))
		nhafi = AFI_IP6;
	else
		nhafi = BGP_NEXTHOP_AFI_FROM_NHLEN(nhlen);

	if (nhafi == AFI_IP) {
		struct in_addr v4nh, *mod_v4nh;
		int nh_modified = 0;
		size_t offset_nh = vec->offset + 1;

		route_map_sets_nh =
			(CHECK_FLAG(vec->flags,
				    BPKT_ATTRVEC_FLAGS_RMAP_IPV4_NH_CHANGED) ||
			 CHECK_FLAG(vec->flags,
				    BPKT_ATTRVEC_FLAGS_RMAP_VPNV4_NH_CHANGED) ||
			 CHECK_FLAG(vec->flags,
				    BPKT_ATTRVEC_FLAGS_RMAP_NH_PEER_ADDRESS));

		switch (nhlen) {
		case BGP_ATTR_NHLEN_IPV4:
			break;
		case BGP_ATTR_NHLEN_VPNV4:
			offset_nh += 8;
			break;
		default:
			/* TODO: handle IPv6 nexthops */
			flog_warn(
				EC_BGP_INVALID_NEXTHOP_LENGTH,
				"%s: %s: invalid MP nexthop length (AFI IP): %u",
				__func__, peer->host, nhlen);
			return NULL;
		}

		stream_get_from(&v4nh, s, offset_nh, IPV4_MAX_BYTELEN);
		mod_v4nh = &v4nh;

		/*
		 * If route-map has set the nexthop, that is normally
		 * used; if it is specified as peer-address, the peering
		 * address is picked up. Otherwise, if NH is unavailable
		 * from attribute, the peering addr is picked up; the
		 * "NH unavailable" case also covers next-hop-self and
		 * some other scenarios - see subgroup_announce_check().
		 * In all other cases, use the nexthop carried in the
		 * attribute unless it is EBGP non-multiaccess and there
		 * is no next-hop-unchanged setting or the peer is EBGP
		 * and the route-map that changed the next-hop value
		 * was applied inbound rather than outbound. Updates to
		 * an EBGP peer should only modify the next-hop if it
		 * was set in an outbound route-map to that peer.
		 * Note: It is assumed route-map cannot set the nexthop
		 * to an invalid value.
		 */
		if (route_map_sets_nh
		    && ((peer->sort != BGP_PEER_EBGP)
			|| ROUTE_MAP_OUT(filter))) {
			if (CHECK_FLAG(
				    vec->flags,
				    BPKT_ATTRVEC_FLAGS_RMAP_NH_PEER_ADDRESS)) {
				mod_v4nh = &peer->nexthop.v4;
				nh_modified = 1;
			}
		} else if (v4nh.s_addr == INADDR_ANY) {
			mod_v4nh = &peer->nexthop.v4;
			nh_modified = 1;
		} else if (peer->sort == BGP_PEER_EBGP &&
			   !CHECK_FLAG(vec->flags, BPKT_ATTRVEC_FLAGS_RMAP_NH_UNCHANGED) &&
			   !peer_af_flag_check(peer, paf->afi, paf->safi,
					       PEER_FLAG_NEXTHOP_UNCHANGED) &&
			   (bgp_multiaccess_check_v4(v4nh, peer) == 0)) {
			/* NOTE: not handling case where NH has new AFI
			 */
			mod_v4nh = &peer->nexthop.v4;
			nh_modified = 1;
		}

		if (nh_modified) { /* allow for VPN RD */
			s = stream_dup(base);
			stream_put_in_addr_at(s, offset_nh, mod_v4nh);
		}

		if (bgp_debug_update(peer, NULL, NULL, 0))
			zlog_debug("u%" PRIu64 ":s%" PRIu64
				   " %s send UPDATE w/ nexthop %pI4%s",
				   PAF_SUBGRP(paf)->update_group->id,
				   PAF_SUBGRP(paf)->id, peer->host, mod_v4nh,
				   (nhlen == BGP_ATTR_NHLEN_VPNV4 ? " and RD"
								  : ""));
	} else if (nhafi == AFI_IP6) {
		struct in6_addr v6nhglobal, *mod_v6nhg;
		struct in6_addr v6nhlocal, *mod_v6nhl;
		int gnh_modified, lnh_modified;
		size_t offset_nhglobal = vec->offset + 1;
		size_t offset_nhlocal = vec->offset + 1;
		bool ll_nexthop_only = (nhlen == BGP_ATTR_NHLEN_IPV6_GLOBAL &&
					PEER_HAS_LINK_LOCAL_CAPABILITY(peer));

		gnh_modified = lnh_modified = 0;
		mod_v6nhg = &v6nhglobal;
		mod_v6nhl = &v6nhlocal;

		route_map_sets_nh =
			(CHECK_FLAG(vec->flags,
				    BPKT_ATTRVEC_FLAGS_RMAP_IPV6_GNH_CHANGED) ||
			 CHECK_FLAG(
				 vec->flags,
				 BPKT_ATTRVEC_FLAGS_RMAP_VPNV6_GNH_CHANGED) ||
			 CHECK_FLAG(vec->flags,
				    BPKT_ATTRVEC_FLAGS_RMAP_NH_PEER_ADDRESS));

		/*
		 * The logic here is rather similar to that for IPv4, the
		 * additional work being to handle 1 or 2 nexthops.
		 * Also, 3rd party nexthop is not propagated for EBGP
		 * right now.
		 */
		switch (nhlen) {
		case BGP_ATTR_NHLEN_IPV6_GLOBAL:
			break;
		case BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL:
			offset_nhlocal += IPV6_MAX_BYTELEN;
			break;
		case BGP_ATTR_NHLEN_VPNV6_GLOBAL:
			offset_nhglobal += 8;
			break;
		case BGP_ATTR_NHLEN_VPNV6_GLOBAL_AND_LL:
			offset_nhglobal += 8;
			offset_nhlocal += 8 * 2 + IPV6_MAX_BYTELEN;
			break;
		default:
			/* TODO: handle IPv4 nexthops */
			flog_warn(
				EC_BGP_INVALID_NEXTHOP_LENGTH,
				"%s: %s: invalid MP nexthop length (AFI IP6): %u",
				__func__, peer->host, nhlen);
			return NULL;
		}

		stream_get_from(&v6nhglobal, s, offset_nhglobal,
				IPV6_MAX_BYTELEN);

		/*
		 * Updates to an EBGP peer should only modify the
		 * next-hop if it was set in an outbound route-map
		 * to that peer.
		 */
		if (route_map_sets_nh
		    && ((peer->sort != BGP_PEER_EBGP)
			|| ROUTE_MAP_OUT(filter))) {
			if (CHECK_FLAG(
				    vec->flags,
				    BPKT_ATTRVEC_FLAGS_RMAP_NH_PEER_ADDRESS)) {
				mod_v6nhg = &peer->nexthop.v6_global;
				gnh_modified = 1;
			}
		} else if (IN6_IS_ADDR_UNSPECIFIED(&v6nhglobal)) {
			mod_v6nhg = &peer->nexthop.v6_global;
			gnh_modified = 1;
		} else if ((peer->sort == BGP_PEER_EBGP) &&
			   !CHECK_FLAG(vec->flags, BPKT_ATTRVEC_FLAGS_RMAP_NH_UNCHANGED) &&
			   !peer_af_flag_check(peer, paf->afi, paf->safi,
					       PEER_FLAG_NEXTHOP_UNCHANGED) &&
			   (!bgp_multiaccess_check_v6(v6nhglobal, peer))) {
			/* NOTE: not handling case where NH has new AFI
			 */
			mod_v6nhg = &peer->nexthop.v6_global;
			gnh_modified = 1;
		}

		if (IN6_IS_ADDR_UNSPECIFIED(mod_v6nhg)) {
			if (peer->nexthop.v4.s_addr != INADDR_ANY) {
				ipv4_to_ipv4_mapped_ipv6(mod_v6nhg,
							 peer->nexthop.v4);
			}
		}

		if (IS_MAPPED_IPV6(&peer->nexthop.v6_global)) {
			mod_v6nhg = &peer->nexthop.v6_global;
			gnh_modified = 1;
		}

		if (nhlen == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL ||
		    nhlen == BGP_ATTR_NHLEN_VPNV6_GLOBAL_AND_LL) {
			stream_get_from(&v6nhlocal, s, offset_nhlocal,
					IPV6_MAX_BYTELEN);
			if (IN6_IS_ADDR_UNSPECIFIED(&v6nhlocal)) {
				mod_v6nhl = &peer->nexthop.v6_local;
				lnh_modified = 1;
			}
		}

		/* If link-local next-hop capability is negotiated, then
		 * we have to ensure that the link-local next-hop is set
		 * to the peer's link-local address, and not the `::`.
		 * Here it comes as nhlen == 16 (not 32).
		 */
		if (ll_nexthop_only) {
			mod_v6nhl = &peer->nexthop.v6_local;
			s = stream_dup(base);
			stream_put_in6_addr_at(s, offset_nhlocal, mod_v6nhl);
		} else if (gnh_modified || lnh_modified) {
			s = stream_dup(base);
			if (gnh_modified)
				stream_put_in6_addr_at(s, offset_nhglobal, mod_v6nhg);
			if (lnh_modified)
				stream_put_in6_addr_at(s, offset_nhlocal, mod_v6nhl);
		}

		if (bgp_debug_update(peer, NULL, NULL, 0)) {
			if (nhlen == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL ||
			    nhlen == BGP_ATTR_NHLEN_VPNV6_GLOBAL_AND_LL)
				zlog_debug(
					"u%" PRIu64 ":s%" PRIu64
					" %s send UPDATE w/ mp_nexthops %pI6, %pI6%s",
					PAF_SUBGRP(paf)->update_group->id,
					PAF_SUBGRP(paf)->id, peer->host,
					mod_v6nhg, mod_v6nhl,
					(nhlen == BGP_ATTR_NHLEN_VPNV6_GLOBAL_AND_LL
						 ? " and RD"
						 : ""));
			else if (ll_nexthop_only)
				zlog_debug("u%" PRIu64 ":s%" PRIu64
					   " %s send UPDATE w/ mp_nexthop (link-local only) %pI6",
					   PAF_SUBGRP(paf)->update_group->id, PAF_SUBGRP(paf)->id,
					   peer->host, mod_v6nhl);
			else
				zlog_debug(
					"u%" PRIu64 ":s%" PRIu64
					" %s send UPDATE w/ mp_nexthop %pI6%s",
					PAF_SUBGRP(paf)->update_group->id,
					PAF_SUBGRP(paf)->id, peer->host,
					mod_v6nhg,
					(nhlen == BGP_ATTR_NHLEN_VPNV6_GLOBAL
						 ? " and RD"
						 : ""));
		}
	} else if (paf->afi == AFI_L2VPN) {
		struct in_addr v4nh, *mod_v4nh;
		int nh_modified = 0;

		stream_get_from(&v4nh, s, vec->offset + 1, 4);
		mod_v4nh = &v4nh;

		/* No route-map changes allowed for EVPN nexthops. */
		if (v4nh.s_addr == INADDR_ANY) {
			mod_v4nh = &peer->nexthop.v4;
			nh_modified = 1;
		}

		if (nh_modified) {
			s = stream_dup(base);
			stream_put_in_addr_at(s, vec->offset + 1, mod_v4nh);
		}

		if (bgp_debug_update(peer, NULL, NULL, 0))
			zlog_debug("u%" PRIu64 ":s%" PRIu64
				   " %s send UPDATE w/ nexthop %pI4",
				   PAF_SUBGRP(paf)->update_group->id,
				   PAF_SUBGRP(paf)->id, peer->host, mod_v4nh);
	}

	if (same && s != pkt->buffer)
		zlog_err("%s: %pBP is sent another next hop than the one decided for its subgroup",
			 __func__, peer);

	/* The next hop in the packet did not have to change for this peer, share it */
	if (s == pkt->buffer)
		return bpacket_buffer_ref(pkt, paf);

	if (s == base)
		stream_ref(s);

	return s;
}

/*
 * Update the vecarr offsets to go beyond 'pos' bytes, i.e. add 'pos'
 * to each offset.
 */
static void bpacket_attr_vec_arr_update(struct bpacket_attr_vec_arr *vecarr,
						size_t mpattr_pos,
						size_t mpattr_len)
{
	int i;

	if (!vecarr)
		return;

	for (i = 0; i < BGP_ATTR_VEC_MAX; i++) {
		if (!CHECK_FLAG(vecarr->entries[i].flags,
				BPKT_ATTRVEC_FLAGS_UPDATED))
			continue;

		if (i == BGP_ATTR_VEC_NH)
			vecarr->entries[i].offset += mpattr_pos;
		else
			vecarr->entries[i].offset += mpattr_len;
	}
}

/*
 * Return if there are packets to build for this subgroup.
 */
bool subgroup_packets_to_build(struct update_subgroup *subgrp)
{
	struct bgp_advertise *adv;

	if (!subgrp)
		return false;

	adv = bgp_adv_fifo_first(&subgrp->sync->withdraw);
	if (adv)
		return true;

	adv = bgp_adv_fifo_first(&subgrp->sync->update);
	if (adv)
		return true;

	return false;
}

/* Make BGP update packet.  */
struct bpacket *subgroup_update_packet(struct update_subgroup *subgrp)
{
	struct bpacket_attr_vec_arr vecarr;
	struct bpacket *pkt;
	struct peer *peer;
	struct stream *s;
	struct stream *snlri;
	struct stream *packet;
	struct bgp_adj_out *adj;
	struct bgp_advertise *adv;
	struct bgp_dest *dest = NULL;
	struct bgp_path_info *path = NULL;
	bgp_size_t total_attr_len = 0;
	unsigned long attrlen_pos = 0;
	size_t mpattrlen_pos = 0;
	size_t mpattr_pos = 0;
	afi_t afi;
	safi_t safi;
	int space_remaining = 0;
	int space_needed = 0;
	char send_attr_str[BUFSIZ];
	int send_attr_printed = 0;
	int num_pfx = 0;
	bool addpath_capable = false;
	int addpath_overhead = 0;
	uint32_t addpath_tx_id = 0;
	struct prefix_rd *prd = NULL;
	mpls_label_t *label_pnt = NULL;
	mpls_label_t labels[BGP_MAX_LABELS] = { MPLS_INVALID_LABEL };
	uint8_t num_labels = 0;
	struct bgp_ls_nlri *ls_nlri = NULL;
	bool fanout_active = false;
	struct attr *adv_attr = NULL;

	if (!subgrp)
		return NULL;

	if (bpacket_queue_is_full(SUBGRP_INST(subgrp), SUBGRP_PKTQ(subgrp)))
		return NULL;

	peer = SUBGRP_PEER(subgrp);
	afi = SUBGRP_AFI(subgrp);
	safi = SUBGRP_SAFI(subgrp);

	if (SUBGRP_INST(subgrp)->fanout_cfg.enabled &&
	    afi == AFI_L2VPN && safi == SAFI_EVPN)
		fanout_active = true;
	s = subgrp->work;
	stream_reset(s);
	snlri = subgrp->scratch;
	stream_reset(snlri);

	bpacket_attr_vec_arr_reset(&vecarr);

	addpath_capable = bgp_addpath_encode_tx(peer, afi, safi);
	addpath_overhead = addpath_capable ? BGP_ADDPATH_ID_LEN : 0;

	adv = bgp_adv_fifo_first(&subgrp->sync->update);
	while (adv) {
		const struct prefix *dest_p;

		assert(adv->dest);
		dest = adv->dest;
		dest_p = bgp_dest_get_prefix(dest);
		adj = adv->adj;
		addpath_tx_id = adj->addpath_tx_id;
		path = adv->pathi;

		space_remaining = STREAM_CONCAT_REMAIN(s, snlri, STREAM_SIZE(s))
				  - BGP_MAX_PACKET_SIZE_OVERFLOW;
		space_needed =
			BGP_NLRI_LENGTH + addpath_overhead
			+ bgp_packet_mpattr_prefix_size(afi, safi, dest_p);

		/* When remaining space can't include NLRI and it's length.  */
		if (space_remaining < space_needed)
			break;

		/* If packet is empty, set attribute. */
		if (stream_empty(s)) {
			struct peer *from = NULL;

			if (path)
				from = path->peer;

			/* 1: Write the BGP message header - 16 bytes marker, 2
			 * bytes length,
			 * one byte message type.
			 */
			bgp_packet_set_marker(s, BGP_MSG_UPDATE);

			/* 2: withdrawn routes length */
			stream_putw(s, 0);

			/* 3: total attributes length - attrlen_pos stores the
			 * position */
			attrlen_pos = stream_get_endp(s);
			stream_putw(s, 0);

			/* 4: if there is MP_REACH_NLRI attribute, that should
			 * be the first
			 * attribute, according to
			 * draft-ietf-idr-error-handling. Save the
			 * position.
			 */
			mpattr_pos = stream_get_endp(s);

			/* 5: Encode all the attributes, except MP_REACH_NLRI
			 * attr. */
			total_attr_len = bgp_packet_attribute(NULL, peer, s, adv->baa->attr,
							      &vecarr, NULL, afi, safi, from, NULL,
							      NULL, 0, dest->srv6_unicast, 0, 0,
							      path, NULL, false);
			space_remaining =
				STREAM_CONCAT_REMAIN(s, snlri, STREAM_SIZE(s))
				- BGP_MAX_PACKET_SIZE_OVERFLOW;
			space_needed = BGP_NLRI_LENGTH + addpath_overhead
				       + bgp_packet_mpattr_prefix_size(
					       afi, safi, dest_p);

			/* If the attributes alone do not leave any room for
			 * NLRI then
			 * return */
			if (space_remaining < space_needed) {
				flog_err(
					EC_BGP_UPDGRP_ATTR_LEN,
					"u%" PRIu64 ":s%" PRIu64" attributes too long, cannot send UPDATE",
					subgrp->update_group->id, subgrp->id);

				/* Flush the FIFO update queue */
				while (adv) {
					struct bgp_adj_out *curr_adj = adv->adj;

					adv = bgp_advertise_clean_subgroup(subgrp, curr_adj);
				}
				return NULL;
			}

			if (BGP_DEBUG(update, UPDATE_OUT)
			    || BGP_DEBUG(update, UPDATE_PREFIX)) {
				memset(send_attr_str, 0, BUFSIZ);
				send_attr_printed = 0;
				bgp_dump_attr(adv->baa->attr, send_attr_str,
					      sizeof(send_attr_str));
			}
		}

		if ((afi == AFI_IP && safi == SAFI_UNICAST)
		    && !peer_cap_enhe(peer, afi, safi))
			bgp_attr_stream_put_prefix_addpath(s, dest_p, addpath_capable,
							   addpath_tx_id);
		else {
			/* Encode the prefix in MP_REACH_NLRI attribute */
			if (dest->pdest)
				prd = (struct prefix_rd *)bgp_dest_get_prefix(
					dest->pdest);

			if (safi == SAFI_LABELED_UNICAST) {
				bgp_adv_label(dest, path, peer, afi, safi, labels, &num_labels);
				label_pnt = &labels[0];
			} else if (safi == SAFI_MPLS_VPN && path &&
				   CHECK_FLAG(path->flags,
					      BGP_PATH_MPLSVPN_NH_LABEL_BIND) &&
				   path->mplsvpn.bmnc.nh_label_bind_cache &&
				   path->peer && path->peer != peer &&
				   path->sub_type != BGP_ROUTE_IMPORTED &&
				   path->sub_type != BGP_ROUTE_STATIC &&
				   bgp_mplsvpn_path_uses_valid_mpls_label(
					   path) &&
				   bgp_path_info_nexthop_changed(path, peer,
								 afi)) {
				/* Redistributed mpls vpn route between distinct
				 * peers from 'pi->peer' to 'to',
				 * and an mpls label is used in this path,
				 * and there is a nh label bind entry,
				 * then get appropriate mpls local label. When
				 * called here, 'get_label()' returns a valid
				 * label.
				 */
				labels[0] = bgp_mplsvpn_nh_label_bind_get_label(path);
				label_pnt = &labels[0];
				num_labels = 1;
			} else if (afi == AFI_BGP_LS && safi == SAFI_BGP_LS) {
				ls_nlri = dest->ls_nlri;
				if (!ls_nlri) {
					flog_err(EC_BGP_UPDATE_SND,
						 "BGP-LS path missing ls_nlri data");
					adv = bgp_advertise_clean_subgroup(subgrp, adj);
					continue;
				}

				if (bgp_debug_update(NULL, NULL, subgrp->update_group, 0)) {
					if (!send_attr_printed) {
						iana_afi_t pkt_afi = afi_int2iana(afi);
						iana_safi_t pkt_safi = safi_int2iana(safi);

						zlog_debug("u%" PRIu64 ":s%" PRIu64
							   " send UPDATE w/ attr: %s",
							   subgrp->update_group->id, subgrp->id,
							   send_attr_str);

						zlog_debug("u%" PRIu64 ":s%" PRIu64
							   " send MP_REACH for afi/safi %s/%s",
							   subgrp->update_group->id, subgrp->id,
							   iana_afi2str(pkt_afi),
							   iana_safi2str(pkt_safi));
						send_attr_printed = 1;
					}
					zlog_debug("u%" PRIu64 ":s%" PRIu64
						   " send UPDATE BGP-LS NLRI",
						   subgrp->update_group->id, subgrp->id);
				}
			}

			else {
				num_labels = BGP_PATH_INFO_NUM_LABELS(path);
				label_pnt =
					num_labels
						? &path->extra->labels->label[0]
						: NULL;
			}

			if (stream_empty(snlri))
				mpattrlen_pos = bgp_packet_mpattr_start(
					snlri, peer, afi, safi, &vecarr,
					adv->baa->attr);

			bgp_packet_mpattr_prefix(snlri, afi, safi, dest_p, prd, label_pnt,
						 num_labels, addpath_capable, addpath_tx_id,
						 adv->baa->attr, ls_nlri);
		}

		num_pfx++;

		if (fanout_active && !adv_attr)
			adv_attr = adv->baa->attr;

		if (bgp_debug_update(NULL, dest_p, subgrp->update_group, 0)) {
			char pfx_buf[BGP_PRD_PATH_STRLEN];

			if (!send_attr_printed) {
				zlog_debug("u%" PRIu64 ":s%" PRIu64" send UPDATE w/ attr: %s",
					   subgrp->update_group->id, subgrp->id,
					   send_attr_str);
				if (!stream_empty(snlri)) {
					iana_afi_t pkt_afi;
					iana_safi_t pkt_safi;

					pkt_afi = afi_int2iana(afi);
					pkt_safi = safi_int2iana(safi);
					zlog_debug(
						"u%" PRIu64 ":s%" PRIu64
						" send MP_REACH for afi/safi %s/%s",
						subgrp->update_group->id,
						subgrp->id,
						iana_afi2str(pkt_afi),
						iana_safi2str(pkt_safi));
				}

				send_attr_printed = 1;
			}

			bgp_debug_rdpfxpath2str(afi, safi, prd, dest_p,
						label_pnt, num_labels,
						addpath_capable, addpath_tx_id,
						bgp_attr_get_evpn_overlay(
							adv->baa->attr),
						pfx_buf, sizeof(pfx_buf));
			zlog_debug("u%" PRIu64 ":s%" PRIu64 " send UPDATE %s",
				   subgrp->update_group->id, subgrp->id,
				   pfx_buf);
		}

		/* Synchnorize attribute.  */
		if (adj->attr)
			bgp_attr_unintern(&adj->attr);
		else
			subgrp->scount++;

		adj->attr = bgp_attr_intern(adv->baa->attr);
		adv = bgp_advertise_clean_subgroup(subgrp, adj);
	}

	if (!stream_empty(s)) {
		if (!stream_empty(snlri)) {
			bgp_packet_mpattr_end(snlri, mpattrlen_pos);
			total_attr_len += stream_get_endp(snlri);
		}

		/* set the total attribute length correctly */
		stream_putw_at(s, attrlen_pos, total_attr_len);

		if (!stream_empty(snlri)) {
			packet = stream_dupcat(s, snlri, mpattr_pos);
			bpacket_attr_vec_arr_update(&vecarr, mpattr_pos,
						    stream_get_endp(snlri));
		} else
			packet = stream_dup(s);
		bgp_packet_set_size(packet);
		if (bgp_debug_update(NULL, NULL, subgrp->update_group, 0))
			zlog_debug(
				"u%" PRIu64 ":s%" PRIu64
				" send UPDATE len %zd (max message len: %hu) numpfx %d",
				subgrp->update_group->id, subgrp->id,
				(stream_get_endp(packet)
				 - stream_get_getp(packet)),
				peer->max_packet_size, num_pfx);
		pkt = bpacket_queue_add(SUBGRP_PKTQ(subgrp), packet, &vecarr);
		if (fanout_active && adv_attr) {
			uint32_t pkey = 0;

			if (bgp_fanout_partial_key(adv_attr, &pkey)) {
				pkt->fanout_key_valid = true;
				pkt->fanout_partial_key = pkey;
			}
		}
		subgroup_packet_queue_resume(subgrp);
		stream_reset(s);
		stream_reset(snlri);
		return pkt;
	}
	return NULL;
}

/* Make BGP withdraw packet.  */
/* For ipv4 unicast:
   16-octet marker | 2-octet length | 1-octet type |
    2-octet withdrawn route length | withdrawn prefixes | 2-octet attrlen (=0)
*/
/* For other afi/safis:
   16-octet marker | 2-octet length | 1-octet type |
    2-octet withdrawn route length (=0) | 2-octet attrlen |
     mp_unreach attr type | attr len | afi | safi | withdrawn prefixes
*/
struct bpacket *subgroup_withdraw_packet(struct update_subgroup *subgrp)
{
	struct bpacket *pkt;
	struct stream *s;
	struct bgp_adj_out *adj;
	struct bgp_advertise *adv;
	struct peer *peer;
	struct bgp_dest *dest;
	bgp_size_t unfeasible_len;
	bgp_size_t total_attr_len;
	size_t mp_start = 0;
	size_t attrlen_pos = 0;
	size_t mplen_pos = 0;
	uint8_t first_time = 1;
	afi_t afi;
	safi_t safi;
	int space_remaining = 0;
	int space_needed = 0;
	int num_pfx = 0;
	bool addpath_capable = false;
	int addpath_overhead = 0;
	uint32_t addpath_tx_id = 0;
	const struct prefix_rd *prd = NULL;
	struct bgp_ls_nlri *ls_nlri = NULL;


	if (!subgrp)
		return NULL;

	if (bpacket_queue_is_full(SUBGRP_INST(subgrp), SUBGRP_PKTQ(subgrp)))
		return NULL;

	peer = SUBGRP_PEER(subgrp);
	afi = SUBGRP_AFI(subgrp);
	safi = SUBGRP_SAFI(subgrp);
	s = subgrp->work;
	stream_reset(s);
	addpath_capable = bgp_addpath_encode_tx(peer, afi, safi);
	addpath_overhead = addpath_capable ? BGP_ADDPATH_ID_LEN : 0;

	while ((adv = bgp_adv_fifo_first(&subgrp->sync->withdraw)) != NULL) {
		const struct prefix *dest_p;

		assert(adv->dest);
		adj = adv->adj;
		dest = adv->dest;
		dest_p = bgp_dest_get_prefix(dest);
		addpath_tx_id = adj->addpath_tx_id;

		space_remaining =
			STREAM_WRITEABLE(s) - BGP_MAX_PACKET_SIZE_OVERFLOW;
		space_needed =
			BGP_NLRI_LENGTH + addpath_overhead + BGP_TOTAL_ATTR_LEN
			+ bgp_packet_mpattr_prefix_size(afi, safi, dest_p);

		if (space_remaining < space_needed)
			break;

		if (stream_empty(s)) {
			bgp_packet_set_marker(s, BGP_MSG_UPDATE);
			stream_putw(s, 0); /* unfeasible routes length */
		} else
			first_time = 0;

		/* BGP-LS uses special encoding - handle before standard cases */
		if (afi == AFI_BGP_LS && safi == SAFI_BGP_LS) {
			/* Format MP_UNREACH header if first time */
			if (first_time) {
				iana_afi_t pkt_afi = afi_int2iana(afi);
				iana_safi_t pkt_safi = safi_int2iana(safi);

				attrlen_pos = stream_get_endp(s);
				stream_putw(s, 0); /* total attr length = 0 for now */
				mp_start = stream_get_endp(s);
				mplen_pos = bgp_packet_mpunreach_start(s, afi, safi);

				if (bgp_debug_update(NULL, NULL, subgrp->update_group, 0))
					zlog_debug("u%" PRIu64 ":s%" PRIu64
						   " send MP_UNREACH for afi/safi %s/%s",
						   subgrp->update_group->id, subgrp->id,
						   iana_afi2str(pkt_afi), iana_safi2str(pkt_safi));
			}

			ls_nlri = dest->ls_nlri;
			if (ls_nlri) {
				/* Encode the BGP-LS NLRI into the stream */
				if (bgp_ls_encode_nlri(s, ls_nlri) < 0) {
					flog_err(EC_BGP_UPDATE_SND,
						 "Failed to encode BGP-LS NLRI withdrawal");
					bgp_adj_out_remove_subgroup(dest, adj, subgrp);
					continue;
				}
			} else {
				flog_err(EC_BGP_UPDATE_SND,
					 "BGP-LS withdrawal missing ls_nlri data");
				bgp_adj_out_remove_subgroup(dest, adj, subgrp);
				continue;
			}

			num_pfx++;

			if (bgp_debug_update(NULL, NULL, subgrp->update_group, 0))
				zlog_debug("u%" PRIu64 ":s%" PRIu64
					   " send UPDATE BGP-LS NLRI -- unreachable",
					   subgrp->update_group->id, subgrp->id);

			subgrp->scount--;
			bgp_adj_out_remove_subgroup(dest, adj, subgrp);
			continue;
		}

		if (afi == AFI_IP && safi == SAFI_UNICAST
		    && !peer_cap_enhe(peer, afi, safi))
			bgp_attr_stream_put_prefix_addpath(s, dest_p, addpath_capable,
							   addpath_tx_id);
		else {
			if (dest->pdest)
				prd = (struct prefix_rd *)bgp_dest_get_prefix(
					dest->pdest);

			if (safi == SAFI_BGP_LS) {
				ls_nlri = dest->ls_nlri;
				if (!ls_nlri) {
					flog_err(EC_BGP_UPDATE_SND,
						 "BGP-LS path missing ls_nlri data");
					bgp_advertise_clean_subgroup(subgrp, adj);
					continue;
				}
			}

			/* If first time, format the MP_UNREACH header
			 */
			if (first_time) {
				iana_afi_t pkt_afi;
				iana_safi_t pkt_safi;

				pkt_afi = afi_int2iana(afi);
				pkt_safi = safi_int2iana(safi);

				attrlen_pos = stream_get_endp(s);
				/* total attr length = 0 for now.
				 * reevaluate later */
				stream_putw(s, 0);
				mp_start = stream_get_endp(s);
				mplen_pos = bgp_packet_mpunreach_start(s, afi,
								       safi);
				if (bgp_debug_update(NULL, NULL,
						     subgrp->update_group, 0))
					zlog_debug(
						"u%" PRIu64 ":s%" PRIu64
						" send MP_UNREACH for afi/safi %s/%s",
						subgrp->update_group->id,
						subgrp->id,
						iana_afi2str(pkt_afi),
						iana_safi2str(pkt_safi));

				frrtrace(4, frr_bgp, upd_send_mp_unreach, subgrp->update_group->id,
					 subgrp->id, iana_afi2str(pkt_afi),
					 iana_safi2str(pkt_safi));
			}

			bgp_packet_mpunreach_prefix(s, dest_p, afi, safi, prd, NULL, 0,
						    addpath_capable, addpath_tx_id, NULL, ls_nlri);
		}

		num_pfx++;

		if (bgp_debug_update(NULL, dest_p, subgrp->update_group, 0)) {
			char pfx_buf[BGP_PRD_PATH_STRLEN];

			bgp_debug_rdpfxpath2str(afi, safi, prd, dest_p, NULL, 0,
						addpath_capable, addpath_tx_id,
						NULL, pfx_buf, sizeof(pfx_buf));
			zlog_debug("u%" PRIu64 ":s%" PRIu64" send UPDATE %s -- unreachable",
				   subgrp->update_group->id, subgrp->id,
				   pfx_buf);
		}

		subgrp->scount--;

		bgp_adj_out_remove_subgroup(dest, adj, subgrp);
	}

	if (!stream_empty(s)) {
		if (afi == AFI_IP && safi == SAFI_UNICAST
		    && !peer_cap_enhe(peer, afi, safi)) {
			unfeasible_len = stream_get_endp(s) - BGP_HEADER_SIZE
					 - BGP_UNFEASIBLE_LEN;
			stream_putw_at(s, BGP_HEADER_SIZE, unfeasible_len);
			stream_putw(s, 0);
		} else {
			/* Set the mp_unreach attr's length */
			bgp_packet_mpunreach_end(s, mplen_pos);

			/* Set total path attribute length. */
			total_attr_len = stream_get_endp(s) - mp_start;
			stream_putw_at(s, attrlen_pos, total_attr_len);
		}
		bgp_packet_set_size(s);
		if (bgp_debug_update(NULL, NULL, subgrp->update_group, 0))
			zlog_debug("u%" PRIu64 ":s%" PRIu64" send UPDATE (withdraw) len %zd numpfx %d",
				   subgrp->update_group->id, subgrp->id,
				   (stream_get_endp(s) - stream_get_getp(s)),
				   num_pfx);

		frrtrace(4, frr_bgp, upd_send_withdraw_details, subgrp->update_group->id,
			 subgrp->id, (stream_get_endp(s) - stream_get_getp(s)), num_pfx);

		pkt = bpacket_queue_add(SUBGRP_PKTQ(subgrp), stream_dup(s),
					NULL);
		subgroup_packet_queue_resume(subgrp);
		stream_reset(s);
		return pkt;
	}

	return NULL;
}

void subgroup_default_update_packet(struct update_subgroup *subgrp,
				    struct attr *attr, struct peer *from)
{
	struct stream *s;
	struct peer *peer;
	struct prefix p;
	unsigned long pos;
	bgp_size_t total_attr_len;
	afi_t afi;
	safi_t safi;
	struct bpacket_attr_vec_arr vecarr;
	bool addpath_capable = false;
	mpls_label_t label = MPLS_LABEL_IMPLICIT_NULL;
	uint8_t num_labels = 0;
	/* ' with addpath ID '          17
	 * max strlen of uint32       + 10
	 * +/- (just in case)         +  1
	 * null terminator            +  1
	 * ============================ 29 */
	char tx_id_buf[30] = { 0 };
	char attrstr[BUFSIZ] = { 0 };

	if (DISABLE_BGP_ANNOUNCE)
		return;

	if (!subgrp)
		return;

	peer = SUBGRP_PEER(subgrp);
	afi = SUBGRP_AFI(subgrp);
	safi = SUBGRP_SAFI(subgrp);
	bpacket_attr_vec_arr_reset(&vecarr);
	addpath_capable = bgp_addpath_encode_tx(peer, afi, safi);

	if (safi == SAFI_LABELED_UNICAST) {
		label = mpls_lse_encode((afi == AFI_IP)
						? MPLS_LABEL_IPV4_EXPLICIT_NULL
						: MPLS_LABEL_IPV6_EXPLICIT_NULL,
					0, 0, 1);
		bgp_set_valid_label(&label);
		num_labels = 1;
	}

	memset(&p, 0, sizeof(p));
	p.family = afi2family(afi);
	p.prefixlen = 0;

	/* Only do expensive string formatting if debug or trace is enabled. */
	if (bgp_debug_update(NULL, &p, subgrp->update_group, 0) ||
	    frrtrace_enabled(frr_bgp, upd_send_update_default_originate)) {
		attrstr[0] = '\0';

		bgp_dump_attr(attr, attrstr, sizeof(attrstr));

		if (addpath_capable)
			snprintf(tx_id_buf, sizeof(tx_id_buf), " with addpath ID %u",
				 BGP_ADDPATH_TX_ID_FOR_DEFAULT_ORIGINATE);
		else
			tx_id_buf[0] = '\0';

		/* Logging the attribute. */
		if (bgp_debug_update(NULL, &p, subgrp->update_group, 0))
			zlog_debug("u%" PRIu64 ":s%" PRIu64 " send UPDATE %pFX%s %s",
				   (SUBGRP_UPDGRP(subgrp))->id, subgrp->id, &p, tx_id_buf, attrstr);

		frrtrace(4, frr_bgp, upd_send_update_default_originate,
			 (SUBGRP_UPDGRP(subgrp))->id, subgrp->id, tx_id_buf, attrstr);
	} else {
		attrstr[0] = '\0';
		tx_id_buf[0] = '\0';
	}

	s = stream_new(peer->max_packet_size);

	/* Make BGP update packet. */
	bgp_packet_set_marker(s, BGP_MSG_UPDATE);

	/* Unfeasible Routes Length. */
	stream_putw(s, 0);

	/* Make place for total attribute length.  */
	pos = stream_get_endp(s);
	stream_putw(s, 0);
	total_attr_len = bgp_packet_attribute(NULL, peer, s, attr, &vecarr, &p, afi, safi, from,
					      NULL, &label, num_labels, 0, addpath_capable,
					      BGP_ADDPATH_TX_ID_FOR_DEFAULT_ORIGINATE, NULL, NULL,
					      false);

	/* Set Total Path Attribute Length. */
	stream_putw_at(s, pos, total_attr_len);

	/* NLRI set. */
	if (p.family == AF_INET && safi == SAFI_UNICAST
	    && !peer_cap_enhe(peer, afi, safi))
		bgp_attr_stream_put_prefix_addpath(s, &p, addpath_capable,
						   BGP_ADDPATH_TX_ID_FOR_DEFAULT_ORIGINATE);

	/* Set size. */
	bgp_packet_set_size(s);

	(void)bpacket_queue_add(SUBGRP_PKTQ(subgrp), s, &vecarr);
	subgroup_trigger_write(subgrp);

	if (!CHECK_FLAG(subgrp->sflags,
			SUBGRP_STATUS_PEER_DEFAULT_ORIGINATED)) {
		subgrp->scount++;
		SET_FLAG(subgrp->sflags, SUBGRP_STATUS_PEER_DEFAULT_ORIGINATED);
	}
}

void subgroup_default_withdraw_packet(struct update_subgroup *subgrp)
{
	struct peer *peer;
	struct stream *s;
	struct prefix p;
	unsigned long attrlen_pos = 0;
	unsigned long cp;
	bgp_size_t unfeasible_len;
	bgp_size_t total_attr_len = 0;
	size_t mp_start = 0;
	size_t mplen_pos = 0;
	afi_t afi;
	safi_t safi;
	bool addpath_capable = false;
	/* ' with addpath ID '          17
	 * max strlen of uint32       + 10
	 * +/- (just in case)         +  1
	 * null terminator            +  1
	 * ============================ 29 */
	char tx_id_buf[30] = {};

	if (DISABLE_BGP_ANNOUNCE)
		return;

	peer = SUBGRP_PEER(subgrp);
	afi = SUBGRP_AFI(subgrp);
	safi = SUBGRP_SAFI(subgrp);
	addpath_capable = bgp_addpath_encode_tx(peer, afi, safi);

	memset(&p, 0, sizeof(p));
	p.family = afi2family(afi);
	p.prefixlen = 0;

	if (addpath_capable)
		snprintf(tx_id_buf, sizeof(tx_id_buf), " with addpath ID %u",
			 BGP_ADDPATH_TX_ID_FOR_DEFAULT_ORIGINATE);

	if (bgp_debug_update(NULL, &p, subgrp->update_group, 0))
		zlog_debug("u%" PRIu64 ":s%" PRIu64
			   " send UPDATE %pFX%s -- unreachable",
			   (SUBGRP_UPDGRP(subgrp))->id, subgrp->id, &p,
			   tx_id_buf);

	frrtrace(3, frr_bgp, upd_send_withdraw_default_originate, (SUBGRP_UPDGRP(subgrp))->id,
		 subgrp->id, tx_id_buf);

	s = stream_new(peer->max_packet_size);

	/* Make BGP update packet. */
	bgp_packet_set_marker(s, BGP_MSG_UPDATE);

	/* Unfeasible Routes Length. */;
	cp = stream_get_endp(s);
	stream_putw(s, 0);

	/* Withdrawn Routes. */
	if (p.family == AF_INET && safi == SAFI_UNICAST
	    && !peer_cap_enhe(peer, afi, safi)) {
		bgp_attr_stream_put_prefix_addpath(s, &p, addpath_capable,
						   BGP_ADDPATH_TX_ID_FOR_DEFAULT_ORIGINATE);

		unfeasible_len = stream_get_endp(s) - cp - 2;

		/* Set unfeasible len.  */
		stream_putw_at(s, cp, unfeasible_len);

		/* Set total path attribute length. */
		stream_putw(s, 0);
	} else {
		attrlen_pos = stream_get_endp(s);
		stream_putw(s, 0);
		mp_start = stream_get_endp(s);
		mplen_pos = bgp_packet_mpunreach_start(s, afi, safi);
		bgp_packet_mpunreach_prefix(s, &p, afi, safi, NULL, NULL, 0, addpath_capable,
					    BGP_ADDPATH_TX_ID_FOR_DEFAULT_ORIGINATE, NULL, NULL);

		/* Set the mp_unreach attr's length */
		bgp_packet_mpunreach_end(s, mplen_pos);

		/* Set total path attribute length. */
		total_attr_len = stream_get_endp(s) - mp_start;
		stream_putw_at(s, attrlen_pos, total_attr_len);
	}

	bgp_packet_set_size(s);

	(void)bpacket_queue_add(SUBGRP_PKTQ(subgrp), s, NULL);
	subgroup_trigger_write(subgrp);

	if (CHECK_FLAG(subgrp->sflags, SUBGRP_STATUS_PEER_DEFAULT_ORIGINATED)) {
		subgrp->scount--;
		UNSET_FLAG(subgrp->sflags,
			   SUBGRP_STATUS_PEER_DEFAULT_ORIGINATED);
	}
}

static void
bpacket_vec_arr_inherit_attr_flags(struct bpacket_attr_vec_arr *vecarr,
				   enum bpacket_attr_vec_type type,
				   struct attr *attr)
{
	if (CHECK_FLAG(attr->rmap_change_flags,
		       BATTR_RMAP_NEXTHOP_PEER_ADDRESS))
		SET_FLAG(vecarr->entries[BGP_ATTR_VEC_NH].flags,
			 BPKT_ATTRVEC_FLAGS_RMAP_NH_PEER_ADDRESS);

	if (CHECK_FLAG(attr->rmap_change_flags, BATTR_RMAP_NEXTHOP_UNCHANGED))
		SET_FLAG(vecarr->entries[BGP_ATTR_VEC_NH].flags,
			 BPKT_ATTRVEC_FLAGS_RMAP_NH_UNCHANGED);

	if (CHECK_FLAG(attr->rmap_change_flags, BATTR_RMAP_IPV4_NHOP_CHANGED))
		SET_FLAG(vecarr->entries[BGP_ATTR_VEC_NH].flags,
			 BPKT_ATTRVEC_FLAGS_RMAP_IPV4_NH_CHANGED);

	if (CHECK_FLAG(attr->rmap_change_flags,
		       BATTR_RMAP_IPV6_GLOBAL_NHOP_CHANGED))
		SET_FLAG(vecarr->entries[BGP_ATTR_VEC_NH].flags,
			 BPKT_ATTRVEC_FLAGS_RMAP_IPV6_GNH_CHANGED);

	if (CHECK_FLAG(attr->rmap_change_flags, BATTR_RMAP_VPNV4_NHOP_CHANGED))
		SET_FLAG(vecarr->entries[BGP_ATTR_VEC_NH].flags,
			 BPKT_ATTRVEC_FLAGS_RMAP_VPNV4_NH_CHANGED);

	if (CHECK_FLAG(attr->rmap_change_flags,
		       BATTR_RMAP_VPNV6_GLOBAL_NHOP_CHANGED))
		SET_FLAG(vecarr->entries[BGP_ATTR_VEC_NH].flags,
			 BPKT_ATTRVEC_FLAGS_RMAP_VPNV6_GNH_CHANGED);

	if (CHECK_FLAG(attr->rmap_change_flags,
		       BATTR_RMAP_IPV6_LL_NHOP_CHANGED))
		SET_FLAG(vecarr->entries[BGP_ATTR_VEC_NH].flags,
			 BPKT_ATTRVEC_FLAGS_RMAP_IPV6_LNH_CHANGED);
}

/* Reset the Attributes vector array. The vector array is used to override
 * certain output parameters in the packet for a particular peer
 */
void bpacket_attr_vec_arr_reset(struct bpacket_attr_vec_arr *vecarr)
{
	int i;

	if (!vecarr)
		return;

	i = 0;
	while (i < BGP_ATTR_VEC_MAX) {
		vecarr->entries[i].flags = 0;
		vecarr->entries[i].offset = 0;
		i++;
	}
}

/* Setup a particular node entry in the vecarr */
void bpacket_attr_vec_arr_set_vec(struct bpacket_attr_vec_arr *vecarr,
				  enum bpacket_attr_vec_type type,
				  struct stream *s, struct attr *attr)
{
	if (!vecarr)
		return;
	assert(type < BGP_ATTR_VEC_MAX);

	SET_FLAG(vecarr->entries[type].flags, BPKT_ATTRVEC_FLAGS_UPDATED);
	vecarr->entries[type].offset = stream_get_endp(s);
	if (attr)
		bpacket_vec_arr_inherit_attr_flags(vecarr, type, attr);
}
