// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BGP slow peers
 *
 * The peers of an update subgroup are sent the same packets, which are built
 * once and kept in the packet queue of the subgroup until every peer has
 * taken them. That queue is short: when it is full, no packet is built until
 * the peer that is the furthest behind has taken one. One peer that does not
 * take what it is sent, because it is slow or because the path to it is,
 * holds back all the others that way, for as long as it is behind.
 *
 * This looks for such peers, and can move them to an update subgroup of
 * their own so that the others do not wait for them:
 *
 *   bgp slow-peer detection [threshold (1-3600)]
 *   bgp slow-peer split-update-group dynamic
 *
 * A peer is found slow when all of this is true:
 *
 * - Its output queue has been full for the threshold. That is the time that
 *   bgp_outq_full_update() counts as one time full: it does not start over
 *   when the queue is a few packets under the limit because some were
 *   written, and it ends when the queue is down to half of the limit. So
 *   this takes a limit that is many times what one write takes out of the
 *   queue (BGP_WRITE_PACKET_MAX) and what a peer can be ahead of another in
 *   its subgroup ("bgp default subgroup-pkt-queue-max"), as the default
 *   limit is: with a limit of a hundred packets, no peer is found slow.
 *
 * - It has packets left to take in an update subgroup that has other peers.
 *   A peer that is alone holds nobody back.
 *
 * - At most half of the peers of that subgroup have an output queue that is
 *   full. When most of them do, as when all of them are sent a lot at once,
 *   what is slow is not a peer.
 *
 * The peer is a slow peer from then on and until its output queue is down to
 * half of its limit, or until its session ends.
 *
 * With split-update-group dynamic, the slow peers of a subgroup are moved
 * out of it when the other peers of that subgroup wait for room in its
 * packet queue, see update_subgroup_split_slow_peers(). The slow peers that
 * a look finds in a subgroup are moved together, to one new subgroup, where
 * they are sent what they would have been at the pace of the slowest of
 * them. The peers of one subgroup are moved for each look, a second apart,
 * and there are BGP_SLOW_PEER_SPLIT_MAX subgroups of slow peers at most at
 * any time: each is a copy of the subgroup that its peers were in. Such a
 * subgroup is kept away from the others for as long as one of its peers is
 * slow, and is merged back like any subgroup is after that, when it has been
 * sent the same as the others. When some of its peers are not slow anymore
 * and wait for the ones that still are, those are moved again, to another
 * new subgroup, but not before the subgroup is as old as the threshold:
 * peers that were moved together often stop being slow one after the other.
 *
 * Nothing is looked at when no output queue is full, which is one mutex and
 * one comparison a second for a BGP instance that this is configured for.
 */

#include <zebra.h>

#include "frrevent.h"
#include "linklist.h"
#include "log.h"
#include "memory.h"
#include "frr_pthread.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_updgrp.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_slow_peer.h"

static void bgp_slow_peer_scan(struct event *event);

/* The detection is on for the BGP instance */
static bool bgp_slow_peer_enabled(const struct bgp *bgp)
{
	return bgp->slow_peer.detection || bgp->slow_peer.split;
}

bool bgp_slow_peer_is_split(const struct peer_af *paf)
{
	return paf->subgroup && CHECK_FLAG(paf->subgroup->flags, SUBGRP_FLAG_SLOW_PEER);
}

/*
 * The peer is not a slow peer anymore. The update subgroups that it was
 * moved to can be merged with the ones of the other peers again, when they
 * are sent the same, unless they have another peer that is still slow.
 */
static void bgp_slow_peer_unmark(struct peer *peer)
{
	struct peer_af *paf;
	int afidx;

	peer->slow_peer.slow = false;
	peer->slow_peer.last = bgp_outq_full_now();

	for (afidx = BGP_AF_START; afidx < BGP_AF_MAX; afidx++) {
		paf = peer->peer_af_array[afidx];
		if (!paf || !bgp_slow_peer_is_split(paf))
			continue;

		if (!update_subgroup_has_slow_peer(paf->subgroup))
			update_subgroup_trigger_merge_check(paf->subgroup, 0);
	}
}

void bgp_slow_peer_session_end(struct peer *peer)
{
	/* No log: the session went down, which is logged */
	if (peer->slow_peer.slow)
		bgp_slow_peer_unmark(peer);
}

/* Forget the slow peers of a BGP instance */
static void bgp_slow_peer_reset(struct bgp *bgp)
{
	struct listnode *node;
	struct peer *peer;

	if (bgp->peer) {
		for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {
			if (peer->slow_peer.slow)
				bgp_slow_peer_unmark(peer);
		}
	}

	bgp->slow_peer.marked = false;
	bgp->slow_peer.split_max_logged = false;
}

void bgp_slow_peer_config_update(struct bgp *bgp)
{
	if (!bgp_slow_peer_enabled(bgp)) {
		event_cancel(&bgp->slow_peer.t_scan);
		bgp_slow_peer_reset(bgp);
		return;
	}

	if (!event_is_scheduled(bgp->slow_peer.t_scan))
		event_add_timer(bm->master, bgp_slow_peer_scan, bgp, BGP_SLOW_PEER_SCAN_INTERVAL,
				&bgp->slow_peer.t_scan);
}

void bgp_slow_peer_stop(struct bgp *bgp)
{
	bgp->slow_peer.detection = false;
	bgp->slow_peer.split = false;
	bgp_slow_peer_config_update(bgp);
}

void bgp_slow_peer_count(uint32_t *slow, uint32_t *split)
{
	struct listnode *bnode, *node;
	struct peer_af *paf;
	struct peer *peer;
	struct bgp *bgp;
	int afidx;

	*slow = 0;
	*split = 0;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, bnode, bgp)) {
		for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {
			if (!peer->slow_peer.slow)
				continue;

			(*slow)++;

			for (afidx = BGP_AF_START; afidx < BGP_AF_MAX; afidx++) {
				paf = peer->peer_af_array[afidx];
				if (paf && bgp_slow_peer_is_split(paf)) {
					(*split)++;
					break;
				}
			}
		}
	}
}

void bgp_slow_peer_stats_reset(struct peer *peer)
{
	peer->slow_peer.count = 0;
	peer->slow_peer.split_count = 0;
	peer->slow_peer.last = 0;
}

void bgp_slow_peer_summary_reset(void)
{
	memset(&bm->slow_peer, 0, sizeof(bm->slow_peer));
}

/*
 * Whether the peers of a subgroup that have an output queue that is full, as
 * the scan that is going on counted them, are not most of its peers.
 */
static bool bgp_slow_peer_minority(const struct bgp *bgp, const struct update_subgroup *subgrp)
{
	uint32_t runs = 0;

	if (subgrp->slow_scan == bgp->slow_peer.scan)
		runs = subgrp->slow_scan_runs;

	return runs * 2 <= (uint32_t)subgrp->peer_count;
}

/*
 * The address family that a peer whose output queue is full holds back other
 * peers in: it has packets left to take in a subgroup that it shares with
 * peers that, for most of them, take what they are sent.
 */
static struct peer_af *bgp_slow_peer_holds_back(const struct bgp *bgp, struct peer *peer)
{
	struct update_subgroup *subgrp;
	struct peer_af *paf;
	int afidx;

	for (afidx = BGP_AF_START; afidx < BGP_AF_MAX; afidx++) {
		paf = peer->peer_af_array[afidx];
		if (!paf)
			continue;

		subgrp = paf->subgroup;
		if (!subgrp || subgrp->peer_count < 2)
			continue;

		if (!paf->next_pkt_to_send || !paf->next_pkt_to_send->buffer)
			continue;

		if (bgp_slow_peer_minority(bgp, subgrp))
			return paf;
	}

	return NULL;
}

/*
 * Whether a peer of a subgroup of slow peers is not slow anymore: it goes at
 * the pace of the peers of that subgroup that still are.
 */
static bool bgp_slow_peer_subgrp_has_recovered(const struct update_subgroup *subgrp)
{
	struct peer_af *paf;

	SUBGRP_FOREACH_PEER (subgrp, paf) {
		if (!paf->peer->slow_peer.slow)
			return true;
	}

	return false;
}

/* The peer is found slow, because of the given address family */
static void bgp_slow_peer_mark(struct peer *peer, struct peer_af *paf)
{
	struct update_subgroup *subgrp = paf->subgroup;
	uint64_t run_usec = peer->slow_peer.run_usec;

	peer->slow_peer.slow = true;
	peer->slow_peer.since = bgp_outq_full_now();
	peer->slow_peer.count++;
	bm->slow_peer.count++;

	zlog_info("%pBP: slow peer, its output queue has been full for %" PRIu64 ".%03" PRIu64
		  " seconds and it is behind in %s update subgroup u%" PRIu64 ":s%" PRIu64
		  " that has %d other peers",
		  peer, run_usec / 1000000, run_usec / 1000 % 1000,
		  get_afi_safi_str(paf->afi, paf->safi, false), subgrp->update_group->id,
		  subgrp->id, subgrp->peer_count - 1);
}

/*
 * Move the slow peers of the subgroup of the given one, which is one of
 * them, out of the subgroup that they hold back.
 */
static void bgp_slow_peer_split(struct peer_af *first)
{
	struct update_subgroup *subgrp = first->subgroup;
	uint64_t updgrp_id = subgrp->update_group->id;
	uint64_t subgrp_id = subgrp->id;
	unsigned int advs, pkts, count = 0, i;
	struct peer_af *paf, **pafs;
	int64_t start, usec;
	int others;

	pafs = XCALLOC(MTYPE_TMP, subgrp->peer_count * sizeof(*pafs));
	SUBGRP_FOREACH_PEER (subgrp, paf) {
		if (paf->peer->slow_peer.slow && update_subgroup_split_slow_peer_ready(paf))
			pafs[count++] = paf;
	}
	others = subgrp->peer_count - count;

	start = bgp_outq_full_now();

	/* The subgroup that the peers were in may be gone after this */
	subgrp = update_subgroup_split_slow_peers(pafs, count, &advs, &pkts);

	usec = bgp_outq_full_now() - start;

	for (i = 0; i < count; i++) {
		pafs[i]->peer->slow_peer.split_count++;
		bm->slow_peer.split_count++;

		zlog_info("%pBP: slow peer moved out of %s update subgroup u%" PRIu64 ":s%" PRIu64
			  ", into s%" PRIu64,
			  pafs[i]->peer, get_afi_safi_str(first->afi, first->safi, false),
			  updgrp_id, subgrp_id, subgrp->id);
	}

	zlog_info("%u slow peer%s moved out of %s update subgroup u%" PRIu64 ":s%" PRIu64
		  " that has %d other peers, into s%" PRIu64
		  ": %u routes advertised, %u to advertise or withdraw, %u packets, in %" PRId64
		  ".%03" PRId64 " ms",
		  count, count == 1 ? "" : "s", get_afi_safi_str(first->afi, first->safi, false),
		  updgrp_id, subgrp_id, others, subgrp->id, subgrp->adj_count, advs, pkts,
		  usec / 1000, usec % 1000);

	XFREE(MTYPE_TMP, pafs);
}

/*
 * Look for peers that became slow and for slow peers that are not anymore,
 * every BGP_SLOW_PEER_SCAN_INTERVAL seconds.
 */
static void bgp_slow_peer_scan(struct event *event)
{
	struct bgp *bgp = EVENT_ARG(event);
	uint64_t threshold_usec = (uint64_t)bgp->slow_peer.threshold * 1000000;
	struct peer_af *paf, *split_paf = NULL;
	struct update_subgroup *subgrp;
	struct bgp_slow_peer *sp;
	struct listnode *node;
	uint32_t split = 0;
	bool marked = false;
	struct peer *peer;
	uint64_t run_usec;
	uint32_t runs;
	time_t age;
	int afidx;

	event_add_timer(bm->master, bgp_slow_peer_scan, bgp, BGP_SLOW_PEER_SCAN_INTERVAL,
			&bgp->slow_peer.t_scan);

	/*
	 * A peer becomes slow with an output queue that is full, and stops
	 * being slow without: there is nothing to look at when no output
	 * queue is full and no peer is slow, which is how it is most of the
	 * time.
	 */
	frr_with_mutex (&bm->outq_full_mtx) {
		runs = bm->outq_full.runs;
	}

	if (!runs && !bgp->slow_peer.marked)
		return;

	/* Subgroups that were not counted in this scan have another number */
	if (++bgp->slow_peer.scan == 0)
		bgp->slow_peer.scan = 1;

	/*
	 * First, for how long the output queue of each peer has been full, and
	 * for each subgroup how many of its peers have an output queue that
	 * is full.
	 */
	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {
		sp = &peer->slow_peer;
		sp->run_usec = 0;

		if (!peer_established(peer->connection))
			continue;

		sp->run_usec = bgp_outq_full_run(peer->connection);
		if (!sp->run_usec)
			continue;

		for (afidx = BGP_AF_START; afidx < BGP_AF_MAX; afidx++) {
			paf = peer->peer_af_array[afidx];
			if (!paf || !paf->subgroup)
				continue;

			subgrp = paf->subgroup;
			if (subgrp->slow_scan != bgp->slow_peer.scan) {
				subgrp->slow_scan = bgp->slow_peer.scan;
				subgrp->slow_scan_runs = 0;
			}
			subgrp->slow_scan_runs++;
		}
	}

	/* Then, what that says about each peer */
	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {
		sp = &peer->slow_peer;

		if (!peer_established(peer->connection)) {
			/* bgp_slow_peer_session_end() did this already */
			if (sp->slow)
				bgp_slow_peer_unmark(peer);
			continue;
		}

		if (sp->slow && !sp->run_usec) {
			run_usec = bgp_outq_full_now() - sp->since;
			bgp_slow_peer_unmark(peer);
			zlog_info("%pBP: not a slow peer anymore, after %" PRIu64 ".%03" PRIu64
				  " seconds",
				  peer, run_usec / 1000000, run_usec / 1000 % 1000);
		} else if (!sp->slow && sp->run_usec >= threshold_usec) {
			paf = bgp_slow_peer_holds_back(bgp, peer);
			if (paf)
				bgp_slow_peer_mark(peer, paf);
		}

		if (!sp->slow)
			continue;

		marked = true;

		/*
		 * A slow peer: are there peers waiting for it? In the
		 * subgroup that it was in when it was found, those are the
		 * other peers. In a subgroup of slow peers that it was moved
		 * to, those are the peers that are not slow anymore, and
		 * they wait for the threshold too. The subgroup of the one
		 * that has been behind for the longest is the one that its
		 * slow peers are moved out of, one subgroup for each scan.
		 */
		for (afidx = BGP_AF_START; afidx < BGP_AF_MAX; afidx++) {
			paf = peer->peer_af_array[afidx];
			if (!paf)
				continue;

			if (bgp_slow_peer_is_split(paf)) {
				subgrp = paf->subgroup;
				if (subgrp->slow_scan_split != bgp->slow_peer.scan) {
					subgrp->slow_scan_split = bgp->slow_peer.scan;
					split++;
				}

				age = monotime(NULL) - subgrp->uptime;
				if (!bgp->slow_peer.split ||
				    !update_subgroup_split_slow_peer_ready(paf) ||
				    age < (time_t)bgp->slow_peer.threshold ||
				    !bgp_slow_peer_subgrp_has_recovered(subgrp))
					continue;
			} else if (!bgp->slow_peer.split ||
				   !update_subgroup_split_slow_peer_ready(paf) ||
				   !bgp_slow_peer_minority(bgp, paf->subgroup)) {
				continue;
			}

			if (!split_paf || sp->run_usec > split_paf->peer->slow_peer.run_usec)
				split_paf = paf;
		}
	}

	bgp->slow_peer.marked = marked;

	if (split < BGP_SLOW_PEER_SPLIT_MAX)
		bgp->slow_peer.split_max_logged = false;

	if (!split_paf)
		return;

	/*
	 * Moving slow peers out of a subgroup of slow peers leaves that one
	 * without a slow peer most of the time: it is not one more.
	 */
	if (split >= BGP_SLOW_PEER_SPLIT_MAX && !bgp_slow_peer_is_split(split_paf)) {
		if (!bgp->slow_peer.split_max_logged)
			zlog_info("%pBP: slow peer left in its %s update subgroup, there are %u update subgroups of slow peers already",
				  split_paf->peer,
				  get_afi_safi_str(split_paf->afi, split_paf->safi, false), split);
		bgp->slow_peer.split_max_logged = true;
		return;
	}

	bgp_slow_peer_split(split_paf);
}
