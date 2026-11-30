/*
 * bgp_rt_tracker.c — Per-peer Route Target tracker for EVPN
 *
 * Learns which RTs each peer advertises: the ones of each of its routes that
 * is in the EVPN table, whether it is the best path or not, from the hooks
 * that tell when a path is added, removed, or gets other attributes.
 * Maintains a per-peer hash of RT sets with refcounts, logs transitions
 * (peer joins/leaves an RT) when debug is enabled.
 *
 * RTs are classified into two buckets:
 *   - VPC RTs:     local-admin >= vpc_threshold (default 1001)
 *   - General RTs: local-admin <  vpc_threshold
 *
 * The same is kept by route target, to tell which peers announce one: see
 * "show rt-tracker rt".
 *
 * Copyright (C) 2026 Nick Bouliane
 */

#include <zebra.h>

#include "command.h"
#include "memory.h"
#include "log.h"
#include "vty.h"
#include "hash.h"
#include "jhash.h"
#include "typesafe.h"
#include "sockunion.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_rt_tracker.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn_private.h"

#ifndef VTYSH_EXTRACT_PL
#include "bgpd/bgp_rt_tracker_clippy.c"
#endif

DEFINE_MGROUP(RT_TRACKER, "RT Tracker");
DEFINE_MTYPE_STATIC(RT_TRACKER, RT_TRACKER_ENTRY, "RT tracker peer entry");
DEFINE_MTYPE_STATIC(RT_TRACKER, RT_TRACKER_SLOTS, "RT tracker RT slots");
DEFINE_MTYPE_STATIC(RT_TRACKER, RT_TRACKER_RT, "RT tracker route target");
DEFINE_MTYPE_STATIC(RT_TRACKER, RT_TRACKER_RT_PEER, "RT tracker route target peer");

/* ===================================================================
 * Configuration
 * =================================================================== */

static bool rt_tracker_debug;
static uint32_t rt_tracker_vpc_threshold = 1001;
static bool rt_tracker_cli_installed;

/* ===================================================================
 * Data Structures
 * =================================================================== */

/*
 * A route target. What is before the colon, the global administrator, is an
 * AS number or an IPv4 address, in host byte order; the type tells which, it
 * is how the route target is encoded: ECOMMUNITY_ENCODE_AS, _IP or _AS4. What
 * is after the colon is the local administrator.
 */
struct rt_key {
	uint32_t local_admin;	/* e.g. 1002 */
	uint32_t global_admin;	/* e.g. 182 */
	uint8_t type;
};

/* "255.255.255.255:65535", "65535:4294967295" */
#define RT_KEY_STRLEN 24

struct rt_slot {
	struct rt_key rt;
	uint32_t refcount;		/* number of routes carrying this RT */
};

struct peer_rt_entry {
	struct peer *peer;

	/* VPC RTs (local-admin >= vpc_threshold) */
	uint32_t vpc_count;
	uint32_t vpc_alloc;
	struct rt_slot *vpc_rts;

	/* General RTs (local-admin < vpc_threshold) */
	uint32_t gen_count;
	uint32_t gen_alloc;
	struct rt_slot *gen_rts;

	time_t first_seen;
};

static struct hash *peer_rt_hash;

/*
 * The index by route target: for each route target that a peer has a slot
 * for, the peers that have one. It is what the slots of the peers tell, the
 * other way around: a peer is added to a route target when it gets a slot for
 * it, and removed from it when the slot is.
 *
 * The route targets are sorted by local administrator first, so that the ones
 * that have the same, whatever is before the colon, follow each other.
 */
PREDECL_RBTREE_UNIQ(rt_node_peers);
PREDECL_RBTREE_UNIQ(rt_nodes);

struct rt_node_peer {
	struct rt_node_peers_item item;
	struct peer_rt_entry *entry;
};

struct rt_node {
	struct rt_nodes_item item;
	struct rt_key rt;
	struct rt_node_peers_head peers;
};

static int rt_key_cmp(const struct rt_key *a, const struct rt_key *b)
{
	if (a->local_admin != b->local_admin)
		return a->local_admin < b->local_admin ? -1 : 1;
	if (a->type != b->type)
		return a->type < b->type ? -1 : 1;
	if (a->global_admin != b->global_admin)
		return a->global_admin < b->global_admin ? -1 : 1;
	return 0;
}

static int rt_node_peer_cmp(const struct rt_node_peer *a, const struct rt_node_peer *b)
{
	if (a->entry != b->entry)
		return a->entry < b->entry ? -1 : 1;
	return 0;
}

static int rt_node_cmp(const struct rt_node *a, const struct rt_node *b)
{
	return rt_key_cmp(&a->rt, &b->rt);
}

DECLARE_RBTREE_UNIQ(rt_node_peers, struct rt_node_peer, item, rt_node_peer_cmp);
DECLARE_RBTREE_UNIQ(rt_nodes, struct rt_node, item, rt_node_cmp);

static struct rt_nodes_head rt_index;

/* ===================================================================
 * Hash helpers
 * =================================================================== */

static unsigned int peer_rt_hash_key(const void *p)
{
	const struct peer_rt_entry *e = p;

	return jhash_1word((uintptr_t)e->peer, 0x52545452);
}

static bool peer_rt_hash_cmp(const void *a, const void *b)
{
	const struct peer_rt_entry *ea = a;
	const struct peer_rt_entry *eb = b;

	return ea->peer == eb->peer;
}

static void *peer_rt_hash_alloc(void *data)
{
	struct peer_rt_entry *src = data;
	struct peer_rt_entry *entry;

	entry = XCALLOC(MTYPE_RT_TRACKER_ENTRY, sizeof(*entry));

	/*
	 * A peer is tracked as long as one of its routes is, and each of its
	 * paths holds it. It is held here too, not to be left with a peer
	 * that is freed if a route was not counted down.
	 */
	entry->peer = peer_lock(src->peer);
	entry->first_seen = monotime(NULL);
	return entry;
}

static struct peer_rt_entry *peer_rt_lookup(struct peer *peer, bool create)
{
	struct peer_rt_entry lookup = { .peer = peer };

	if (create)
		return hash_get(peer_rt_hash, &lookup, peer_rt_hash_alloc);
	else
		return hash_lookup(peer_rt_hash, &lookup);
}

/* ===================================================================
 * Index by route target
 * =================================================================== */

static const char *rt_key2str(const struct rt_key *rt, char *buf, size_t len)
{
	if (rt->type == ECOMMUNITY_ENCODE_IP) {
		struct in_addr ip = { .s_addr = htonl(rt->global_admin) };

		snprintfrr(buf, len, "%pI4:%u", &ip, rt->local_admin);
	} else {
		snprintfrr(buf, len, "%u:%u", rt->global_admin, rt->local_admin);
	}

	return buf;
}

static void rt_index_add_peer(const struct rt_key *rt, struct peer_rt_entry *entry)
{
	struct rt_node node_ref = { .rt = *rt };
	struct rt_node *node;
	struct rt_node_peer *np;

	node = rt_nodes_find(&rt_index, &node_ref);
	if (!node) {
		node = XCALLOC(MTYPE_RT_TRACKER_RT, sizeof(*node));
		node->rt = *rt;
		rt_node_peers_init(&node->peers);
		rt_nodes_add(&rt_index, node);
	}

	np = XCALLOC(MTYPE_RT_TRACKER_RT_PEER, sizeof(*np));
	np->entry = entry;

	/* Not expected: a peer has one slot at most for a route target */
	if (rt_node_peers_add(&node->peers, np))
		XFREE(MTYPE_RT_TRACKER_RT_PEER, np);
}

static void rt_index_del_peer(const struct rt_key *rt, struct peer_rt_entry *entry)
{
	struct rt_node node_ref = { .rt = *rt };
	struct rt_node_peer np_ref = { .entry = entry };
	struct rt_node *node;
	struct rt_node_peer *np;

	node = rt_nodes_find(&rt_index, &node_ref);
	if (!node)
		return;

	np = rt_node_peers_find(&node->peers, &np_ref);
	if (np) {
		rt_node_peers_del(&node->peers, np);
		XFREE(MTYPE_RT_TRACKER_RT_PEER, np);
	}

	if (!rt_node_peers_count(&node->peers)) {
		rt_nodes_del(&rt_index, node);
		rt_node_peers_fini(&node->peers);
		XFREE(MTYPE_RT_TRACKER_RT, node);
	}
}

/* ===================================================================
 * Sorted RT slot array operations (binary search + insert)
 * =================================================================== */

static struct rt_slot *rt_slot_find(struct rt_slot *slots, uint32_t count,
				    const struct rt_key *rt, uint32_t *pos)
{
	uint32_t lo = 0, hi = count;

	while (lo < hi) {
		uint32_t mid = lo + (hi - lo) / 2;
		int cmp = rt_key_cmp(&slots[mid].rt, rt);

		if (cmp == 0) {
			if (pos)
				*pos = mid;
			return &slots[mid];
		}
		if (cmp < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	if (pos)
		*pos = lo;
	return NULL;
}

static void rt_slot_insert(struct rt_slot **slots, uint32_t *count,
			   uint32_t *alloc, uint32_t pos,
			   const struct rt_key *rt)
{
	if (*count >= *alloc) {
		*alloc = *alloc ? *alloc * 2 : 4;
		*slots = XREALLOC(MTYPE_RT_TRACKER_SLOTS, *slots,
				  *alloc * sizeof(struct rt_slot));
	}

	/* shift right to make room */
	if (pos < *count)
		memmove(&(*slots)[pos + 1], &(*slots)[pos],
			(*count - pos) * sizeof(struct rt_slot));

	(*slots)[pos].rt = *rt;
	(*slots)[pos].refcount = 1;
	(*count)++;
}

static void rt_slot_remove(struct rt_slot *slots, uint32_t *count, uint32_t pos)
{
	if (pos < *count - 1)
		memmove(&slots[pos], &slots[pos + 1],
			(*count - pos - 1) * sizeof(struct rt_slot));
	(*count)--;
}

/*
 * The slot of a peer for a route target, and which of its two arrays it is
 * in. Without one, where it is to be put.
 *
 * It is looked for in the other array too: the threshold may not be what it
 * was when the slot was put where it is, and a peer is to have one slot at
 * most for a route target, as the index by route target has it once.
 */
static struct rt_slot *peer_rt_slot_find(struct peer_rt_entry *entry, const struct rt_key *rt,
					 bool *vpc, uint32_t *pos)
{
	bool want_vpc = (rt->local_admin >= rt_tracker_vpc_threshold);
	struct rt_slot *slot;
	uint32_t other_pos;

	*vpc = want_vpc;
	if (want_vpc)
		slot = rt_slot_find(entry->vpc_rts, entry->vpc_count, rt, pos);
	else
		slot = rt_slot_find(entry->gen_rts, entry->gen_count, rt, pos);
	if (slot)
		return slot;

	if (want_vpc)
		slot = rt_slot_find(entry->gen_rts, entry->gen_count, rt, &other_pos);
	else
		slot = rt_slot_find(entry->vpc_rts, entry->vpc_count, rt, &other_pos);
	if (slot) {
		*vpc = !want_vpc;
		*pos = other_pos;
	}

	return slot;
}

/* The peer is no longer tracked: out of the index, and freed */
static void peer_rt_entry_free(struct peer_rt_entry *entry, bool unlock)
{
	uint32_t i;

	for (i = 0; i < entry->vpc_count; i++)
		rt_index_del_peer(&entry->vpc_rts[i].rt, entry);
	for (i = 0; i < entry->gen_count; i++)
		rt_index_del_peer(&entry->gen_rts[i].rt, entry);

	if (unlock)
		peer_unlock(entry->peer);

	XFREE(MTYPE_RT_TRACKER_SLOTS, entry->vpc_rts);
	XFREE(MTYPE_RT_TRACKER_SLOTS, entry->gen_rts);
	XFREE(MTYPE_RT_TRACKER_ENTRY, entry);
}

/* ===================================================================
 * RT extraction from ecommunity
 *
 * RT layout in ecommunity_val (8 bytes):
 *   ENCODE_AS  (0x00): [type][subtype][AS:2bytes][val:4bytes]
 *   ENCODE_IP  (0x01): [type][subtype][IP:4bytes][val:2bytes]
 *   ENCODE_AS4 (0x02): [type][subtype][AS:4bytes][val:2bytes]
 *
 * We extract:
 *   - global_admin: the AS or IP part
 *   - local_admin:  the numeric value (the VNI-related part)
 * =================================================================== */

static bool parse_rt_from_ecom_val(const uint8_t *pnt, struct rt_key *out)
{
	uint8_t type = pnt[0] & ~ECOMMUNITY_FLAG_NON_TRANSITIVE;
	uint8_t sub_type = pnt[1];

	if (sub_type != ECOMMUNITY_ROUTE_TARGET)
		return false;

	out->type = type;

	switch (type) {
	case ECOMMUNITY_ENCODE_AS:
		out->global_admin = (pnt[2] << 8) | pnt[3];
		out->local_admin = ((uint32_t)pnt[4] << 24) |
				   ((uint32_t)pnt[5] << 16) |
				   ((uint32_t)pnt[6] << 8) | pnt[7];
		return true;
	case ECOMMUNITY_ENCODE_IP:
		out->global_admin = ((uint32_t)pnt[2] << 24) |
				    ((uint32_t)pnt[3] << 16) |
				    ((uint32_t)pnt[4] << 8) | pnt[5];
		out->local_admin = (pnt[6] << 8) | pnt[7];
		return true;
	case ECOMMUNITY_ENCODE_AS4:
		out->global_admin = ((uint32_t)pnt[2] << 24) |
				    ((uint32_t)pnt[3] << 16) |
				    ((uint32_t)pnt[4] << 8) | pnt[5];
		out->local_admin = (pnt[6] << 8) | pnt[7];
		return true;
	}
	return false;
}

/* ===================================================================
 * Core logic: process one RT for a peer (announce or withdraw)
 * =================================================================== */

static void rt_tracker_process_rt(struct peer_rt_entry *entry,
				  struct peer *peer,
				  const struct rt_key *rt,
				  bool is_announce)
{
	struct rt_slot **slots;
	uint32_t *count, *alloc;
	const char *bucket_name;
	char buf[RT_KEY_STRLEN];
	struct rt_slot *slot;
	uint32_t pos;
	bool vpc;

	slot = peer_rt_slot_find(entry, rt, &vpc, &pos);

	if (vpc) {
		slots = &entry->vpc_rts;
		count = &entry->vpc_count;
		alloc = &entry->vpc_alloc;
		bucket_name = "VPC";
	} else {
		slots = &entry->gen_rts;
		count = &entry->gen_count;
		alloc = &entry->gen_alloc;
		bucket_name = "general";
	}

	if (is_announce) {
		if (slot) {
			slot->refcount++;
		} else {
			rt_slot_insert(slots, count, alloc, pos, rt);
			rt_index_add_peer(rt, entry);
			if (rt_tracker_debug)
				zlog_debug("RT-TRACKER: peer %s joined %s RT %s", peer->host,
					   bucket_name, rt_key2str(rt, buf, sizeof(buf)));
		}
	} else {
		/* withdraw */
		if (!slot)
			return;
		slot->refcount--;
		if (slot->refcount == 0) {
			if (rt_tracker_debug)
				zlog_debug("RT-TRACKER: peer %s left %s RT %s", peer->host,
					   bucket_name, rt_key2str(rt, buf, sizeof(buf)));
			rt_slot_remove(*slots, count, pos);
			rt_index_del_peer(rt, entry);
		}
	}
}

/* ===================================================================
 * Hooks: a path is added, removed, or gets other attributes
 * =================================================================== */

/*
 * What is tracked is each route that a peer announces and that is accepted:
 * its path in the EVPN table, whether it is the best one or not, from when it
 * is added to when it is removed. A route that is withdrawn is removed once
 * the withdraw is processed, and the routes of a peer that goes down are when
 * they are cleared: the ones that are kept as stale for a graceful restart
 * stay tracked.
 *
 * Only type-5 (IP prefix) routes, and not the ones that are originated here
 * nor the copies of routes that are imported in the table of a VNI.
 */
static bool rt_tracker_path_is_tracked(struct bgp_dest *dest, struct bgp_path_info *pi)
{
	const struct bgp_table *table = bgp_dest_table(dest);
	const struct prefix_evpn *evp;

	if (!peer_rt_hash)
		return false;

	if (!table || table->afi != AFI_L2VPN || table->safi != SAFI_EVPN)
		return false;

	if (pi->sub_type != BGP_ROUTE_NORMAL || !pi->peer || !pi->attr)
		return false;

	/* Skip self-originated */
	if (pi->peer == pi->peer->bgp->peer_self)
		return false;

	evp = (const struct prefix_evpn *)bgp_dest_get_prefix(dest);

	return evp->prefix.route_type == BGP_EVPN_IP_PREFIX_ROUTE;
}

/* Count a route of a peer for each of its route targets, or no longer */
static void rt_tracker_count(struct peer *peer, const struct ecommunity *ecom, bool is_announce)
{
	struct peer_rt_entry *entry;
	uint32_t i;

	if (!ecom || !ecom->size)
		return;

	entry = peer_rt_lookup(peer, is_announce);
	if (!entry)
		return;

	/* Walk all extended communities, process each RT */
	for (i = 0; i < ecom->size; i++) {
		const uint8_t *pnt = ecom->val + (i * ecom->unit_size);
		struct rt_key rt;

		if (!parse_rt_from_ecom_val(pnt, &rt))
			continue;

		rt_tracker_process_rt(entry, peer, &rt, is_announce);
	}

	/* A peer is tracked as long as it has a route with a route target */
	if (!entry->vpc_count && !entry->gen_count) {
		hash_release(peer_rt_hash, entry);
		peer_rt_entry_free(entry, true);
	}
}

/* Hook bgp_snmp_update_stats: a path is added to a table, or removed from it */
static int rt_tracker_path_update(struct bgp_dest *dest, struct bgp_path_info *pi, bool added)
{
	if (!rt_tracker_path_is_tracked(dest, pi))
		return 0;

	rt_tracker_count(pi->peer, bgp_attr_get_ecommunity(pi->attr), added);

	return 0;
}

/*
 * Hook bgp_path_attr_change: a peer sends a route again with other
 * attributes, and they replace the ones of its path, which is neither removed
 * nor added. The path has the old ones still.
 */
static int rt_tracker_path_attr_change(struct bgp_dest *dest, struct bgp_path_info *pi,
				       struct attr *attr_new)
{
	struct ecommunity *old_ecom, *new_ecom;

	if (!rt_tracker_path_is_tracked(dest, pi))
		return 0;

	old_ecom = bgp_attr_get_ecommunity(pi->attr);
	new_ecom = bgp_attr_get_ecommunity(attr_new);

	/* Both are interned: the same extended communities are one pointer */
	if (old_ecom == new_ecom)
		return 0;

	/*
	 * The new ones first, for a route target that is in both not to come
	 * and go, and the peer with it if it has no other route.
	 */
	rt_tracker_count(pi->peer, new_ecom, true);
	rt_tracker_count(pi->peer, old_ecom, false);

	return 0;
}

/* ===================================================================
 * Show commands
 * =================================================================== */

static void rt_tracker_show_entry(struct vty *vty, struct peer_rt_entry *entry,
				  bool detail)
{
	char uptime[BGP_UPTIME_LEN];
	char buf[RT_KEY_STRLEN];
	uint32_t i;

	peer_uptime(entry->first_seen, uptime, sizeof(uptime), false, NULL);

	vty_out(vty, "  Peer %s (tracked since %s)\n",
		entry->peer->host, uptime);

	if (entry->vpc_count > 0) {
		vty_out(vty, "    VPC RTs:");
		for (i = 0; i < entry->vpc_count; i++) {
			struct rt_slot *s = &entry->vpc_rts[i];

			vty_out(vty, " %s", rt_key2str(&s->rt, buf, sizeof(buf)));
			if (detail)
				vty_out(vty, "(%u routes)", s->refcount);
		}
		vty_out(vty, "\n");
	}

	if (entry->gen_count > 0) {
		vty_out(vty, "    General RTs:");
		for (i = 0; i < entry->gen_count; i++) {
			struct rt_slot *s = &entry->gen_rts[i];

			vty_out(vty, " %s", rt_key2str(&s->rt, buf, sizeof(buf)));
			if (detail)
				vty_out(vty, "(%u routes)", s->refcount);
		}
		vty_out(vty, "\n");
	}

	if (entry->vpc_count == 0 && entry->gen_count == 0)
		vty_out(vty, "    No RTs tracked\n");
}

struct rt_tracker_show_ctx {
	struct vty *vty;
	bool detail;
	uint32_t count;
};

static void rt_tracker_show_iter(struct hash_bucket *hb, void *arg)
{
	struct peer_rt_entry *entry = hb->data;
	struct rt_tracker_show_ctx *ctx = arg;

	rt_tracker_show_entry(ctx->vty, entry, ctx->detail);
	ctx->count++;
}

DEFUN(show_rt_tracker,
      show_rt_tracker_cmd,
      "show rt-tracker [detail]",
      SHOW_STR
      "Per-peer Route Target tracker\n"
      "Show route counts per RT\n")
{
	struct rt_tracker_show_ctx ctx = {
		.vty = vty,
		.detail = (argc > 2),
		.count = 0,
	};

	if (!peer_rt_hash) {
		vty_out(vty, "RT tracker not initialized\n");
		return CMD_SUCCESS;
	}

	vty_out(vty, "RT Tracker (VPC threshold: local-admin >= %u)\n",
		rt_tracker_vpc_threshold);
	hash_iterate(peer_rt_hash, rt_tracker_show_iter, &ctx);
	vty_out(vty, "Total: %u tracked peers\n", ctx.count);

	return CMD_SUCCESS;
}

DEFPY(show_rt_tracker_peer,
      show_rt_tracker_peer_cmd,
      "show rt-tracker peer A.B.C.D$addr [detail$detail]",
      SHOW_STR
      "Per-peer Route Target tracker\n"
      "Show specific peer\n"
      "Peer IPv4 address\n"
      "Show route counts per RT\n")
{
	struct peer_rt_entry *entry;
	struct peer *peer;
	struct bgp *bgp;

	if (!peer_rt_hash) {
		vty_out(vty, "RT tracker not initialized\n");
		return CMD_SUCCESS;
	}

	bgp = bgp_get_evpn();
	if (!bgp) {
		vty_out(vty, "No EVPN BGP instance\n");
		return CMD_SUCCESS;
	}

	peer = NULL;
	{
		struct peer *p;
		struct listnode *n;

		for (ALL_LIST_ELEMENTS_RO(bgp->peer, n, p)) {
			if (p->connection->su.sa.sa_family == AF_INET &&
			    IPV4_ADDR_SAME(&p->connection->su.sin.sin_addr, &addr)) {
				peer = p;
				break;
			}
		}
	}

	if (!peer) {
		vty_out(vty, "Peer %pI4 not found\n", &addr);
		return CMD_SUCCESS;
	}

	entry = peer_rt_lookup(peer, false);
	if (!entry) {
		vty_out(vty, "No RT tracking data for peer %pI4\n", &addr);
		return CMD_SUCCESS;
	}

	vty_out(vty, "RT Tracker (VPC threshold: local-admin >= %u)\n",
		rt_tracker_vpc_threshold);
	rt_tracker_show_entry(vty, entry, !!detail);

	return CMD_SUCCESS;
}

/*
 * The route target that a command was given: "A.B.C.D:MN", "AA:NN", or "*:NN"
 * for any route target that has NN after the colon, as "route-target import"
 * and "show bgp l2vpn evpn rt" have it. With a wildcard, the local
 * administrator only is set.
 */
static bool rt_tracker_str2rt(const char *str, struct rt_key *rt, bool *wildcard)
{
	char buf[64];
	struct ecommunity *ecom;
	bool ok;

	*wildcard = (str[0] == '*');

	/* Nothing after the colon is parsed as 0, which was not asked for */
	if (*wildcard && (str[1] != ':' || !isdigit((unsigned char)str[2])))
		return false;

	/* A number without a colon is parsed as "0:0", which was not asked for */
	if (!strchr(str, ':'))
		return false;

	if (strlcpy(buf, str, sizeof(buf)) >= sizeof(buf))
		return false;

	/* Parsed as "0:NN", to keep the number */
	if (*wildcard)
		buf[0] = '0';

	ecom = ecommunity_str2com(buf, ECOMMUNITY_ROUTE_TARGET, 0);
	if (!ecom)
		return false;

	ok = (ecom->size == 1 && ecom->unit_size == ECOMMUNITY_SIZE &&
	      parse_rt_from_ecom_val(ecom->val, rt));
	ecommunity_free(&ecom);

	return ok;
}

/* By address, which is what is displayed for most peers */
static int rt_tracker_show_peer_cmp(const void *a, const void *b)
{
	const struct peer *pa = (*(struct rt_node_peer *const *)a)->entry->peer;
	const struct peer *pb = (*(struct rt_node_peer *const *)b)->entry->peer;
	int ret;

	ret = sockunion_cmp(&pa->connection->su, &pb->connection->su);
	if (ret)
		return ret;

	return strcmp(pa->host, pb->host);
}

static void rt_tracker_show_rt_node(struct vty *vty, struct rt_node *node, bool detail)
{
	size_t count = rt_node_peers_count(&node->peers);
	struct rt_node_peer **sorted;
	struct rt_node_peer *np;
	char buf[RT_KEY_STRLEN];
	size_t i = 0;

	vty_out(vty, "Route target %s, peers: %zu\n", rt_key2str(&node->rt, buf, sizeof(buf)),
		count);

	sorted = XCALLOC(MTYPE_TMP, count * sizeof(*sorted));
	frr_each (rt_node_peers, &node->peers, np)
		sorted[i++] = np;
	qsort(sorted, count, sizeof(*sorted), rt_tracker_show_peer_cmp);

	for (i = 0; i < count; i++) {
		struct peer_rt_entry *entry = sorted[i]->entry;
		struct rt_slot *slot;
		uint32_t pos;
		bool vpc;

		vty_out(vty, "  %s", entry->peer->host);
		if (entry->peer->hostname)
			vty_out(vty, " (%s)", entry->peer->hostname);
		if (detail) {
			slot = peer_rt_slot_find(entry, &node->rt, &vpc, &pos);
			vty_out(vty, ", routes: %u", slot ? slot->refcount : 0);
		}
		vty_out(vty, "\n");
	}

	XFREE(MTYPE_TMP, sorted);
}

DEFPY(show_rt_tracker_rt,
      show_rt_tracker_rt_cmd,
      "show rt-tracker rt RT$rt_str [detail$detail]",
      SHOW_STR
      "Per-peer Route Target tracker\n"
      "Show the peers that are tracked with a route target\n"
      "Route target (A.B.C.D:MN|AA:NN|AA:NNNNNN|*:NN|*:NNNNNN)\n"
      "Show route counts per peer\n")
{
	struct rt_node ref = {};
	struct rt_node *node;
	uint32_t count = 0;
	bool wildcard;

	if (!peer_rt_hash) {
		vty_out(vty, "RT tracker not initialized\n");
		return CMD_SUCCESS;
	}

	if (!rt_tracker_str2rt(rt_str, &ref.rt, &wildcard)) {
		vty_out(vty, "%% Malformed Route Target\n");
		return CMD_WARNING;
	}

	if (wildcard) {
		/*
		 * The route targets that have this local administrator
		 * follow each other, from the lowest type and global
		 * administrator, which are 0.
		 */
		uint32_t local_admin = ref.rt.local_admin;

		ref.rt.type = 0;
		ref.rt.global_admin = 0;

		for (node = rt_nodes_find_gteq(&rt_index, &ref);
		     node && node->rt.local_admin == local_admin;
		     node = rt_nodes_next(&rt_index, node)) {
			rt_tracker_show_rt_node(vty, node, !!detail);
			count++;
		}
	} else {
		node = rt_nodes_find(&rt_index, &ref);
		if (node) {
			rt_tracker_show_rt_node(vty, node, !!detail);
			count++;
		}
	}

	if (!count)
		vty_out(vty, "No peer is tracked with route target %s\n", rt_str);
	else if (wildcard)
		vty_out(vty, "Total: %u route targets\n", count);

	return CMD_SUCCESS;
}

/* ===================================================================
 * Debug and configuration commands
 * =================================================================== */

DEFUN(rt_tracker_debug_cmd,
      rt_tracker_debug_cmd_cmd,
      "[no] debug rt-tracker",
      NO_STR
      DEBUG_STR
      "RT Tracker debugging\n")
{
	if (strmatch(argv[0]->text, "no"))
		rt_tracker_debug = false;
	else
		rt_tracker_debug = true;

	return CMD_SUCCESS;
}

DEFPY(rt_tracker_vpc_threshold_cmd,
      rt_tracker_vpc_threshold_cmd_cmd,
      "[no$no] rt-tracker vpc-threshold ![(1-16777215)$threshold]",
      NO_STR
      "RT Tracker configuration\n"
      "Local-admin threshold for VPC RT classification\n"
      "Threshold value (RTs with local-admin >= this are VPC)\n")
{
	if (no)
		rt_tracker_vpc_threshold = 1001;
	else
		rt_tracker_vpc_threshold = threshold;

	return CMD_SUCCESS;
}

/* ===================================================================
 * Module init/fini
 * =================================================================== */

static int rt_tracker_late_init(struct event_loop *tm)
{
	rt_nodes_init(&rt_index);
	peer_rt_hash = hash_create(peer_rt_hash_key, peer_rt_hash_cmp,
				   "RT Tracker peer hash");

	if (!rt_tracker_cli_installed) {
		install_element(VIEW_NODE, &show_rt_tracker_cmd);
		install_element(VIEW_NODE, &show_rt_tracker_peer_cmd);
		install_element(VIEW_NODE, &show_rt_tracker_rt_cmd);
		install_element(ENABLE_NODE, &rt_tracker_debug_cmd_cmd);
		install_element(CONFIG_NODE, &rt_tracker_debug_cmd_cmd);
		install_element(CONFIG_NODE, &rt_tracker_vpc_threshold_cmd_cmd);
		rt_tracker_cli_installed = true;
	}

	zlog_info("RT-TRACKER: module loaded (vpc-threshold %u)",
		  rt_tracker_vpc_threshold);

	return 0;
}

static void rt_tracker_peer_free(struct hash_bucket *hb, void *arg)
{
	/*
	 * Not expected: the routes are all removed by now, and their peers
	 * are no longer tracked. A peer that is left is not released: this
	 * is too late for it to be freed.
	 */
	peer_rt_entry_free(hb->data, false);
}

static int rt_tracker_fini(void)
{
	if (peer_rt_hash) {
		hash_iterate(peer_rt_hash, rt_tracker_peer_free, NULL);
		hash_clean_and_free(&peer_rt_hash, NULL);
		rt_nodes_fini(&rt_index);
	}

	zlog_info("RT-TRACKER: module unloaded");
	return 0;
}

/* Called from bgp_init() in bgpd.c */
void bgp_rt_tracker_init(void)
{
	hook_register(frr_late_init, rt_tracker_late_init);
	hook_register(frr_fini, rt_tracker_fini);
	hook_register(bgp_snmp_update_stats, rt_tracker_path_update);
	hook_register(bgp_path_attr_change, rt_tracker_path_attr_change);

	zlog_info("RT-TRACKER: initialized");
}
