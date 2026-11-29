// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BGP slow peers
 */

#ifndef _FRR_BGP_SLOW_PEER_H
#define _FRR_BGP_SLOW_PEER_H

struct bgp;
struct peer;
struct peer_af;

/* The configuration of the BGP instance changed: start or stop looking */
extern void bgp_slow_peer_config_update(struct bgp *bgp);
/* The BGP instance is being deleted */
extern void bgp_slow_peer_stop(struct bgp *bgp);
/* The session of the peer ended */
extern void bgp_slow_peer_session_end(struct peer *peer);
/* The peer is in an update subgroup that it was moved to because it is a slow peer */
extern bool bgp_slow_peer_is_split(const struct peer_af *paf);
/* Slow peers of all BGP instances, and the ones that are split, in an address family at least */
extern void bgp_slow_peer_count(uint32_t *slow, uint32_t *split);
/* Reset the statistics of a peer, and the ones of all peers together */
extern void bgp_slow_peer_stats_reset(struct peer *peer);
extern void bgp_slow_peer_summary_reset(void);

#endif /* _FRR_BGP_SLOW_PEER_H */
