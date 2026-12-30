// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP Keepalives.
 * Implements a producer thread to generate BGP keepalives for peers.
 * Copyright (C) 2017 Cumulus Networks, Inc.
 * Quentin Young
 */

/* clang-format off */
#include <zebra.h>
#include <pthread.h>		// for pthread_mutex_lock, pthread_mutex_unlock

#include "frr_pthread.h"        // for frr_pthread
#include "hash.h"		// for hash, hash_clean, hash_create_size...
#include "log.h"		// for zlog_debug
#include "memory.h"		// for MTYPE_TMP, XFREE, XCALLOC, XMALLOC
#include "monotime.h"		// for monotime, monotime_since
#include "typesafe.h"

#include "bgpd/bgpd.h"          // for peer, PEER_EVENT_KEEPALIVES_ON, peer...
#include "bgpd/bgp_debug.h"	// for bgp_debug_neighbor_events
#include "bgpd/bgp_packet.h"	// for bgp_keepalive_send
#include "bgpd/bgp_keepalives.h"
/* clang-format on */

DEFINE_MTYPE_STATIC(BGPD, BGP_PKAT, "Peer KeepAlive Timer");
DEFINE_MTYPE_STATIC(BGPD, BGP_COND, "BGP Peer pthread Conditional");
DEFINE_MTYPE_STATIC(BGPD, BGP_MUTEX, "BGP Peer pthread Mutex");

/* Seconds until a peer that has no keepalive time is looked at again */
#define PKAT_NO_KEEPALIVE_RECHECK 1

PREDECL_HEAP(pkat_heap);

/*
 * Peer KeepAlive Timer.
 * Associates a peer with the time its next keepalive is due.
 */
struct pkat {
	/* the peer to send keepalives to */
	struct peer *peer;
	/* absolute time the next keepalive is due */
	struct timeval due;
	struct pkat_heap_item heap_item;
};

static int pkat_due_cmp(const struct pkat *a, const struct pkat *b)
{
	if (timercmp(&a->due, &b->due, <))
		return -1;
	if (timercmp(&a->due, &b->due, >))
		return 1;
	return 0;
}

DECLARE_HEAP(pkat_heap, struct pkat, heap_item, pkat_due_cmp);

/*
 * Peers we are sending keepalives for, and associated mutex. The hash finds
 * the timer of a peer; the heap has the same timers, the next one due first.
 */
static pthread_mutex_t *peerhash_mtx;
static pthread_cond_t *peerhash_cond;
static struct hash *peerhash;
static struct pkat_heap_head pkat_heap;

/* 0 keepalive timer means no keepalives: the timer can change, look again */
static void pkat_set_due(struct pkat *pkat, const struct timeval *now, uint32_t v_ka)
{
	pkat->due = *now;
	pkat->due.tv_sec += v_ka ? v_ka : PKAT_NO_KEEPALIVE_RECHECK;
}

static struct pkat *pkat_new(struct peer *peer)
{
	struct pkat *pkat = XCALLOC(MTYPE_BGP_PKAT, sizeof(struct pkat));
	struct timeval now;

	pkat->peer = peer;
	monotime(&now);
	pkat_set_due(pkat, &now, atomic_load_explicit(&peer->v_keepalive, memory_order_relaxed));
	return pkat;
}

static void pkat_del(void *pkat)
{
	XFREE(MTYPE_BGP_PKAT, pkat);
}

/*
 * Sends a keepalive to each peer that is due for one and sets the time its
 * next keepalive is due.
 *
 * A peer whose keepalive is due within a hardcoded tolerance is sent it as if
 * the time had come. Doing this helps alleviate nanosecond sleeps between
 * ticks by grouping together peers who are due for keepalives at roughly the
 * same time. This tolerance value is arbitrarily chosen to be 100ms.
 *
 * Only the peers that are due are looked at: they are the first ones of the
 * heap.
 */
static void bgp_keepalives_send_due(const struct timeval *now)
{
	static const struct timeval tolerance = {0, 100000};
	struct timeval limit;
	struct pkat *pkat;
	uint32_t v_ka;

	timeradd(now, &tolerance, &limit);

	while ((pkat = pkat_heap_first(&pkat_heap)) && timercmp(&pkat->due, &limit, <)) {
		pkat_heap_pop(&pkat_heap);

		v_ka = atomic_load_explicit(&pkat->peer->v_keepalive, memory_order_relaxed);
		if (v_ka) {
			if (bgp_debug_keepalive(pkat->peer))
				zlog_debug("%s [FSM] Timer (keepalive timer expire)",
					   pkat->peer->host);

			bgp_keepalive_send(pkat->peer->connection);
		}

		pkat_set_due(pkat, now, v_ka);
		pkat_heap_add(&pkat_heap, pkat);
	}
}

static bool peer_hash_cmp(const void *f, const void *s)
{
	const struct pkat *p1 = f;
	const struct pkat *p2 = s;

	return p1->peer == p2->peer;
}

static unsigned int peer_hash_key(const void *arg)
{
	const struct pkat *pkat = arg;
	return (uintptr_t)pkat->peer;
}

/* Cleanup handler / deinitializer. */
static void bgp_keepalives_finish(void *arg)
{
	while (pkat_heap_pop(&pkat_heap))
		;
	pkat_heap_fini(&pkat_heap);
	hash_clean_and_free(&peerhash, pkat_del);

	pthread_mutex_unlock(peerhash_mtx);
	pthread_mutex_destroy(peerhash_mtx);
	pthread_cond_destroy(peerhash_cond);

	XFREE(MTYPE_BGP_MUTEX, peerhash_mtx);
	XFREE(MTYPE_BGP_COND, peerhash_cond);
}

/*
 * Entry function for peer keepalive generation pthread.
 */
void *bgp_keepalives_start(void *arg)
{
	struct frr_pthread *fpt = arg;
	frr_event_loop_set_pthread_owner(fpt->master, pthread_self());

	struct timeval currtime = {0, 0};
	struct timespec next_update_ts = {0, 0};
	struct pkat *pkat;

	/*
	 * The RCU mechanism for each pthread is initialized in a "locked"
	 * state. That's ok for pthreads using the frr_pthread,
	 * event_fetch event loop, because that event loop unlocks regularly.
	 * For foreign pthreads, the lock needs to be unlocked so that the
	 * background rcu pthread can run.
	 */
	rcu_read_unlock();

	peerhash_mtx = XCALLOC(MTYPE_BGP_MUTEX, sizeof(pthread_mutex_t));
	peerhash_cond = XCALLOC(MTYPE_BGP_COND, sizeof(pthread_cond_t));

	/* initialize mutex */
	pthread_mutex_init(peerhash_mtx, NULL);

	/* use monotonic clock with condition variable */
	pthread_condattr_t attrs;
	pthread_condattr_init(&attrs);
	pthread_condattr_setclock(&attrs, CLOCK_MONOTONIC);
	pthread_cond_init(peerhash_cond, &attrs);
	pthread_condattr_destroy(&attrs);

	/*
	 * We are not using normal FRR pthread mechanics and are
	 * not using fpt_run
	 */
	frr_pthread_set_name(fpt);

	/* initialize peer hashtable */
	peerhash = hash_create_size(2048, peer_hash_key, peer_hash_cmp, NULL);
	pkat_heap_init(&pkat_heap);
	pthread_mutex_lock(peerhash_mtx);

	/* register cleanup handler */
	pthread_cleanup_push(&bgp_keepalives_finish, NULL);

	/* notify anybody waiting on us that we are done starting up */
	frr_pthread_notify_running(fpt);

	while (atomic_load_explicit(&fpt->running, memory_order_relaxed)) {
		pkat = pkat_heap_first(&pkat_heap);
		if (pkat) {
			TIMEVAL_TO_TIMESPEC(&pkat->due, &next_update_ts);
			pthread_cond_timedwait(peerhash_cond, peerhash_mtx,
					       &next_update_ts);
		} else {
			while (pkat_heap_count(&pkat_heap) == 0
			       && atomic_load_explicit(&fpt->running,
						       memory_order_relaxed))
				pthread_cond_wait(peerhash_cond, peerhash_mtx);
		}

		monotime(&currtime);
		bgp_keepalives_send_due(&currtime);
	}

	/* clean up */
	pthread_cleanup_pop(1);

	return NULL;
}

/* --- thread external functions ------------------------------------------- */

void bgp_keepalives_on(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;

	struct frr_pthread *fpt = bgp_pth_ka;
	assert(fpt->running);

	/* placeholder bucket data to use for fast key lookups */
	static struct pkat holder = {0};

	/*
	 * We need to ensure that bgp_keepalives_init was called first
	 */
	assert(peerhash_mtx);

	frr_with_mutex (peerhash_mtx) {
		if (CHECK_FLAG(peer->thread_flags, PEER_THREAD_KEEPALIVES_ON))
			return;

		holder.peer = peer;
		if (!hash_lookup(peerhash, &holder)) {
			struct pkat *pkat = pkat_new(peer);

			(void)hash_get(peerhash, pkat, hash_alloc_intern);
			pkat_heap_add(&pkat_heap, pkat);
			peer_lock(peer);

			/*
			 * The keepalive thread sleeps until the first timer of
			 * the heap is due: wake it up when that is this one.
			 */
			if (pkat_heap_first(&pkat_heap) == pkat)
				pthread_cond_signal(peerhash_cond);
		}
		SET_FLAG(peer->thread_flags, PEER_THREAD_KEEPALIVES_ON);
	}
}

void bgp_keepalives_off(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;

	struct frr_pthread *fpt = bgp_pth_ka;
	assert(fpt->running);

	/* placeholder bucket data to use for fast key lookups */
	static struct pkat holder = {0};

	/*
	 * We need to ensure that bgp_keepalives_init was called first
	 */
	assert(peerhash_mtx);

	frr_with_mutex (peerhash_mtx) {
		if (!CHECK_FLAG(peer->thread_flags, PEER_THREAD_KEEPALIVES_ON))
			return;

		holder.peer = peer;
		struct pkat *res = hash_release(peerhash, &holder);
		if (res) {
			pkat_heap_del(&pkat_heap, res);
			pkat_del(res);
			peer_unlock(peer);
		}
		UNSET_FLAG(peer->thread_flags, PEER_THREAD_KEEPALIVES_ON);
	}
}

int bgp_keepalives_stop(struct frr_pthread *fpt, void **result)
{
	assert(fpt->running);

	frr_with_mutex (peerhash_mtx) {
		atomic_store_explicit(&fpt->running, false,
				      memory_order_relaxed);
		pthread_cond_signal(peerhash_cond);
	}

	pthread_join(fpt->thread, result);
	return 0;
}
