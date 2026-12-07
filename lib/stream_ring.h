// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Ring of streams
 */

#ifndef _FRR_STREAM_RING_H
#define _FRR_STREAM_RING_H

#include "frratomic.h"
#include "stream.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * A stream_ring is a first in first out queue of streams, as a stream_fifo
 * is. It differs from a stream_fifo in two ways, which together allow a
 * stream to wait on any number of rings at the same time (see the notes on
 * reference counting in stream.h):
 *
 * - The streams are not linked together through struct stream. The ring
 *   keeps pointers to them in an array, which it grows when it is full and
 *   releases once a burst has drained. Other than that, pushing and popping a
 *   stream allocates no memory.
 *
 * - A consumer that can only take a part of a stream at a time, such as a
 *   writer to a non-blocking socket, does not record its progress in the
 *   stream's getp. The ring carries an offset for the stream at its head
 *   instead, which starts over at zero each time the head changes.
 *
 * A stream_ring has no lock of its own. Its count is atomic and may be read
 * from any thread at any time; all other access, including all of the
 * functions below except stream_ring_count(), has to be serialized by the
 * user.
 */
struct stream_ring {
	/* number of streams on this ring */
	atomic_size_t count;
	/* EXPERIMENT: number of packets in the streams on this ring */
	atomic_size_t pkts;

	/*
	 * Remainder is private to stream_ring
	 */
	struct stream **slots; /* array of stream pointers */
	size_t size;	       /* slots in the array, zero or a power of two */
	size_t head;	       /* slot of the oldest stream */
	size_t offset;	       /* bytes consumed of the oldest stream */
};

/*
 * Create a new stream_ring.
 *
 * Returns:
 *    newly created, empty stream_ring
 */
extern struct stream_ring *stream_ring_new(void);

/*
 * Push a stream onto the tail of a stream_ring.
 *
 * The ring takes over the reference of the caller, who must not use the
 * stream again unless it holds another one.
 *
 * ring
 *    the stream_ring to push onto
 *
 * s
 *    the stream to push onto the stream_ring
 */
extern void stream_ring_push(struct stream_ring *ring, struct stream *s);

/*
 * Pop the stream at the head of a stream_ring, and reset the offset of the
 * ring to zero.
 *
 * The reference that the ring held now belongs to the caller, who releases it
 * with stream_free().
 *
 * ring
 *    the stream_ring to pop from
 *
 * Returns:
 *    the oldest stream on the stream_ring, NULL if the ring is empty
 */
extern struct stream *stream_ring_pop(struct stream_ring *ring);

/*
 * Retrieve a stream from a stream_ring without popping it.
 *
 * ring
 *    the stream_ring to operate on
 *
 * n
 *    position of the stream counted from the head of the ring; zero is the
 *    stream that stream_ring_pop() would return
 *
 * Returns:
 *    the stream at that position, NULL if the ring holds n streams or fewer
 */
extern struct stream *stream_ring_peek(struct stream_ring *ring, size_t n);

/*
 * Retrieve the offset of a stream_ring: the number of readable bytes of the
 * stream at its head that were consumed already.
 *
 * ring
 *    the stream_ring to retrieve the offset for
 *
 * Returns:
 *    the offset last set with stream_ring_set_offset(), zero if it was not
 *    set since the head of the ring changed
 */
extern size_t stream_ring_get_offset(const struct stream_ring *ring);

/*
 * Set the offset of a stream_ring.
 *
 * ring
 *    the stream_ring to set the offset for; it must not be empty
 *
 * offset
 *    number of bytes, at most STREAM_READABLE() of the stream at the head of
 *    the ring
 */
extern void stream_ring_set_offset(struct stream_ring *ring, size_t offset);

/*
 * Remove all streams from a stream_ring, dropping the reference that the ring
 * held on each of them.
 *
 * ring
 *    the stream_ring to clean
 */
extern void stream_ring_clean(struct stream_ring *ring);

/*
 * Retrieve the number of streams on a stream_ring. This is safe to call from
 * any thread.
 *
 * ring
 *    the stream_ring to retrieve the count for
 *
 * Returns:
 *    the number of streams on the stream_ring
 */
static inline size_t stream_ring_count(struct stream_ring *ring)
{
	return atomic_load_explicit(&ring->count, memory_order_acquire);
}

/* EXPERIMENT: the number of packets on a stream_ring, from any thread */
static inline size_t stream_ring_pkts(struct stream_ring *ring)
{
	return atomic_load_explicit(&ring->pkts, memory_order_acquire);
}

/*
 * Free a stream_ring.
 *
 * Calls stream_ring_clean, then frees the stream_ring.
 *
 * ring
 *    the stream_ring to free
 */
extern void stream_ring_free(struct stream_ring *ring);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_STREAM_RING_H */
