// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Ring of streams
 */

#include <zebra.h>

#include "memory.h"
#include "stream.h"
#include "stream_ring.h"

DEFINE_MTYPE_STATIC(LIB, STREAM_RING, "Stream ring");
DEFINE_MTYPE_STATIC(LIB, STREAM_RING_SLOTS, "Stream ring slots");

/* Slots that the first stream pushed onto an empty ring allocates. */
#define STREAM_RING_MIN_SIZE 16

/* Largest array of slots that a ring holds on to while it is empty. */
#define STREAM_RING_IDLE_SIZE 256

struct stream_ring *stream_ring_new(void)
{
	return XCALLOC(MTYPE_STREAM_RING, sizeof(struct stream_ring));
}

/*
 * Make room in a ring that is full, by moving its streams to the start of an
 * array twice the size.
 */
static void stream_ring_grow(struct stream_ring *ring)
{
	struct stream **slots;
	size_t size;
	size_t tail;

	size = ring->size ? ring->size * 2 : STREAM_RING_MIN_SIZE;
	slots = XMALLOC(MTYPE_STREAM_RING_SLOTS, size * sizeof(slots[0]));

	if (ring->size) {
		/* oldest streams first: from head up to the end of the array */
		tail = ring->size - ring->head;
		memcpy(slots, &ring->slots[ring->head], tail * sizeof(slots[0]));
		memcpy(&slots[tail], ring->slots, ring->head * sizeof(slots[0]));
		XFREE(MTYPE_STREAM_RING_SLOTS, ring->slots);
	}

	ring->slots = slots;
	ring->size = size;
	ring->head = 0;
}

/*
 * The last stream left the ring. Start over at the first slot, and give back
 * an array that it took a burst of streams to grow.
 */
static void stream_ring_drained(struct stream_ring *ring)
{
	ring->head = 0;

	if (ring->size > STREAM_RING_IDLE_SIZE) {
		XFREE(MTYPE_STREAM_RING_SLOTS, ring->slots);
		ring->size = 0;
	}
}

void stream_ring_push(struct stream_ring *ring, struct stream *s)
{
	size_t count = atomic_load_explicit(&ring->count, memory_order_relaxed);

	if (count == ring->size)
		stream_ring_grow(ring);

	ring->slots[(ring->head + count) & (ring->size - 1)] = s;
	atomic_store_explicit(&ring->pkts,
			      atomic_load_explicit(&ring->pkts, memory_order_relaxed) + s->pkts,
			      memory_order_release);
	atomic_store_explicit(&ring->count, count + 1, memory_order_release);
}

struct stream *stream_ring_pop(struct stream_ring *ring)
{
	size_t count = atomic_load_explicit(&ring->count, memory_order_relaxed);
	struct stream *s;

	if (!count)
		return NULL;

	s = ring->slots[ring->head];
	ring->head = (ring->head + 1) & (ring->size - 1);
	ring->offset = 0;
	atomic_store_explicit(&ring->pkts,
			      atomic_load_explicit(&ring->pkts, memory_order_relaxed) - s->pkts,
			      memory_order_release);
	atomic_store_explicit(&ring->count, count - 1, memory_order_release);

	if (count == 1)
		stream_ring_drained(ring);

	return s;
}

struct stream *stream_ring_peek(struct stream_ring *ring, size_t n)
{
	size_t count = atomic_load_explicit(&ring->count, memory_order_relaxed);

	if (n >= count)
		return NULL;

	return ring->slots[(ring->head + n) & (ring->size - 1)];
}

size_t stream_ring_get_offset(const struct stream_ring *ring)
{
	return ring->offset;
}

void stream_ring_set_offset(struct stream_ring *ring, size_t offset)
{
	struct stream *s = stream_ring_peek(ring, 0);

	assert(s);
	assert(offset <= STREAM_READABLE(s));

	ring->offset = offset;
}

void stream_ring_clean(struct stream_ring *ring)
{
	struct stream *s;

	while ((s = stream_ring_pop(ring)) != NULL)
		stream_free(s);
}

void stream_ring_free(struct stream_ring *ring)
{
	stream_ring_clean(ring);
	XFREE(MTYPE_STREAM_RING_SLOTS, ring->slots);
	XFREE(MTYPE_STREAM_RING, ring);
}
