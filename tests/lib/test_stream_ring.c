// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Ring of streams tests.
 */

#include <zebra.h>

#include "stream.h"
#include "stream_ring.h"

/* more streams than a ring keeps slots for while it is empty */
#define BURST 1000

static struct stream *mkstream(uint32_t value)
{
	struct stream *s = stream_new(sizeof(value));

	stream_putl(s, value);
	return s;
}

/* Pop the stream at the head of the ring, which must carry this value. */
static void pop_value(struct stream_ring *ring, uint32_t value)
{
	struct stream *s = stream_ring_pop(ring);

	assert(s);
	assert(stream_getl_from(s, 0) == value);
	stream_free(s);
}

int main(int argc, char **argv)
{
	struct stream_ring *ring, *other;
	struct stream *s;
	uint32_t pushed = 0;
	uint32_t popped = 0;
	size_t i;

	printf("Validating empty ring...\n");
	ring = stream_ring_new();
	assert(stream_ring_count(ring) == 0);
	assert(stream_ring_peek(ring, 0) == NULL);
	assert(stream_ring_pop(ring) == NULL);
	assert(stream_ring_get_offset(ring) == 0);
	stream_ring_clean(ring);
	assert(stream_ring_count(ring) == 0);

	printf("Validating order...\n");
	for (i = 0; i < 3; i++)
		stream_ring_push(ring, mkstream(pushed++));
	assert(stream_ring_count(ring) == 3);
	for (i = 0; i < 3; i++)
		assert(stream_getl_from(stream_ring_peek(ring, i), 0) == i);
	assert(stream_ring_peek(ring, 3) == NULL);
	pop_value(ring, popped++);
	pop_value(ring, popped++);
	assert(stream_ring_count(ring) == 1);
	assert(stream_getl_from(stream_ring_peek(ring, 0), 0) == popped);
	assert(stream_ring_peek(ring, 1) == NULL);

	printf("Validating wraparound...\n");
	for (i = 0; i < 200; i++) {
		stream_ring_push(ring, mkstream(pushed++));
		stream_ring_push(ring, mkstream(pushed++));
		pop_value(ring, popped++);
		pop_value(ring, popped++);
		assert(stream_ring_count(ring) == 1);
	}

	printf("Validating growth of a wrapped ring...\n");
	for (i = 0; i < BURST; i++) {
		stream_ring_push(ring, mkstream(pushed++));
		/* keep the head moving, so that the ring grows while wrapped */
		if (i % 3 == 0)
			pop_value(ring, popped++);
	}
	assert(stream_ring_count(ring) == pushed - popped);
	for (i = 0; i < pushed - popped; i++)
		assert(stream_getl_from(stream_ring_peek(ring, i), 0) == popped + i);
	assert(stream_ring_peek(ring, pushed - popped) == NULL);

	printf("Validating drain...\n");
	while (popped < pushed)
		pop_value(ring, popped++);
	assert(stream_ring_count(ring) == 0);
	assert(stream_ring_peek(ring, 0) == NULL);
	assert(stream_ring_pop(ring) == NULL);

	printf("Validating reuse after drain...\n");
	for (i = 0; i < BURST; i++)
		stream_ring_push(ring, mkstream(pushed++));
	assert(stream_ring_count(ring) == BURST);
	while (popped < pushed)
		pop_value(ring, popped++);
	assert(stream_ring_count(ring) == 0);

	printf("Validating offset...\n");
	stream_ring_push(ring, mkstream(pushed++));
	stream_ring_push(ring, mkstream(pushed++));
	stream_ring_push(ring, mkstream(pushed++));
	assert(stream_ring_get_offset(ring) == 0);
	stream_ring_set_offset(ring, 3);
	assert(stream_ring_get_offset(ring) == 3);
	/* pushing does not change the head */
	stream_ring_push(ring, mkstream(pushed++));
	assert(stream_ring_get_offset(ring) == 3);
	stream_ring_set_offset(ring, sizeof(uint32_t));
	assert(stream_ring_get_offset(ring) == sizeof(uint32_t));
	/* popping does */
	pop_value(ring, popped++);
	assert(stream_ring_get_offset(ring) == 0);
	stream_ring_set_offset(ring, 1);
	assert(stream_ring_get_offset(ring) == 1);

	printf("Validating clean...\n");
	stream_ring_clean(ring);
	popped = pushed;
	assert(stream_ring_count(ring) == 0);
	assert(stream_ring_peek(ring, 0) == NULL);
	assert(stream_ring_get_offset(ring) == 0);
	stream_ring_clean(ring);
	assert(stream_ring_count(ring) == 0);

	printf("Validating reuse after clean...\n");
	stream_ring_push(ring, mkstream(pushed++));
	assert(stream_ring_count(ring) == 1);
	pop_value(ring, popped++);

	printf("Validating a stream shared between rings...\n");
	other = stream_ring_new();
	s = mkstream(pushed);
	stream_ring_push(ring, stream_ref(s));
	stream_ring_push(other, stream_ref(s));
	stream_ring_push(other, stream_ref(s));
	/* the rings hold their own references */
	stream_free(s);
	assert(stream_ring_peek(ring, 0) == s);
	assert(stream_ring_peek(other, 0) == s);
	assert(stream_ring_peek(other, 1) == s);
	/* each ring makes its own progress through the stream */
	stream_ring_set_offset(ring, 1);
	stream_ring_set_offset(other, 2);
	assert(stream_ring_get_offset(ring) == 1);
	assert(stream_ring_get_offset(other) == 2);
	assert(stream_get_getp(s) == 0);
	pop_value(ring, pushed);
	assert(stream_ring_get_offset(other) == 2);
	pop_value(other, pushed);
	assert(stream_ring_get_offset(other) == 0);
	assert(stream_getl_from(stream_ring_peek(other, 0), 0) == pushed);

	printf("Freeing rings...\n");
	/* 'other' still holds the last reference on the shared stream */
	stream_ring_free(other);
	stream_ring_push(ring, mkstream(pushed++));
	stream_ring_free(ring);

	printf("Done.\n");
	return 0;
}
