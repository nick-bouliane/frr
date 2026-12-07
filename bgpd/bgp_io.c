// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP I/O.
 * Implements packet I/O in a pthread.
 * Copyright (C) 2017  Cumulus Networks
 * Quentin Young
 */

/* clang-format off */
#include <zebra.h>
#include <pthread.h>		// for pthread_mutex_unlock, pthread_mutex_lock
#include <sys/uio.h>		// for writev
#include <sys/sendfile.h>

#include "frr_pthread.h"
#include "linklist.h"		// for list_delete, list_delete_all_node, lis...
#include "log.h"		// for zlog_debug, safe_strerror, zlog_err
#include "memory.h"		// for MTYPE_TMP, XCALLOC, XFREE
#include "network.h"		// for ERRNO_IO_RETRY
#include "stream.h"		// for stream_get_endp, stream_getw_from, str...
#include "stream_ring.h"	// for stream_ring_peek, stream_ring_pop, str...
#include "ringbuf.h"		// for ringbuf_remain, ringbuf_peek, ringbuf_...
#include "frrevent.h"		// for event, EVENT_ARG, thread...

#include "bgpd/bgp_io.h"
#include "bgpd/bgp_debug.h"	// for bgp_debug_neighbor_events, bgp_type_str
#include "bgpd/bgp_errors.h"	// for expanded error reference information
#include "bgpd/bgp_fsm.h"	// for BGP_EVENT_ADD, bgp_event
#include "bgpd/bgp_packet.h"	// for bgp_notify_io_invalid...
#include "bgpd/bgp_trace.h"	// for frrtraces
#include "bgpd/bgpd.h"		// for peer, BGP_MARKER_SIZE, bgp_master, bm
/* clang-format on */

/* forward declarations */
static uint16_t bgp_write(struct peer_connection *connection);
static uint16_t bgp_read(struct peer_connection *connection, int *code_p);
static void bgp_process_writes(struct event *event);
static void bgp_process_reads(struct event *event);
static bool validate_header(struct peer_connection *connection);

/* generic i/o status codes */
#define BGP_IO_TRANS_ERR (1 << 0) /* EAGAIN or similar occurred */
#define BGP_IO_FATAL_ERR (1 << 1) /* some kind of fatal TCP error */

/* Thread external API ----------------------------------------------------- */

void bgp_writes_on(struct peer_connection *connection)
{
	struct frr_pthread *fpt = bgp_io_thread(connection);

	assert(fpt->running);

	assert(connection->status != Deleted);
	assert(connection->obuf);
	assert(connection->ibuf);
	assert(!connection->t_connect_check_r);
	assert(!connection->t_connect_check_w);
	assert(connection->fd);

	/*
	 * Not an event of the socket: the socket takes what is written to it
	 * nearly always, and to wait for it to say so costs the caller, the
	 * main pthread for the most, system calls for each time that the
	 * queue was empty. bgp_process_writes() waits for the socket when it
	 * has to.
	 */
	event_add_event(fpt->master, bgp_process_writes, connection, 0, &connection->t_write);

	SET_FLAG(connection->thread_flags, PEER_THREAD_WRITES_ON);
}

void bgp_writes_off(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;
	struct frr_pthread *fpt = bgp_io_thread(connection);

	assert(fpt->running);

	UNSET_FLAG(peer->connection->thread_flags, PEER_THREAD_WRITES_ON);

	/* Clear out the write queue */
	frr_with_mutex (&connection->io_mtx) {
		if (connection->obuf != NULL) {
			bgp_outq_full_discard(connection);
			stream_ring_clean(connection->obuf);
		}
	}

	event_cancel_async(fpt->master, &connection->t_write, NULL);
	event_cancel(&connection->t_generate_updgrp_packets);
	UNSET_FLAG(connection->thread_flags, PEER_THREAD_WRITES_PAUSED);
}

void bgp_reads_on(struct peer_connection *connection)
{
	struct frr_pthread *fpt = bgp_io_thread(connection);
	assert(fpt->running);

	assert(connection->status != Deleted);
	assert(connection->ibuf);
	assert(connection->fd);
	assert(connection->obuf);
	assert(!connection->t_connect_check_r);
	assert(!connection->t_connect_check_w);
	assert(connection->fd);

	event_add_read(fpt->master, bgp_process_reads, connection,
		       connection->fd, &connection->t_read);

	SET_FLAG(connection->thread_flags, PEER_THREAD_READS_ON);
}

void bgp_reads_off(struct peer_connection *connection)
{
	struct frr_pthread *fpt = bgp_io_thread(connection);
	assert(fpt->running);

	event_cancel_async(fpt->master, &connection->t_read, NULL);

	frr_with_mutex (&bm->peer_connection_mtx) {
		if (peer_connection_fifo_anywhere(connection))
			peer_connection_fifo_del(&bm->connection_fifo, connection);
	}

	UNSET_FLAG(connection->thread_flags, PEER_THREAD_READS_ON);
}

void bgp_io_pause(struct peer_connection *connection)
{
	struct frr_pthread *fpt = bgp_io_thread(connection);

	assert(fpt->running);

	/*
	 * Each call returns once the I/O thread has been through its list of
	 * things to cancel, which it does between two events.
	 */
	event_cancel_async(fpt->master, &connection->t_read, NULL);
	event_cancel_async(fpt->master, &connection->t_write, NULL);
}

/* Thread internal functions ----------------------------------------------- */

/*
 * Called from I/O pthread when a file descriptor has become ready for writing.
 */
static void bgp_process_writes(struct event *event)
{
	struct peer *peer;
	struct peer_connection *connection = EVENT_ARG(event);
	uint16_t status;
	bool reschedule = false;
	bool resume = false;
	bool fatal = false;
	struct frr_pthread *fpt = bgp_io_thread(connection);

	peer = connection->peer;

	if (connection->fd < 0)
		return;

	frr_with_mutex (&connection->io_mtx) {
		status = bgp_write(connection);
		reschedule = (stream_ring_count(connection->obuf) != 0);
		bgp_outq_full_update(connection, stream_ring_pkts(connection->obuf));
		/*
		 * Packets are built for an update subgroup at the pace of its
		 * slowest peer, so the peers that share a subgroup with this
		 * one wait for it. Resume as soon as the queue has room: by
		 * the time the queue of a peer that is slow to read is down
		 * to half of the limit, the others have been sent nothing
		 * for a long time.
		 */
		resume = CHECK_FLAG(connection->thread_flags, PEER_THREAD_WRITES_PAUSED) &&
			 !atomic_load_explicit(&bm->outq_held, memory_order_relaxed) &&
			 stream_ring_pkts(connection->obuf) < bgp_outq_peer_limit();
		if (resume)
			UNSET_FLAG(connection->thread_flags, PEER_THREAD_WRITES_PAUSED);

		/* problem */
		if (CHECK_FLAG(status, BGP_IO_FATAL_ERR)) {
			reschedule = false;
			fatal = true;
		}

		/*
		 * Whoever queues a packet does so under io_mtx and calls
		 * bgp_writes_on() afterwards, which does nothing while this
		 * function is scheduled, and which may have scheduled it since
		 * it was called. What is scheduled must therefore be settled
		 * before the mutex is released: cancelling later could take
		 * the event away from packets that were queued, and whose
		 * bgp_writes_on() was called, since the check above. They would
		 * then stay in the queue until something else is sent to this
		 * peer.
		 */
		if (!reschedule) {
			event_cancel(&connection->t_write);
		} else if (CHECK_FLAG(status, BGP_IO_TRANS_ERR)) {
			/* The socket takes no more: come back when it does */
			event_cancel(&connection->t_write);
			event_add_write(fpt->master, bgp_process_writes, connection, connection->fd,
					&connection->t_write);
		} else {
			/* More than is written in one go: let the others have theirs */
			event_add_event(fpt->master, bgp_process_writes, connection, 0,
					&connection->t_write);
		}
	}

	if (atomic_load_explicit(&bm->outq_held, memory_order_relaxed))
		bgp_outq_mark_release();

	/*
	 * Nothing more is built for anyone once bgpd is going down. The main
	 * pthread deletes the peers then and does not run its events, and each
	 * event left for it is one more that the cancelling of the events of a
	 * peer has to walk past, for every peer.
	 */
	if (bm->terminating)
		return;

	if (resume && !fatal)
		BGP_UPDATE_GROUP_TIMER_ON(&connection->t_generate_updgrp_packets,
					  bgp_generate_updgrp_packets);

	/* If suppress fib pending is enabled, route is advertised to peers when
	 * the status is received from the FIB. The delay is added
	 * to update group packet generate which will allow more routes to be
	 * sent in the update message
	 */
	if (!reschedule && !fatal)
		BGP_UPDATE_GROUP_TIMER_ON(&connection->t_generate_updgrp_packets,
					  bgp_generate_updgrp_packets);
}

static int read_ibuf_work(struct peer_connection *connection)
{
	/* shorter alias to peer's input buffer */
	struct ringbuf *ibw = connection->ibuf_work;
	/* packet size as given by header */
	uint16_t pktsize = 0;
	struct stream *pkt;

	/* ibuf_work is allocated on demand; nothing to do if not present */
	if (!ibw)
		return 0;

	frr_with_mutex (&connection->io_mtx) {
		if (connection->ibuf->count >= bm->inq_limit)
			return -ENOMEM;
	}

	/* check that we have enough data for a header */
	if (ringbuf_remain(ibw) < BGP_HEADER_SIZE)
		return 0;

	/* check that header is valid */
	if (!validate_header(connection))
		return -EBADMSG;

	/* header is valid; retrieve packet size */
	ringbuf_peek(ibw, BGP_MARKER_SIZE, &pktsize, sizeof(pktsize));

	pktsize = ntohs(pktsize);

	/* if this fails we are seriously screwed */
	if (pktsize > connection->peer->max_packet_size)
		return -EBADMSG;

	/*
	 * If we have that much data, chuck it into its own
	 * stream and append to input queue for processing.
	 *
	 * Otherwise, come back later.
	 */
	if (ringbuf_remain(ibw) < pktsize)
		return 0;

	pkt = stream_new(pktsize);
	assert(STREAM_WRITEABLE(pkt) == pktsize);
	assert(ringbuf_get(ibw, pkt->data, pktsize) == pktsize);
	stream_set_endp(pkt, pktsize);

	frrtrace(2, frr_bgp, packet_read, connection, pkt);
	frr_with_mutex (&connection->io_mtx) {
		stream_fifo_push(connection->ibuf, pkt);
	}

	return pktsize;
}

/*
 * Called from I/O pthread when a file descriptor has become ready for reading,
 * or has hung up.
 *
 * We read as much data as possible, process as many packets as we can and
 * place them on peer->connection.ibuf for secondary processing by the main
 * thread.
 */
static void bgp_process_reads(struct event *event)
{
	/* clang-format off */
	struct peer_connection *connection = EVENT_ARG(event);
	struct peer *peer;              /* peer to read from */
	uint16_t status;                /* bgp_read status code */
	bool fatal = false;             /* whether fatal error occurred */
	bool added_pkt = false;         /* whether we pushed onto ->connection.ibuf */
	int code = 0;                   /* FSM code if error occurred */
	static _Thread_local bool ibuf_full_logged; /* Have we logged full already */
	int ret = 1;
	/* clang-format on */

	peer = connection->peer;

	if (bm->terminating || connection->fd < 0)
		return;

	struct frr_pthread *fpt = bgp_io_thread(connection);

	frr_with_mutex (&connection->io_mtx) {
		status = bgp_read(connection, &code);
	}

	/* error checking phase */
	if (CHECK_FLAG(status, BGP_IO_TRANS_ERR)) {
		/* no problem; just don't process packets */
		goto done;
	}

	if (CHECK_FLAG(status, BGP_IO_FATAL_ERR)) {
		/* problem; tear down session */
		fatal = true;

		/* Handle the error in the main pthread, include the
		 * specific state change from 'bgp_read'.
		 */
		bgp_enqueue_conn_err(peer->bgp, connection, code);
		goto done;
	}

	while (true) {
		ret = read_ibuf_work(connection);
		if (ret <= 0)
			break;

		added_pkt = true;
	}

	switch (ret) {
	case -EBADMSG:
		fatal = true;
		break;
	case -ENOMEM:
		if (!ibuf_full_logged) {
			if (bgp_debug_neighbor_events(peer))
				zlog_debug(
					"%s [Event] Peer Input-Queue is full: limit (%u)",
					peer->host, bm->inq_limit);

			ibuf_full_logged = true;
		}
		break;
	default:
		ibuf_full_logged = false;
		break;
	}

done:
	/* handle invalid header */
	if (fatal) {
		/* wipe buffer just in case someone screwed up */
		if (connection->ibuf_work) {
			ringbuf_del(connection->ibuf_work);
			connection->ibuf_work = NULL;
		}
		return;
	}

	/* Free ibuf_work if empty - it will be reallocated on demand */
	if (connection->ibuf_work && ringbuf_remain(connection->ibuf_work) == 0) {
		ringbuf_del(connection->ibuf_work);
		connection->ibuf_work = NULL;
	}

	if (ret != -ENOMEM)
		event_add_read(fpt->master, bgp_process_reads, connection, connection->fd,
			       &connection->t_read);
	if (added_pkt) {
		frr_with_mutex (&bm->peer_connection_mtx) {
			if (!peer_connection_fifo_anywhere(connection))
				peer_connection_fifo_add_tail(&bm->connection_fifo, connection);
		}
		event_add_event(bm->master, bgp_process_packet, NULL, 0, &bm->e_process_packet);
	}
}

/*
 * Flush peer output buffer.
 *
 * This function pops packets off of peer->connection.obuf and writes them to
 * peer->connection.fd. The amount of packets written is equal to the minimum of
 * peer->wpkt_quanta and the number of packets on the output buffer, unless an
 * error occurs.
 *
 * Packets on the output buffer may be shared with other peers, so they are
 * not modified here. When the socket takes a part of a packet only, the packet
 * stays at the head of the output buffer, which keeps the number of bytes
 * that were written as its offset.
 *
 * If write() returns an error, the appropriate FSM event is generated.
 *
 * The return value is equal to the number of packets written
 * (which may be zero).
 */
/*
 * writev() for the streams of an output queue: iov[i] is what is left to
 * write of streams[i].
 *
 * Streams that follow each other in a chunk, see "bgp shared-update-buffer",
 * are written as one piece: with sendfile(), which lets the kernel send the
 * pages of the chunk, the same ones for every peer, or with write(), which
 * copies them. The other streams are written with writev().
 *
 * Returns what writev() does: the number of bytes taken from the start of
 * iov, or -1 with errno when nothing was taken.
 */
static ssize_t bgp_writev_streams(int fd, struct stream **streams, struct iovec *iov,
				  unsigned int iovsz)
{
	ssize_t total = 0, num;
	unsigned int i = 0, n;
	size_t len;

	while (i < iovsz) {
		struct stream_chunk *chunk = streams[i]->chunk;

		len = iov[i].iov_len;
		n = 1;

		if (chunk) {
			while (i + n < iovsz && streams[i + n]->chunk == chunk &&
			       (unsigned char *)iov[i].iov_base + len == iov[i + n].iov_base) {
				len += iov[i + n].iov_len;
				n++;
			}

			if (bm->shared_buf_sendfile) {
				off_t off = (unsigned char *)iov[i].iov_base - chunk->map;

				num = sendfile(fd, chunk->fd, &off, len);
				if (num == 0) {
					errno = EIO;
					num = -1;
				}
			} else {
				num = write(fd, iov[i].iov_base, len);
			}
		} else {
			while (i + n < iovsz && !streams[i + n]->chunk) {
				len += iov[i + n].iov_len;
				n++;
			}

			num = writev(fd, &iov[i], n);
		}

		if (num < 0) {
			/* what stopped it is seen again by the next call */
			if (total)
				break;
			return -1;
		}

		total += num;
		if ((size_t)num != len)
			break;

		i += n;
	}

	return total;
}

/* The most that bgp_write() takes from an output queue in one go, about */
#define BGP_WRITE_BYTES_MAX (256 * 1024 * 1024)

static uint16_t bgp_write(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;
	uint8_t type;
	struct stream *s;
	int update_last_write = 0;
	unsigned int count;
	uint32_t uo = 0;
	uint16_t status = 0;
	uint32_t wpkt_quanta_old;

	int writenum = 0;
	int num;
	unsigned int iovsz;
	unsigned int strmsz;
	unsigned int total_written;
	size_t offset = 0;
	size_t offset_start = 0;
	bool range_progress = false;
	time_t now;

	wpkt_quanta_old = atomic_load_explicit(&peer->bgp->wpkt_quanta,
					       memory_order_relaxed);
	/* EXPERIMENT: write-quanta can be more than what one writev() takes */
	if (wpkt_quanta_old > 1024)
		wpkt_quanta_old = 1024;
	struct stream *ostreams[wpkt_quanta_old];
	struct stream **streams = ostreams;
	struct iovec iov[wpkt_quanta_old];

	s = stream_ring_peek(connection->obuf, 0);

	if (!s)
		goto done;

	count = iovsz = 0;
	/*
	 * A stream can be a range of a chunk, see stream_chunk_range(), which is
	 * as big as a chunk at most: what is taken in one go stays far under
	 * what writenum can hold.
	 */
	while (count < wpkt_quanta_old && iovsz < array_size(iov) && s &&
	       writenum < BGP_WRITE_BYTES_MAX) {
		ostreams[iovsz] = s;
		iov[iovsz].iov_base = STREAM_DATA(s) + s->getp;
		iov[iovsz].iov_len = STREAM_READABLE(s);
		writenum += STREAM_READABLE(s);
		++iovsz;
		++count;
		s = stream_ring_peek(connection->obuf, count);
	}

	/* Skip the part of the first packet that was written earlier */
	offset = stream_ring_get_offset(connection->obuf);
	offset_start = offset;
	iov[0].iov_base = STREAM_DATA(ostreams[0]) + ostreams[0]->getp + offset;
	iov[0].iov_len -= offset;
	writenum -= offset;

	strmsz = iovsz;
	total_written = 0;

	do {
		num = bgp_writev_streams(connection->fd, streams, iov, iovsz);

		if (num < 0) {
			if (!ERRNO_IO_RETRY(errno)) {
				BGP_EVENT_ADD(connection, TCP_fatal_error);
				SET_FLAG(status, BGP_IO_FATAL_ERR);
			} else {
				SET_FLAG(status, BGP_IO_TRANS_ERR);
			}

			break;
		} else if (num != writenum) {
			unsigned int msg_written = 0;
			unsigned int ic = iovsz;

			for (unsigned int i = 0; i < ic; i++) {
				size_t ss = iov[i].iov_len;

				if (ss > (unsigned int) num)
					break;

				msg_written++;
				iovsz--;
				writenum -= ss;
				num -= ss;
			}

			total_written += msg_written;

			assert(total_written < count);

			memmove(&iov, &iov[msg_written],
				sizeof(iov[0]) * iovsz);
			streams = &streams[msg_written];
			if (msg_written)
				offset = 0;
			offset += num;
			iov[0].iov_base = STREAM_DATA(streams[0]) + streams[0]->getp + offset;
			iov[0].iov_len = STREAM_READABLE(streams[0]) - offset;

			writenum -= num;
			num = 0;
			assert(writenum > 0);
		} else {
			total_written = strmsz;
			offset = 0;
		}

	} while (num != writenum);

	/* Handle statistics */
	for (unsigned int i = 0; i < total_written; i++) {
		s = stream_ring_pop(connection->obuf);

		assert(s == ostreams[i]);

		/* Retrieve BGP packet type. */
		type = stream_getc_from(s, BGP_MARKER_SIZE + 2);

		switch (type) {
		case BGP_MSG_OPEN:
			atomic_fetch_add_explicit(&peer->open_out, 1,
						  memory_order_relaxed);
			break;
		case BGP_MSG_UPDATE:
			atomic_fetch_add_explicit(&peer->update_out, s->pkts,
						  memory_order_relaxed);
			uo += s->pkts;
			break;
		case BGP_MSG_NOTIFY:
			atomic_fetch_add_explicit(&peer->notify_out, 1,
						  memory_order_relaxed);
			/* Double start timer. */
			peer->v_start *= 2;

			/* Overflow check. */
			if (peer->v_start >= (60 * 2))
				peer->v_start = (60 * 2);

			/*
			 * Handle Graceful Restart case where the state changes
			 * to Connect instead of Idle.
			 */
			BGP_EVENT_ADD(connection, BGP_Stop);
			goto done;

		case BGP_MSG_KEEPALIVE:
			atomic_fetch_add_explicit(&peer->keepalive_out, 1,
						  memory_order_relaxed);
			break;
		case BGP_MSG_ROUTE_REFRESH_NEW:
		case BGP_MSG_ROUTE_REFRESH_OLD:
			atomic_fetch_add_explicit(&peer->refresh_out, 1,
						  memory_order_relaxed);
			break;
		case BGP_MSG_CAPABILITY:
			atomic_fetch_add_explicit(&peer->dynamic_cap_out, 1,
						  memory_order_relaxed);
			break;
		}

		stream_free(s);
		ostreams[i] = NULL;
		update_last_write = 1;
	}

	/* Remember how far we got into the packet that is first now */
	if (offset)
		stream_ring_set_offset(connection->obuf, offset);

	/*
	 * A stream that is a range of packets can take a slow peer a long time:
	 * what the peer took of it is progress of the queue, like a packet is.
	 */
	if (offset > (total_written ? 0 : offset_start)) {
		s = stream_ring_peek(connection->obuf, 0);
		if (s && s->pkts > 1)
			range_progress = true;
	}

done : {
	now = monotime(NULL);
	/*
	 * Update last_update if UPDATEs were written.
	 * Note: that these are only updated at end,
	 *       not per message (i.e., per loop)
	 */
	if (uo)
		atomic_store_explicit(&peer->last_update, now,
				      memory_order_relaxed);

	/* If we TXed any flavor of packet */
	if (update_last_write) {
		atomic_store_explicit(&peer->last_write, now,
				      memory_order_relaxed);
		atomic_store_explicit(&connection->last_sendq_ok, now, memory_order_relaxed);
	} else if (range_progress) {
		atomic_store_explicit(&connection->last_sendq_ok, now, memory_order_relaxed);
	}
}

	return status;
}

/* Each I/O thread has its own */
static _Thread_local uint8_t ibuf_scratch[BGP_IBUF_WORK_SIZE];
/*
 * Reads a chunk of data from peer->connection.fd into
 * peer->connection.ibuf_work.
 *
 * code_p
 *    Pointer to location to store FSM event code in case of fatal error.
 *
 * @return status flag (see top-of-file)
 *
 * PLEASE NOTE:  ibuf_scratch is what the I/O thread that runs this reads
 * into, and nothing of it is kept from one call to the next.
 */
static uint16_t bgp_read(struct peer_connection *connection, int *code_p)
{
	size_t readsize; /* how many bytes we want to read */
	ssize_t nbytes;  /* how many bytes we actually read */
	size_t ibuf_work_space; /* space we can read into the work buf */
	uint16_t status = 0;

	if (connection->ibuf_work)
		ibuf_work_space = ringbuf_space(connection->ibuf_work);
	else
		ibuf_work_space = BGP_IBUF_WORK_SIZE;

	if (ibuf_work_space == 0)
		return 0;

	readsize = MIN(ibuf_work_space, sizeof(ibuf_scratch));

#ifdef __clang_analyzer__
	/* clang-SA doesn't want you to call read() while holding a mutex */
	(void)readsize;
	nbytes = 0;
#else
	nbytes = read(connection->fd, ibuf_scratch, readsize);
#endif

	/* EAGAIN or EWOULDBLOCK; come back later */
	if (nbytes < 0 && ERRNO_IO_RETRY(errno)) {
		SET_FLAG(status, BGP_IO_TRANS_ERR);
	} else if (nbytes < 0) {
		/* Fatal error; tear down session */
		flog_err(EC_BGP_UPDATE_RCV,
			 "%s [Error] bgp_read_packet error: %s",
			 connection->peer->host, safe_strerror(errno));

		/* Handle the error in the main pthread. */
		if (code_p)
			*code_p = TCP_fatal_error;

		SET_FLAG(status, BGP_IO_FATAL_ERR);

	} else if (nbytes == 0) {
		/* Received EOF / TCP session closed */
		if (bgp_debug_neighbor_events(connection->peer))
			zlog_debug("%s [Event] BGP connection closed fd %d",
				   connection->peer->host, connection->fd);

		/* Handle the error in the main pthread. */
		if (code_p)
			*code_p = TCP_connection_closed;

		SET_FLAG(status, BGP_IO_FATAL_ERR);
	} else {
		/* Allocate ibuf_work on demand to hold partial packets */
		if (!connection->ibuf_work)
			connection->ibuf_work = ringbuf_new(BGP_IBUF_WORK_SIZE);

		assert(ringbuf_put(connection->ibuf_work, ibuf_scratch,
				   nbytes) == (size_t)nbytes);
	}

	return status;
}

/*
 * Called after we have read a BGP packet header. Validates marker, message
 * type and packet length. If any of these aren't correct, sends a notify.
 *
 * Assumes that there are at least BGP_HEADER_SIZE readable bytes in the input
 * buffer.
 */
static bool validate_header(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;
	uint16_t size;
	uint8_t type;
	struct ringbuf *pkt = connection->ibuf_work;

	static const uint8_t m_correct[BGP_MARKER_SIZE] = {
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
	uint8_t m_rx[BGP_MARKER_SIZE] = {0x00};

	if (ringbuf_peek(pkt, 0, m_rx, BGP_MARKER_SIZE) != BGP_MARKER_SIZE)
		return false;

	if (memcmp(m_correct, m_rx, BGP_MARKER_SIZE) != 0) {
		bgp_notify_io_invalid(connection, BGP_NOTIFY_HEADER_ERR,
				      BGP_NOTIFY_HEADER_NOT_SYNC, NULL, 0);
		return false;
	}

	/* Get size and type in network byte order. */
	ringbuf_peek(pkt, BGP_MARKER_SIZE, &size, sizeof(size));
	ringbuf_peek(pkt, BGP_MARKER_SIZE + 2, &type, sizeof(type));

	size = ntohs(size);

	/* BGP type check. */
	if (type != BGP_MSG_OPEN && type != BGP_MSG_UPDATE
	    && type != BGP_MSG_NOTIFY && type != BGP_MSG_KEEPALIVE
	    && type != BGP_MSG_ROUTE_REFRESH_NEW
	    && type != BGP_MSG_ROUTE_REFRESH_OLD
	    && type != BGP_MSG_CAPABILITY) {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%s unknown message type 0x%02x", peer->host,
				   type);

		bgp_notify_io_invalid(connection, BGP_NOTIFY_HEADER_ERR,
				      BGP_NOTIFY_HEADER_BAD_MESTYPE, &type, 1);
		return false;
	}

	/* Minimum packet length check. */
	if ((size < BGP_HEADER_SIZE) || (size > peer->max_packet_size)
	    || (type == BGP_MSG_OPEN && size < BGP_MSG_OPEN_MIN_SIZE)
	    || (type == BGP_MSG_UPDATE && size < BGP_MSG_UPDATE_MIN_SIZE)
	    || (type == BGP_MSG_NOTIFY && size < BGP_MSG_NOTIFY_MIN_SIZE)
	    || (type == BGP_MSG_KEEPALIVE && size != BGP_MSG_KEEPALIVE_MIN_SIZE)
	    || (type == BGP_MSG_ROUTE_REFRESH_NEW
		&& size < BGP_MSG_ROUTE_REFRESH_MIN_SIZE)
	    || (type == BGP_MSG_ROUTE_REFRESH_OLD
		&& size < BGP_MSG_ROUTE_REFRESH_MIN_SIZE)
	    || (type == BGP_MSG_CAPABILITY
		&& size < BGP_MSG_CAPABILITY_MIN_SIZE)) {
		if (bgp_debug_neighbor_events(peer)) {
			zlog_debug("%s bad message length - %d for %s",
				   peer->host, size,
				   type == 128 ? "ROUTE-REFRESH"
					       : bgp_type_str[(int)type]);
		}

		uint16_t nsize = htons(size);

		bgp_notify_io_invalid(connection, BGP_NOTIFY_HEADER_ERR,
				      BGP_NOTIFY_HEADER_BAD_MESLEN, (unsigned char *)&nsize, 2);
		return false;
	}

	return true;
}
