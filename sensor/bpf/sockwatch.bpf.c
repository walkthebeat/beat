// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
/* How the connections to and from a few ports fare. It reads the kernel's own record of a connection and the header of a
 * segment, never what a segment carries, and changes nothing. Attached as raw tracepoints and fentries: these need no perf
 * event, which Debian keeps for CAP_SYS_ADMIN. Only the network namespace that sockwatch runs in is watched. */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>
#include "sockwatch.h"

#define AF_INET 2
#define AF_INET6 10
#define EPIPE 32
#define EADDRNOTAVAIL 99
#define ECONNRESET 104
#define ETIMEDOUT 110

char LICENSE[] SEC("license") = "Dual BSD/GPL";

const volatile __u32 netns = 0;
const volatile __u32 tick_ms = 0;

/* Which ports are watched. Every message on the host looks here, so it is an array. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, struct watched_port);
} ports SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, __u64);
	__type(value, struct conn);
} conns SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__type(value, struct listening);
} listeners SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct attempt);
	__type(value, __u64);
} attempts SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 << 10);
} over SEC(".maps");

__u64 dropped = 0; /* connections past the size of the table: not watched */

static __always_inline struct watched_port *watched(struct sock *sk, __u16 *port, __u8 *way)
{
	__u32 theirs = bpf_ntohs(sk->__sk_common.skc_dport), ours = sk->__sk_common.skc_num;
	struct watched_port *to = bpf_map_lookup_elem(&ports, &theirs), *from;

	if (to && to->way & TO) {
		*port = theirs;
		*way = TO;
		return to;
	}
	from = bpf_map_lookup_elem(&ports, &ours);
	if (from && from->way & FROM) {
		*port = ours;
		*way = FROM;
		return from;
	}
	return NULL;
}

static __always_inline bool here(struct sock *sk)
{
	return sk->__sk_common.skc_net.net->ns.inum == netns;
}

static __always_inline void v4(__u8 *to, __be32 a)
{
	to[10] = to[11] = 0xff;
	__builtin_memcpy(to + 12, &a, 4);
}

static __always_inline void remote_of(struct sock *sk, __u8 *to)
{
	if (sk->__sk_common.skc_family == AF_INET)
		v4(to, sk->__sk_common.skc_daddr);
	else
		bpf_core_read(to, 16, &sk->__sk_common.skc_v6_daddr);
}

static __always_inline void local_of(struct sock *sk, __u8 *to)
{
	if (sk->__sk_common.skc_family == AF_INET)
		v4(to, sk->__sk_common.skc_rcv_saddr);
	else
		bpf_core_read(to, 16, &sk->__sk_common.skc_v6_rcv_saddr);
}

/* Its record, made when it opens, or by on_start. */
static __always_inline struct conn *conn(struct sock *sk, int state)
{
	__u64 id = (__u64)sk;
	__u16 port, family = sk->__sk_common.skc_family;
	__u8 way;
	struct watched_port *p = watched(sk, &port, &way);
	struct conn *c, new = {};

	if (!p || state != TCP_ESTABLISHED || !here(sk))
		return NULL;
	c = bpf_map_lookup_elem(&conns, &id);
	if (c || (family != AF_INET && family != AF_INET6))
		return c;
	new.way = way | (p->way & (QUIET | OPEN));
	if (p->way & QUIET)
		new.came = bpf_ktime_get_ns();
	new.port = port;
	new.hold = p->hold;
	new.cgroup = BPF_CORE_READ(sk, sk_cgrp_data.cgroup, kn, id);
	local_of(sk, new.local);
	remote_of(sk, new.remote);
	if (bpf_map_update_elem(&conns, &id, &new, BPF_NOEXIST))
		__sync_fetch_and_add(&dropped, 1);
	return bpf_map_lookup_elem(&conns, &id);
}

static __always_inline struct conn *known(struct sock *sk)
{
	return conn(sk, sk->__sk_common.skc_state);
}

/* It is not stuck in this way any more. Said from here, so that no wait is too short to be seen between two looks. */
static __always_inline void end(struct conn *c, __u64 *since, __u64 state)
{
	__u64 began = *since, now;
	struct ended *e;

	if (!began)
		return;
	*since = 0;
	now = bpf_ktime_get_ns();
	if (now - began < c->hold || (state == SILENT && c->way & FROM))
		return;
	e = bpf_ringbuf_reserve(&over, sizeof(*e), 0);
	if (!e)
		return;
	__builtin_memcpy(&e->c, c, sizeof(*c));
	e->since = began;
	e->lasted = now - began;
	e->state = state;
	bpf_ringbuf_submit(e, 0);
}

/* Keep-alive of gRPC and HTTP/2: after a pause, one end sends a ping, and the other sends it back. No answer to that is due,
 * though it was sent last. What a segment carries is not read, so it is told by this: small, unasked, after a second or more
 * in which nothing went either way, and then as much comes back. */
static __always_inline __u32 ping(struct tcp_sock *tp, __u32 size)
{
	__u32 now = bpf_jiffies64(), sent = now - tp->lsndtime, came = now - tp->inet_conn.icsk_ack.lrcvtime;

	return size <= PING && (sent < came ? sent : came) * tick_ms >= 1000 ? size : 0;
}

/* Everything that is sent goes through here, what the kernel encrypts too. */
SEC("fentry/tcp_sendmsg_locked")
int BPF_PROG(on_send, struct sock *sk, struct msghdr *msg, size_t size)
{
	struct conn *c = known(sk);
	struct tcp_sock *tp;

	if (!c || !(tp = bpf_skc_to_tcp_sock(sk)))
		return 0;
	if (c->way & FROM) {
		c->ping = c->owed ? 0 : ping(tp, size);
		end(c, &c->owed, NOT_ANSWERING);
	} else if (c->ping) {
		bool back = size == c->ping;

		c->ping = 0;
		if (back)
			return 0;
	}
	if (!c->asked || tp->write_seq - c->asked_at >= LARGE) {
		c->asked = bpf_ktime_get_ns();
		c->asked_at = tp->write_seq;
	}
	if (c->closed && !c->full)
		c->full = bpf_ktime_get_ns();
	return 0;
}

/* Each segment that comes on an established connection, before the kernel takes it. */
SEC("tp_btf/tcp_probe")
int BPF_PROG(on_segment, struct sock *sk, struct sk_buff *skb)
{
	struct conn *c = known(sk);
	struct tcp_sock *tp;
	struct tcphdr th;

	if (!c || !(tp = bpf_skc_to_tcp_sock(sk)) || bpf_probe_read_kernel(&th, sizeof(th), skb->data))
		return 0;
	/* What comes is the next byte, and not one after a hole. */
	if (skb->len > th.doff * 4 && (__s32)(bpf_ntohl(th.seq) - tp->rcv_nxt) <= 0 &&
	    (__s32)(bpf_ntohl(th.seq) + skb->len - th.doff * 4 - tp->rcv_nxt) > 0) {
		__u32 size = skb->len - th.doff * 4;
		bool back = c->way & FROM && c->ping == size;

		c->ping = c->way & TO && !c->asked ? ping(tp, size) : 0;
		end(c, &c->asked, SILENT);
		if (c->way & FROM && !back && (!c->owed || tp->rcv_nxt - c->owed_at >= LARGE)) {
			c->owed = bpf_ktime_get_ns();
			c->owed_at = tp->rcv_nxt;
		}
		if (c->way & QUIET) {
			end(c, &c->came, IS_QUIET);
			c->came = bpf_ktime_get_ns();
		}
	}
	if (c->lost && (__s32)(bpf_ntohl(th.ack_seq) - c->una) > 0)
		end(c, &c->lost, LOST);
	c->closed = !th.window;
	if (!c->closed)
		end(c, &c->full, NOT_READING);
	else if (!c->full && tp->write_seq != tp->snd_nxt)
		c->full = bpf_ktime_get_ns();
	return 0;
}

/* An attempt to connect, or a connection, ended like this. */
static __always_inline void tried(struct sock *sk, int err, bool cut)
{
	struct attempt a = { .err = err, .cut = cut };
	__u64 one = 1, *n;
	__u8 way;

	if (!watched(sk, &a.port, &way) || way != TO || !here(sk))
		return;
	a.cgroup = BPF_CORE_READ(sk, sk_cgrp_data.cgroup, kn, id);
	remote_of(sk, a.remote);
	n = bpf_map_lookup_elem(&attempts, &a);
	if (n)
		__sync_fetch_and_add(n, 1);
	else
		bpf_map_update_elem(&attempts, &a, &one, BPF_NOEXIST);
}

SEC("tp_btf/tcp_retransmit_skb")
int BPF_PROG(on_retransmit, struct sock *sk, struct sk_buff *skb)
{
	struct tcp_sock *tp = bpf_skc_to_tcp_sock(sk);
	struct conn *c;

	if (!tp)
		return 0;
	if (sk->__sk_common.skc_state == TCP_SYN_SENT && tp->total_retrans == 2)
		tried(sk, sk->sk_err_soft ?: ETIMEDOUT, false);
	if (!(c = known(sk)) || c->lost)
		return 0;
	c->una = tp->snd_una;
	c->lost = bpf_ktime_get_ns();
	return 0;
}

static __always_inline bool full(struct sock *sk)
{
	return sk->sk_ack_backlog > sk->sk_max_ack_backlog;
}

static __always_inline void listens(struct sock *sk)
{
	__u32 port = sk->__sk_common.skc_num;
	struct watched_port *p = bpf_map_lookup_elem(&ports, &port);
	struct listening l = {};
	__u64 id = (__u64)sk;

	if (!p || !(p->way & LISTEN) || !here(sk))
		return;
	l.port = port;
	l.v6only = BPF_CORE_READ_BITFIELD_PROBED(sk, __sk_common.skc_ipv6only);
	local_of(sk, l.on);
	if (full(sk))
		l.full = bpf_ktime_get_ns();
	if (bpf_map_update_elem(&listeners, &id, &l, BPF_NOEXIST))
		__sync_fetch_and_add(&dropped, 1);
}

/* A client asks for a connection. */
SEC("fentry/tcp_conn_request")
int BPF_PROG(on_client, void *ops, void *af_ops, struct sock *sk)
{
	__u64 id = (__u64)sk;
	struct listening *l;

	if (full(sk) && (l = bpf_map_lookup_elem(&listeners, &id)) && !l->full)
		l->full = bpf_ktime_get_ns();
	return 0;
}

/* The service takes one. Clients are no longer turned away once half of the queue is free: one that is merely too slow
 * takes one and the next client fills its place. */
SEC("fentry/inet_csk_accept")
int BPF_PROG(on_accept, struct sock *sk)
{
	__u64 id = (__u64)sk;
	struct listening *l;

	if (sk->sk_ack_backlog <= sk->sk_max_ack_backlog / 2 && (l = bpf_map_lookup_elem(&listeners, &id)) && l->full)
		l->full = 0;
	return 0;
}

/* Run once, when the rest is attached: what listens, and which connections are stuck already. */
SEC("iter/tcp")
int on_start(struct bpf_iter__tcp *ctx)
{
	struct sock_common *skc = ctx->sk_common;
	struct tcp_sock *tp = skc ? bpf_skc_to_tcp_sock(skc) : NULL;
	__u32 now = bpf_jiffies64(), sent, came, acked;
	__u64 ns = bpf_ktime_get_ns();
	struct sock *sk = (struct sock *)tp;
	struct conn *c;

	if (!tp)
		return 0;
	if (sk->__sk_common.skc_state == TCP_LISTEN) {
		listens(sk);
		return 0;
	}
	if (!(c = known(sk)))
		return 0;
	sent = tp->lsndtime;
	came = tp->inet_conn.icsk_ack.lrcvtime;
	acked = tp->rcv_tstamp;
	if (c->way & QUIET)
		c->came = ns - (__u64)(now - came) * tick_ms * 1000000;
	/* A request that came in the tick of the answer before it is missed: most often it was answered in that tick. */
	if (c->way & FROM && !c->owed && tp->bytes_received && (!tp->bytes_sent || (__s32)(came - sent) > 0)) {
		c->owed = ns - (__u64)(now - came) * tick_ms * 1000000;
		c->owed_at = tp->rcv_nxt;
	}
	if (c->asked || c->lost || c->full)
		return 0;
	if (tp->packets_out) {
		if (tp->inet_conn.icsk_retransmits) {
			c->una = tp->snd_una;
			c->lost = ns;
		}
		return 0;
	}
	if (tp->write_seq != tp->snd_nxt) {
		c->closed = 1;
		c->full = ns;
		return 0;
	}
	/* Whoever sent last waits. An answer and the next request often fall in one tick of this clock. Then the
	 * acknowledgement tells: an answer brings its own, and a request left without one is acknowledged alone, within
	 * a quarter of a second. Later ones are of keep-alives, and say nothing. */
	if (tp->bytes_acked > 1 && (!tp->bytes_received || (__s32)(sent - came) > 0 ||
	    (sent == came && acked != came && (acked - came) * tick_ms <= 250))) {
		c->asked = ns - (__u64)(now - sent) * tick_ms * 1000000;
		c->asked_at = tp->write_seq;
	}
	return 0;
}

SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(on_state, struct sock *sk, int before, int after)
{
	struct tcp_sock *tp;
	__u64 id = (__u64)sk;
	int err = sk->sk_err;
	struct conn *c;

	if (sk->sk_protocol != IPPROTO_TCP)
		return 0;
	if (after == TCP_LISTEN)
		listens(sk);
	if (before == TCP_LISTEN)
		bpf_map_delete_elem(&listeners, &id);
	if (after == TCP_ESTABLISHED)
		conn(sk, after);
	if (before == TCP_ESTABLISHED && (c = bpf_map_lookup_elem(&conns, &id))) {
		/* Cut while an answer was to come, by a reset or by an ordinary end. An idle one is closed all day long. That the
		 * other end is gone matters on an idle one too. */
		if (c->asked ? after == TCP_CLOSE_WAIT || (after == TCP_CLOSE && err) :
			       after == TCP_CLOSE && err && err != ECONNRESET && err != EPIPE)
			tried(sk, err ?: ECONNRESET, true);
		end(c, &c->lost, LOST); /* the first that holds says it */
		end(c, &c->full, NOT_READING);
		end(c, &c->asked, SILENT);
		end(c, &c->owed, NOT_ANSWERING);
		end(c, &c->came, IS_QUIET);
		bpf_map_delete_elem(&conns, &id);
	}
	if (before != TCP_SYN_SENT)
		return 0;
	if (after == TCP_ESTABLISHED)
		tried(sk, 0, false);
	else if (after == TCP_CLOSE && (tp = bpf_skc_to_tcp_sock(sk))) {
		/* What a router said while the program held the socket is kept aside as a soft error. */
		int soft = sk->sk_err_soft;

		if (tp->total_retrans < 2 || (err && err != ETIMEDOUT && err != soft)) /* else counted then */
			tried(sk, err ?: soft ?: tp->segs_out ? GAVE_UP : EADDRNOTAVAIL, false);
	}
	return 0;
}
