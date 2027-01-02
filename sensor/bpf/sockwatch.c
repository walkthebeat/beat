// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
/* sockwatch to:PORT:MS[:quiet][:open]... from:PORT:MS[:quiet][:open]... listen:PORT...
 *           to:*:MS[:quiet][:open]=UNIT...     from:*:MS[:quiet][:open]=UNIT...     listen:*=UNIT...
 *
 * How the connections to and from these ports of this network namespace fare, and what listens on them. With a UNIT, those of a
 * systemd unit's processes, whatever the port. It writes a line of JSON at
 * once, and then one each second.
 *   stuck      the connections that are stuck, or were since the last line, for MS or longer
 *   tried      how the attempts to connect that ended since the last line did
 *   listening  what listens now
 *   open       with :open, how many connections are open
 * The programs are in sockwatch.bpf.c. The sensor reads this (sensor/src/watch_sockets.rs). */
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "sockwatch.h"
#include "sockwatch.skel.h"

#define BATCH 4096
#define MOST 1000 /* connections in one line: a fault that has more is no different */

static int said; /* in this list */
static const char *sep(void) { return said++ ? "," : ""; }

static const char *addr(const __u8 *a)
{
	static char s[2][INET6_ADDRSTRLEN];
	static int i;
	static const __u8 v4[12] = { [10] = 0xff, [11] = 0xff };
	int is4 = !memcmp(a, v4, 12);
	i = !i;
	return inet_ntop(is4 ? AF_INET : AF_INET6, is4 ? a + 12 : a, s[i], sizeof(s[i]));
}

static void stuck(const struct conn *c, int state, __u64 ns)
{
	static const char *const STATES[] = { "silent", "lost", "not-reading", "not-answering", "quiet" };
	if (said < MOST)
		printf("%s{\"way\":\"%s\",\"port\":%u,\"local\":\"%s\",\"remote\":\"%s\",\"state\":\"%s\",\"ms\":%llu,\"cgroup\":%llu}", sep(),
		       c->way & TO ? "to" : "from", c->port, addr(c->local), addr(c->remote), STATES[state],
		       (unsigned long long)ns / 1000000, (unsigned long long)c->cgroup);
}

static int on_ended(void *ctx, void *data, size_t size)
{
	const struct ended *e = data;
	stuck(&e->c, e->state, e->lasted);
	return 0;
}

static void since(const struct conn *c, int state, __u64 at, __u64 now)
{
	if (at && now > at && now - at >= c->hold)
		stuck(c, state, now - at);
}

static void check(const struct conn *c, __u64 now)
{
	int how = c->lost ? LOST : c->full ? NOT_READING : SILENT;

	since(c, how, c->lost ?: c->full ?: c->way & TO ? c->asked : 0, now);
	since(c, NOT_ANSWERING, c->owed, now);
	since(c, IS_QUIET, c->came, now);
}

/* Open connections by what they have in common: the end that is watched, and for `to` the unit. */
static struct { const char *way; __u8 at[16]; __u64 cgroup; __u32 port, n; } open_[8192];

static void count(const struct conn *c)
{
	const __u8 *at = c->way & TO ? c->remote : c->local;
	__u64 cgroup = c->cgroup, h = cgroup * 31 + c->port + (c->way & TO);

	for (int i = 0; i < 16; i++)
		h = h * 31 + at[i];
	for (size_t i = 0; i < sizeof(open_) / sizeof(*open_); i++) {
		typeof(*open_) *o = &open_[(h + i) % (sizeof(open_) / sizeof(*open_))];
		const char *way = c->way & TO ? "to" : "from";

		if (!o->n) {
			o->way = way;
			o->port = c->port;
			o->cgroup = cgroup;
			memcpy(o->at, at, 16);
		}
		if (!strcmp(o->way, way) && o->port == c->port && o->cgroup == cgroup && !memcmp(o->at, at, 16)) {
			o->n++;
			return;
		}
	}
}

static const char *how(const struct attempt *a)
{
	switch (a->cut ? ECONNRESET : a->err) {
	case 0: return "reached";
	case ECONNRESET: return "cut";
	case ECONNREFUSED: return "refused";
	case ETIMEDOUT: case GAVE_UP: return "timeout";
	case EHOSTUNREACH: case ENETUNREACH: return "unreachable";
	case EADDRNOTAVAIL: return "no port left";
	default: return strerror(a->err);
	}
}

static int look(struct sockwatch_bpf *b, struct ring_buffer *over)
{
	static struct conn conns[BATCH];
	static __u64 keys[BATCH];
	struct listening l;
	struct attempt a;
	struct timespec ts;
	__u64 now, n, at, key, *prev;
	int fd = bpf_map__fd(b->maps.conns), err;
	__u32 got;
	void *from = NULL;

	said = 0;
	memset(open_, 0, sizeof(open_));
	printf("{\"stuck\":[");
	ring_buffer__consume(over);
	clock_gettime(CLOCK_MONOTONIC, &ts);
	now = ts.tv_sec * 1000000000ULL + ts.tv_nsec;
	do {
		got = BATCH;
		err = bpf_map_lookup_batch(fd, from, &at, keys, conns, &got, NULL);
		if (err && err != -ENOENT)
			return fprintf(stderr, "sockwatch: reading the connections: %s\n", strerror(-err)), -1;
		for (__u32 i = 0; i < got; i++) {
			check(&conns[i], now);
			if (conns[i].way & OPEN)
				count(&conns[i]);
		}
		from = &at;
	} while (!err);
	said = 0;
	printf("],\"tried\":[");
	fd = bpf_map__fd(b->maps.attempts);
	while (!bpf_map_get_next_key(fd, NULL, &a)) {
		if (bpf_map_lookup_elem(fd, &a, &n))
			n = 0;
		bpf_map_delete_elem(fd, &a);
		if (n)
			printf("%s{\"port\":%u,\"remote\":\"%s\",\"how\":\"%s\",\"n\":%llu,\"cgroup\":%llu}", sep(), a.port, addr(a.remote),
			       how(&a),
			       (unsigned long long)n, (unsigned long long)a.cgroup);
	}
	said = 0;
	printf("],\"listening\":[");
	fd = bpf_map__fd(b->maps.listeners);
	for (prev = NULL; !bpf_map_get_next_key(fd, prev, &key); prev = &at, at = key)
		if (!bpf_map_lookup_elem(fd, &key, &l))
			printf("%s{\"on\":\"%s\",\"port\":%u,\"v6only\":%s,\"full\":%s,\"cgroup\":%llu}", sep(), addr(l.on), l.port,
			       l.v6only ? "true" : "false", l.full ? "true" : "false", (unsigned long long)l.cgroup);
	said = 0;
	printf("],\"open\":[");
	for (size_t i = 0; i < sizeof(open_) / sizeof(*open_); i++)
		if (open_[i].n)
			printf("%s{\"way\":\"%s\",\"port\":%u,\"at\":\"%s\",\"n\":%u,\"cgroup\":%llu}", sep(), open_[i].way, open_[i].port,
			       addr(open_[i].at), open_[i].n, (unsigned long long)open_[i].cgroup);
	printf("]}\n");
	return fflush(stdout);
}

static int fail(const char *what, int err)
{
	return fprintf(stderr, "sockwatch: %s: %s\n", what, strerror(err < 0 ? -err : err)), 1;
}

int main(int argc, char **argv)
{
	struct sockwatch_bpf *b = sockwatch_bpf__open();
	struct ring_buffer *over;
	struct timespec tick;
	struct stat net;
	__u64 dropped = 0;
	char buf[4096];
	int err, it, n;

	if (!b)
		return fail("it does not open", errno);
	if (stat("/proc/self/ns/net", &net) || clock_getres(CLOCK_MONOTONIC_COARSE, &tick))
		return fail("this namespace, or the clock's tick", errno);
	b->rodata->netns = net.st_ino;
	b->rodata->tick_ms = tick.tv_nsec / 1000000;
	for (int i = 1; i < argc; i++)
		if (strchr(argv[i], '='))
			b->rodata->by_unit = true;
	if ((err = sockwatch_bpf__load(b)))
		return fail("the kernel does not take it", err);
	for (int i = 1; i < argc; i++) {
		struct watched_port p = {};
		char way[8], unit[UNIT] = {}, *name = strchr(argv[i], '=');
		__u32 port = 0;
		unsigned long long ms = 0;

		if (name) {
			*name++ = 0;
			if (!*name || strlen(name) >= UNIT)
				return fprintf(stderr, "sockwatch: a unit's name is 1 to %d bytes long: %s\n", UNIT - 1, name), 2;
			strcpy(unit, name);
			n = sscanf(argv[i], "%7[a-z]:*:%llu", way, &ms) + !!strstr(argv[i], ":*");
		} else {
			n = sscanf(argv[i], "%7[a-z]:%u:%llu", way, &port, &ms);
		}
		__u32 also = (strstr(argv[i], ":quiet") ? QUIET : 0) | (strstr(argv[i], ":open") ? OPEN : 0);
		__u8 bit = !strcmp(way, "to") ? TO : !strcmp(way, "from") ? FROM : !strcmp(way, "listen") ? LISTEN : 0;
		if (n < 2 || !bit || (!name && !port) || port > 65535 || (bit != LISTEN && !ms))
			return fprintf(stderr, "sockwatch: %s is not to:PORT:MS, from:PORT:MS (then :quiet, :open) or listen:PORT, or with * and =UNIT\n", argv[i]), 2;
		int map = bpf_map__fd(name ? b->maps.units : b->maps.ports);
		const void *key = name ? (void *)unit : &port;
		bpf_map_lookup_elem(map, key, &p);
		p.way |= bit | also;
		if (ms && (!p.hold || ms * 1000000 < p.hold))
			p.hold = ms * 1000000; /* the shortest: the reader has each its own */
		if (bpf_map_update_elem(map, key, &p, BPF_ANY))
			return fail(argv[i], errno);
	}
	if ((err = sockwatch_bpf__attach(b)))
		return fail("the kernel does not attach it", err);
	over = ring_buffer__new(bpf_map__fd(b->maps.over), on_ended, NULL, NULL);
	if (!over)
		return fail("no ring buffer", errno);
	it = bpf_iter_create(bpf_link__fd(b->links.on_start));
	if (it < 0)
		return fail("the sockets that are there", errno);
	while ((n = read(it, buf, sizeof(buf))) > 0)
		;
	if (n < 0)
		return fail("the sockets that are there", errno);
	close(it);
	while (!look(b, over)) {
		if (b->bss->dropped != dropped)
			fprintf(stderr, "sockwatch: %llu connections past the table's size are not watched\n",
				(unsigned long long)(dropped = b->bss->dropped));
		sleep(1);
	}
	return 1;
}
