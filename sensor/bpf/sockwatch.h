/* What sockwatch.bpf.c keeps and sockwatch.c reads. */
#ifndef SOCKWATCH_H
#define SOCKWATCH_H

/* A watched port is at the other end, or is ours, or is one that something should listen on. Of its connections, one may ask
 * how long nothing has come, and how many are open. */
enum { TO = 1, FROM = 2, LISTEN = 4, QUIET = 8, OPEN = 16 };

/* A systemd unit, by the name of its cgroup's directory: all it listens on, or connects to, is watched, whatever the port. */
#define UNIT 128
#define UNITS 128
#define DEEP 8 /* cgroups between a socket's and its unit's */

/* A watched port, or unit: what is watched there, and how long one connection may be stuck before that is worth saying. */
struct watched_port {
	__u64 hold;
	__u64 way;
};

/* A connection to or from a watched port. Times are of the monotonic clock, in nanoseconds; 0 is no. */
struct conn {
	__u64 asked;	/* the first send since anything came: what waits for an answer */
	__u64 owed;	/* the first that came since we sent anything: what waits for ours */
	__u64 came;	/* the last that came, for QUIET */
	__u64 lost;	/* the first time something was sent again, and nothing was acknowledged since */
	__u64 full;	/* the other end takes no more, and there is more to send */
	__u64 hold;
	__u64 cgroup;	/* where the socket was made: its directory's inode */
	__u8 local[16];	/* IPv4 as IPv6 writes it */
	__u8 remote[16];
	__u32 una;	/* the first byte that was not acknowledged when `lost` began */
	__u32 asked_at;	/* the byte at which `asked` began, and `owed` */
	__u32 owed_at;
	__u32 ping;	/* the size of the last message, if it was small, came after a pause and answered nothing */
	__u16 port;	/* the watched one: of the end that listens */
	__u8 way;	/* TO or FROM, with QUIET and OPEN */
	__u8 closed;	/* the window at the other end is 0 */
};

/* What listens on a watched port. */
struct listening {
	__u64 full;	/* since when clients are turned away: as many wait to be accepted as may */
	__u64 cgroup;
	__u8 on[16];
	__u16 port;
	__u8 v6only;
};

enum { SILENT, LOST, NOT_READING, NOT_ANSWERING, IS_QUIET };

/* Who sends this much is still asking, or answering, and does not wait yet. */
#define LARGE 65536

/* A ping is smaller, and what comes back is as large. */
#define PING 64

/* A connection that was stuck for `hold` or longer, and is not any more. */
struct ended {
	struct conn c;
	__u64 since;
	__u64 lasted;
	__u64 state;
};

/* Attempts, and how they ended. One that gets no answer to its second try counts as ETIMEDOUT then: the kernel goes on for two
 * minutes, and so do programs that set no time of their own. */
struct attempt {
	__u64 cgroup;
	__u8 remote[16];
	__u16 port;
	__u16 err;	/* 0: connected. An errno, or GAVE_UP: the program stopped waiting */
	__u32 cut;	/* 1: it was connected before, and an answer was still to come */
};
#define GAVE_UP 0xffff

#endif
