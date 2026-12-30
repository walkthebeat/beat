/* What sockwatch.bpf.c keeps and sockwatch.c reads. */
#ifndef SOCKWATCH_H
#define SOCKWATCH_H

/* A watched port is at the other end, or is ours, or is one that something should listen on. */
enum { TO = 1, FROM = 2, LISTEN = 4 };

/* A watched port: what is watched there, and how long one connection may be stuck before that is worth saying. */
struct watched_port {
	__u64 hold;
	__u64 way;
};

/* A connection to or from a watched port. Times are of the monotonic clock, in nanoseconds; 0 is no. */
struct conn {
	__u64 asked;	/* the first send since anything came: what waits for an answer */
	__u64 lost;	/* the first time something was sent again, and nothing was acknowledged since */
	__u64 full;	/* the other end takes no more, and there is more to send */
	__u64 hold;
	__u64 cgroup;	/* where the socket was made: its directory's inode */
	__u8 local[16];	/* IPv4 as IPv6 writes it */
	__u8 remote[16];
	__u32 una;	/* the first byte that was not acknowledged when `lost` began */
	__u16 port;	/* the watched one */
	__u8 way;
	__u8 closed;	/* the window at the other end is 0 */
};

/* What listens on a watched port. */
struct listening {
	__u64 full;	/* since when clients are turned away: as many wait to be accepted as may */
	__u8 on[16];
	__u16 port;
	__u8 v6only;
};

enum { SILENT, LOST, NOT_READING };

/* A connection that was stuck for `hold` or longer, and is not any more. */
struct ended {
	struct conn c;
	__u64 since;
	__u64 lasted;
	__u64 state;
};

/* Attempts, and how they ended. */
struct attempt {
	__u64 cgroup;
	__u8 remote[16];
	__u16 port;
	__u16 err;	/* 0: connected. An errno, or GAVE_UP: the program stopped waiting */
	__u32 cut;	/* 1: it was connected before */
};
#define GAVE_UP 0xffff

#endif
