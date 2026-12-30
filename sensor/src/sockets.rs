//! The host's TCP sockets, from the kernel over netlink (`sock_diag`, what `ss` uses). It answers with a socket's
//! addresses, queues and counters: never with what went through it. Nothing here can open or close a connection.

use std::io::{Error, ErrorKind, Result};
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// States, as bits of a request.
pub const ESTABLISHED: u32 = 1 << 1;
pub const LISTEN: u32 = 1 << 10;

// linux/sock_diag.h, linux/inet_diag.h
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const INET_DIAG_INFO: u16 = 2;
const INET_DIAG_SKV6ONLY: u16 = 11;
const INET_DIAG_CGROUP_ID: u16 = 21;
/// `struct nlmsghdr`, and the `struct inet_diag_msg` after it.
const HEADER: usize = 16;
const MESSAGE: usize = 72;

#[derive(Clone, Debug)]
pub struct Socket {
    pub local: (IpAddr, u16),
    pub remote: (IpAddr, u16),
    /// The kernel's own number for it, never used again.
    pub cookie: u64,
    /// For a listening one: connections that wait to be accepted, and how many may.
    pub waiting: u32,
    pub backlog: u32,
    pub v6only: bool,
    /// The cgroup it was made in; None on a kernel that does not say (before 5.9).
    pub cgroup: Option<u64>,
    pub counters: Option<Counters>,
}

/// From `struct tcp_info`. The ages are in milliseconds, as exact as the kernel's tick.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Counters {
    /// Segments sent and not acknowledged, and how many times in a row the first was sent again in vain.
    pub unacked: u32,
    pub retransmits: u8,
    /// Bytes that wait to be sent, that were acknowledged (and one more, for the side that connected), and that came.
    pub unsent: u32,
    pub acked: u64,
    pub received: u64,
    pub sent_ago: u32,
    pub received_ago: u32,
    pub ack_ago: u32,
}

/// Calls `each` with every TCP socket in one of `states`, in this process's network namespace.
pub fn each(states: u32, counters: bool, mut each: impl FnMut(Socket)) -> Result<()> {
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_SOCK_DIAG) };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // Whoever waits for this look waits for ever otherwise, if an answer is lost.
    let wait = libc::timeval { tv_sec: 5, tv_usec: 0 };
    if unsafe { libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&raw const wait).cast(), size_of_val(&wait) as u32) } != 0 {
        return Err(Error::last_os_error());
    }
    let mut buf = vec![0u8; 256 << 10];
    for family in [libc::AF_INET, libc::AF_INET6] {
        // struct nlmsghdr, then struct inet_diag_req_v2, whose socket id stays empty: all of them.
        let mut req = [0u8; 72];
        req[0..4].copy_from_slice(&72u32.to_ne_bytes());
        req[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        req[6..8].copy_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
        req[16] = family as u8;
        req[17] = libc::IPPROTO_TCP as u8;
        req[18] = if counters { 1 << (INET_DIAG_INFO - 1) } else { 0 };
        req[20..24].copy_from_slice(&states.to_ne_bytes());
        if unsafe { libc::send(fd.as_raw_fd(), req.as_ptr().cast(), req.len(), 0) } < 0 {
            return Err(Error::last_os_error());
        }
        while {
            let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                return Err(Error::last_os_error());
            }
            more(&buf[..n as usize], &mut each)?
        } {}
    }
    Ok(())
}

/// Reads one datagram of messages. Whether another follows.
fn more(mut b: &[u8], each: &mut impl FnMut(Socket)) -> Result<bool> {
    let cut = || Error::new(ErrorKind::InvalidData, "a netlink answer that ends early");
    while !b.is_empty() {
        let len = u32_at(b, 0).ok_or_else(cut)? as usize;
        let kind = u16_at(b, 4).ok_or_else(cut)? as i32;
        let body = b.get(HEADER..len).ok_or_else(cut)?;
        match kind {
            libc::NLMSG_DONE => return Ok(false),
            libc::NLMSG_ERROR => return Err(Error::from_raw_os_error(-(u32_at(body, 0).ok_or_else(cut)? as i32))),
            _ => each(socket(body).ok_or_else(cut)?),
        }
        b = b.get(len.next_multiple_of(4)..).unwrap_or(&[]);
    }
    Ok(true)
}

fn socket(b: &[u8]) -> Option<Socket> {
    let port = |at: usize| Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?));
    let addr = |at: usize| -> Option<IpAddr> {
        Some(if b[0] as i32 == libc::AF_INET {
            IpAddr::from(<[u8; 4]>::try_from(b.get(at..at + 4)?).ok()?)
        } else {
            IpAddr::from(<[u8; 16]>::try_from(b.get(at..at + 16)?).ok()?).to_canonical()
        })
    };
    let mut s = Socket {
        local: (addr(8)?, port(4)?), remote: (addr(24)?, port(6)?), cookie: u64_at(b, 44)?,
        waiting: u32_at(b, 56)?, backlog: u32_at(b, 60)?, v6only: false, cgroup: None, counters: None,
    };
    let mut rest = b.get(MESSAGE..)?;
    while let (Some(len), Some(kind)) = (u16_at(rest, 0), u16_at(rest, 2)) {
        let v = rest.get(4..len as usize)?;
        match kind {
            INET_DIAG_SKV6ONLY => s.v6only = *v.first()? != 0,
            INET_DIAG_CGROUP_ID => s.cgroup = u64_at(v, 0),
            INET_DIAG_INFO => s.counters = Some(Counters {
                retransmits: *v.get(2)?, unacked: u32_at(v, 24)?, sent_ago: u32_at(v, 44)?, received_ago: u32_at(v, 52)?,
                ack_ago: u32_at(v, 56)?, acked: u64_at(v, 120)?, received: u64_at(v, 128)?, unsent: u32_at(v, 144)?,
            }),
            _ => {}
        }
        rest = rest.get((len as usize).next_multiple_of(4)..).unwrap_or(&[]);
    }
    Some(s)
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn a_connection_is_seen_from_both_ends_with_its_bytes() {
        for on in ["127.0.0.1:0", "[::1]:0"] {
            let l = TcpListener::bind(on).unwrap();
            let mut c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
            let (mut s, client) = l.accept().unwrap();
            c.write_all(&[1; 100]).unwrap();
            s.read_exact(&mut [0; 100]).unwrap();
            s.write_all(&[2; 7]).unwrap();
            c.read_exact(&mut [0; 7]).unwrap();
            let _waits = TcpStream::connect(l.local_addr().unwrap()).unwrap();
            let me = l.local_addr().unwrap();
            let (mut server, mut listener) = (None, None);
            each(ESTABLISHED, true, |x| if x.local == (me.ip(), me.port()) && x.remote == (client.ip(), client.port()) { server = Some(x) }).unwrap();
            each(LISTEN, false, |x| if x.local == (me.ip(), me.port()) { listener = Some(x) }).unwrap();
            let (server, listener) = (server.unwrap(), listener.unwrap());
            let n = server.counters.unwrap();
            assert_eq!((n.received, n.acked, n.unacked, n.unsent), (100, 7, 0, 0), "{n:?}");
            assert_eq!((listener.waiting, listener.backlog > 0, listener.counters), (1, true, None));
            assert!(server.cgroup.is_some_and(|c| c > 0), "{server:?}");
        }
    }

    #[test]
    fn a_cut_answer_is_an_error() {
        let mut done = vec![0; 20];
        done[0] = 20;
        done[4] = 3;
        assert!(!more(&done, &mut |_| {}).unwrap());
        assert!(more(&done[..12], &mut |_| {}).is_err());
        done[4] = 20;
        assert!(more(&done, &mut |_| {}).is_err(), "a message too short to be a socket");
    }
}
