//! The source `listener`: whether each port an order names is listened on.
//!
//! `beat-sensor watch` does the looking, outside the watcher's sandbox (watch_unit.rs): the watcher has a network
//! namespace of its own, and would see that one's sockets. It reads the kernel's tables of TCP sockets, opens no
//! connection, and so is never seen by the service. What goes to the watcher is a port the order named, and its state.
//!
//! The state goes out at the first look too: a port that was never opened is as closed as one that was. How long it must
//! stay closed to be a hit is the order's to say, and the engine's to count (norm's `State`).

use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use norm::Listener;
use tokio::io::{AsyncWrite, AsyncWriteExt};

pub const STATES: &[&str] = &["closed", "listening"];
/// Judgement: well under the time a restart takes, so that `hold_s` means what it says.
const EVERY: Duration = Duration::from_secs(5);
/// TCP_LISTEN, as the tables write it.
const LISTEN: &str = "0A";

/// The listening sockets in one of the kernel's tables. They come before all others, so the reading stops at the first
/// that is not one: a busy host has a hundred thousand connections after them.
fn listening(table: impl BufRead) -> std::io::Result<Vec<(IpAddr, u16)>> {
    let mut out = Vec::new();
    for line in table.lines().skip(1) {
        let line = line?;
        let mut words = line.split_ascii_whitespace().skip(1);
        let (Some(local), _, Some(state)) = (words.next(), words.next(), words.next()) else { continue };
        if state != LISTEN {
            break;
        }
        out.extend(address(local));
    }
    Ok(out)
}

/// `0100007F:1F40`: the address in 32-bit words of the host's byte order, and the port.
fn address(s: &str) -> Option<(IpAddr, u16)> {
    let (addr, port) = s.split_once(':')?;
    let words: Option<Vec<[u8; 4]>> = (0..addr.len() / 8)
        .map(|i| u32::from_str_radix(addr.get(i * 8..i * 8 + 8)?, 16).ok().map(u32::to_ne_bytes)).collect();
    let ip = match words?.concat() {
        b if b.len() == 4 => IpAddr::from(<[u8; 4]>::try_from(b).ok()?),
        b => IpAddr::from(<[u8; 16]>::try_from(b).ok()?).to_canonical(),
    };
    Some((ip, u16::from_str_radix(port, 16).ok()?))
}

/// Whether one of these sockets takes what comes to `want`. A socket on `::` is taken to serve IPv4 too, as it does unless
/// the program asked otherwise: the tables do not say.
fn open(want: (Option<IpAddr>, u16), sockets: &[(IpAddr, u16)]) -> bool {
    let (v4, v6) = (IpAddr::from(Ipv4Addr::UNSPECIFIED), IpAddr::from(Ipv6Addr::UNSPECIFIED));
    sockets.iter().filter(|(_, port)| *port == want.1).any(|(on, _)| match want.0 {
        None => true,
        Some(ip) => *on == ip || *on == v6 || (ip.is_ipv4() && *on == v4),
    })
}

fn look() -> std::io::Result<Vec<(IpAddr, u16)>> {
    let mut out = listening(BufReader::new(std::fs::File::open("/proc/net/tcp")?))?;
    match std::fs::File::open("/proc/net/tcp6") {
        Ok(f) => out.extend(listening(BufReader::new(f))?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {} // no IPv6
        Err(e) => return Err(e),
    }
    Ok(out)
}

/// Looks until `to` closes, and writes a line for each port at the first look and at each change: `{"unit", "at", "state"}`.
/// A look that fails ends it, and with it the watcher: closed is not the same as not seen.
pub async fn watch(listeners: Vec<Listener>, mut to: impl AsyncWrite + Unpin) -> std::io::Result<()> {
    let mut known: Vec<Option<bool>> = vec![None; listeners.len()];
    let mut tick = tokio::time::interval(EVERY);
    loop {
        tick.tick().await;
        let sockets = look().inspect_err(|e| eprintln!("watch: the ports cannot be seen: {e}"))?;
        for (l, known) in listeners.iter().zip(&mut known) {
            let now = l.address().is_some_and(|want| open(want, &sockets));
            if known.replace(now) != Some(now) {
                let line = serde_json::json!({"unit": l.unit, "at": l.at, "state": if now { "listening" } else { "closed" }});
                to.write_all(format!("{line}\n").as_bytes()).await?;
                to.flush().await?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn a_port_is_open_only_where_it_was_asked_for() {
        let on = |s: &str| [(ip(s), 8000)];
        for (want, socket, is) in [
            ("0.0.0.0:8000", "0.0.0.0", true), ("0.0.0.0:8000", "::", true), ("10.0.0.5:8000", "0.0.0.0", true),
            ("10.0.0.5:8000", "10.0.0.5", true), ("*:8000", "127.0.0.1", true), ("[::]:8000", "::", true),
            // Listening on this host alone, where others should reach it: a common mistake in a configuration.
            ("0.0.0.0:8000", "127.0.0.1", false), ("10.0.0.5:8000", "127.0.0.1", false),
            ("[::]:8000", "0.0.0.0", false), ("*:8001", "0.0.0.0", false),
        ] {
            let l = Listener { unit: "x".into(), at: want.into(), hold_s: 0, why: "x".into() };
            assert_eq!(open(l.address().unwrap(), &on(socket)), is, "{want} with a socket on {socket}");
        }
    }

    #[test]
    fn the_kernels_tables_are_read_as_far_as_the_listeners() {
        let v4 = TcpListener::bind("127.0.0.1:0").unwrap();
        let v6 = TcpListener::bind("[::1]:0").unwrap();
        let (a4, a6) = (v4.local_addr().unwrap(), v6.local_addr().unwrap());
        let client = TcpStream::connect(a4).unwrap();
        let held = v4.accept().unwrap();
        let seen = look().unwrap();
        assert!(seen.contains(&(a4.ip(), a4.port())) && seen.contains(&(a6.ip(), a6.port())), "{seen:?}");
        assert!(!seen.contains(&(a4.ip(), client.local_addr().unwrap().port())), "a connection is not a listener");
        // What the early stop rests on: no listener comes after a connection.
        for t in ["/proc/net/tcp", "/proc/net/tcp6"] {
            let table = std::fs::read_to_string(t).unwrap();
            let states: Vec<bool> = table.lines().skip(1).filter_map(|l| l.split_ascii_whitespace().nth(3)).map(|s| s == LISTEN).collect();
            assert!(states.is_sorted_by(|a, b| a >= b), "{t}: {states:?}");
        }
        drop((v4, held));
        assert!(!look().unwrap().contains(&(a4.ip(), a4.port())), "a connection that outlives its listener does not count");
    }

    #[tokio::test]
    async fn each_port_is_said_at_first_and_when_it_changes() {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap().to_string();
        let want = |at: &str| Listener { unit: "app.service".into(), at: at.into(), hold_s: 0, why: "x".into() };
        let (to, from) = tokio::io::duplex(4096);
        let task = tokio::spawn(watch(vec![want(&at), want("127.0.0.1:1")], to));
        let mut lines = BufReader::new(from).lines();
        let mut next = async || serde_json::from_str::<serde_json::Value>(&lines.next_line().await.unwrap().unwrap()).unwrap();
        let first = [next().await, next().await];
        assert_eq!((first[0]["at"].as_str(), first[0]["state"].as_str()), (Some(at.as_str()), Some("listening")));
        assert_eq!(first[1]["state"], "closed", "never opened is closed");
        drop(l);
        assert_eq!(next().await, serde_json::json!({"unit": "app.service", "at": at, "state": "closed"}));
        task.abort();
    }
}
