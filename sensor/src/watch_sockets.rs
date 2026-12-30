//! The sources `listener` and `connection`: the ports that an order says should be listened on, and what it says its
//! services connect to.
//!
//! `beat-sensor watch` does the looking, outside the watcher's sandbox (watch_unit.rs): the watcher has a network
//! namespace of its own, and would see that one's sockets. A look asks the kernel for the host's TCP sockets
//! (sockets.rs). It opens no connection, so no service ever sees it, and it never sees what a connection carries. What goes
//! to the watcher is the name the order gave, a state from a closed list, since when, and addresses at the other end.
//!
//! A connection is stuck in one of three ways, and each points somewhere else:
//!   silent       everything we sent arrived, and no answer came: the program at the other end
//!   lost         what we send is not acknowledged, and is sent again: the way there, or the other host
//!   not-reading  the other end takes no more: its program is too slow, or stuck
//! How long is too long is the order's to say, for one connection, and the engine's to judge (norm's `State`).

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::{Duration, Instant};

use norm::{address, Order};
use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::sockets::{self, Counters, Socket};

/// `full`: as many connections wait to be accepted as may, so the next client gets no answer.
pub const LISTENER: &[&str] = &["listening", "closed", "full", "lost", "not-reading"];
pub const CONNECTION: &[&str] = &["fine", "silent", "lost", "not-reading"];
/// Judgement: well under the time a restart takes, so that `hold_s` means what it says.
const EVERY: Duration = Duration::from_secs(5);
/// Addresses at the other end that are named.
const PEERS: usize = 5;

type Want = (Option<IpAddr>, u16);

/// How a connection fares, from its counters now and at the look before.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Fares {
    state: &'static str,
    since: u64,
    counters: (u64, u64),
}

fn fares(before: Option<&Fares>, c: &Counters, t: u64) -> Fares {
    let counters = (c.acked, c.received);
    let same = before.filter(|b| b.counters == counters);
    let is = |state, since| Fares { state, since, counters };
    if c.unacked > 0 && c.retransmits > 0 || c.unacked == 0 && c.unsent > 0 {
        // Since nothing more was acknowledged, as far as was seen: the time of the last sending is that of the last try.
        let state = if c.unacked > 0 { "lost" } else { "not-reading" };
        // What comes from the other end meanwhile does not matter.
        return is(state, before.filter(|b| b.state == state && b.counters.0 == c.acked).map_or(t, |b| b.since));
    }
    if c.unacked > 0 || c.acked <= 1 {
        return is("fine", t);
    }
    // Whoever sent last waits. Judged once for each exchange: later, a keep-alive moves the time of the last
    // acknowledgement.
    if let Some(b) = same.filter(|b| ["fine", "silent"].contains(&b.state)) {
        return *b;
    }
    // An answer and the next request often fall in one tick of the kernel's clock. Then the acknowledgement tells: an
    // answer brings its own, and a request left without one is acknowledged alone, a little later.
    let ours_last = c.received == 0 || c.sent_ago < c.received_ago || (c.sent_ago == c.received_ago && c.ack_ago < c.received_ago);
    if ours_last { is("silent", t.saturating_sub(c.sent_ago as u64 / 1000)) } else { is("fine", t) }
}

/// Whether what listens on `s` takes what comes to `want`.
fn takes(want: Want, s: &Socket) -> bool {
    let (on, port) = s.local;
    let every = on == IpAddr::from(Ipv6Addr::UNSPECIFIED);
    port == want.1 && match want.0 {
        None => true,
        Some(ip @ IpAddr::V4(_)) => on == ip || on == IpAddr::from(Ipv4Addr::UNSPECIFIED) || every && !s.v6only,
        Some(ip) => on == ip || every,
    }
}

/// Whether an address is one of `want`: an address of its own, or any.
fn at(want: Want, (ip, port): (IpAddr, u16)) -> bool {
    port == want.1 && want.0.is_none_or(|w| w == ip || w.is_unspecified())
}

/// Which unit a cgroup belongs to. A cgroup's id is its directory's inode.
struct Units {
    root: &'static Path,
    paths: HashMap<u64, String>,
}

impl Units {
    /// Whether a socket was made in `unit`. True where nothing can tell: an old kernel, or cgroups of version 1.
    fn made(&mut self, unit: &str, cgroup: Option<u64>) -> bool {
        let Some(id) = cgroup.filter(|_| self.root.join("cgroup.controllers").exists()) else { return true };
        if !self.paths.contains_key(&id) {
            self.paths.clear(); // and with it those that are gone
            walk(self.root, self.root, &mut self.paths);
            self.paths.entry(id).or_insert_with(|| "?".into());
        }
        match (unit, self.paths[&id].as_str()) {
            ("kernel", path) => path.is_empty(),
            (unit, path) => path.split('/').any(|p| p == unit),
        }
    }
}

fn walk(root: &Path, dir: &Path, out: &mut HashMap<u64, String>) {
    use std::os::unix::fs::MetadataExt;
    if let Ok(m) = std::fs::metadata(dir) {
        out.insert(m.ino(), dir.strip_prefix(root).unwrap_or(dir).to_string_lossy().into_owned());
    }
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            walk(root, &e.path(), out);
        }
    }
}

/// One line of the order: a port, or what a service connects to.
struct Watched {
    source: &'static str,
    unit: String,
    name: String,
    at: Vec<Want>,
    hold_s: u64,
    said: Option<State>,
}

/// `since`, `peers` and `count` for a state of connections.
#[derive(Clone, Debug, PartialEq)]
struct State {
    state: &'static str,
    stuck: Option<(u64, String, usize)>,
}

pub struct Looker {
    watched: Vec<Watched>,
    /// Whether any watchpoint asks how connections fare: on a busy host they are many more than what listens.
    connections: bool,
    units: Units,
    seen: HashMap<u64, Fares>,
}

impl Looker {
    pub fn new(order: &Order) -> Looker {
        let wants = |at: &[String]| at.iter().filter_map(|a| address(a)).collect::<Vec<_>>();
        let listeners = order.listeners.iter().map(|l| Watched {
            source: "listener", unit: l.unit.clone(), name: l.at.clone(), at: wants(std::slice::from_ref(&l.at)), hold_s: l.hold_s, said: None });
        let connections = order.connections.iter().map(|c| Watched {
            source: "connection", unit: c.unit.clone(), name: c.to.clone(), at: wants(&c.at), hold_s: c.hold_s, said: None });
        let of_clients = |s: &String| ["lost", "not-reading"].contains(&s.as_str());
        Looker {
            watched: listeners.chain(connections).collect(),
            connections: !order.connections.is_empty()
                || order.watchpoints.iter().any(|w| w.source == "listener" && w.trigger.state.iter().any(of_clients)),
            units: Units { root: Path::new("/sys/fs/cgroup"), paths: HashMap::new() },
            seen: HashMap::new(),
        }
    }

    /// The lines there are to say at `t`: every state at the first look, then what changed, and at every look what is
    /// stuck, because only a look can say that it still is.
    pub fn look(&mut self, t: u64) -> std::io::Result<Vec<String>> {
        let mut listening = Vec::new();
        if self.watched.iter().any(|w| w.source == "listener") {
            sockets::each(sockets::LISTEN, false, |s| listening.push(s))?;
        }
        // For each of the watched, its connections that are stuck: how, since when, and who is at the other end.
        let mut stuck: Vec<Vec<(&'static str, u64, IpAddr)>> = vec![Vec::new(); self.watched.len()];
        if self.connections {
            let mut seen = HashMap::new();
            sockets::each(sockets::ESTABLISHED, true, |s| {
                let Some(c) = s.counters else { return };
                let mut how = None;
                for (w, stuck) in self.watched.iter().zip(&mut stuck) {
                    let ours = match w.source {
                        "listener" => at(w.at[0], s.local),
                        _ => w.at.iter().any(|a| at(*a, s.remote)) && self.units.made(&w.unit, s.cgroup),
                    };
                    if !ours {
                        continue;
                    }
                    let f = *how.get_or_insert_with(|| fares(self.seen.get(&s.cookie), &c, t));
                    seen.insert(s.cookie, f);
                    // A server that has answered always sent last: only its clients wait.
                    if f.state != "fine" && (w.source != "listener" || f.state != "silent") {
                        stuck.push((f.state, f.since, s.remote.0));
                    }
                }
            })?;
            self.seen = seen;
        }
        let mut out = Vec::new();
        for (w, stuck) in self.watched.iter_mut().zip(stuck) {
            let own = match w.source {
                "listener" => {
                    let mut on = listening.iter().filter(|s| takes(w.at[0], s)).peekable();
                    if on.peek().is_none() { Some("closed") } else { on.any(|s| s.waiting > 0 && s.waiting >= s.backlog).then_some("full") }
                }
                _ => None,
            };
            let state = match (own, oldest(&stuck, w.hold_s, t)) {
                (Some(state), _) => State { state, stuck: None },
                (None, Some(s)) => s,
                (None, None) => State { state: if w.source == "listener" { "listening" } else { "fine" }, stuck: None },
            };
            if state.stuck.is_some() || w.said.as_ref() != Some(&state) {
                let mut line = serde_json::json!({"source": w.source, "unit": w.unit, "name": w.name, "state": state.state});
                if let Some((since, peers, count)) = &state.stuck {
                    (line["since"], line["peers"], line["count"]) = ((*since).into(), peers.as_str().into(), (*count).into());
                }
                out.push(line.to_string());
                w.said = Some(state);
            }
        }
        Ok(out)
    }
}

/// The state of many connections: the worst that one has been in for `hold_s`, with all that have, or else of the one
/// that has been stuck longest. Lost comes first: what is lost may be the reason for the rest.
fn oldest(stuck: &[(&'static str, u64, IpAddr)], hold_s: u64, t: u64) -> Option<State> {
    let long: Vec<_> = stuck.iter().filter(|(_, since, _)| t >= since + hold_s).collect();
    let state = ["lost", "not-reading", "silent"].into_iter().find(|s| long.iter().any(|(state, ..)| state == s))
        .or_else(|| stuck.iter().min_by_key(|(_, since, _)| since).map(|(state, ..)| *state))?;
    let of: Vec<_> = if long.is_empty() { stuck.iter().collect() } else { long }.into_iter().filter(|(s, ..)| *s == state).collect();
    let peers: BTreeSet<IpAddr> = of.iter().map(|(.., ip)| *ip).collect();
    let mut names = peers.iter().take(PEERS).map(IpAddr::to_string).collect::<Vec<_>>().join(", ");
    if peers.len() > PEERS {
        names += &format!(" and {} more", peers.len() - PEERS);
    }
    Some(State { state, stuck: Some((of.iter().map(|(_, since, _)| *since).min()?, names, of.len())) })
}

/// Looks until `to` closes, and writes what there is to say. A look that fails ends it, and with it the watcher: closed is
/// not the same as not seen.
pub async fn watch(order: Order, mut to: impl AsyncWrite + Unpin) -> std::io::Result<()> {
    let mut looker = Looker::new(&order);
    let mut tick = tokio::time::interval(EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let started = Instant::now();
        let lines = looker.look(crate::unix_now() as u64).inspect_err(|e| eprintln!("watch: the sockets cannot be seen: {e}"))?;
        for line in lines {
            to.write_all(format!("{line}\n").as_bytes()).await?;
        }
        to.flush().await?;
        // Never more than a twentieth of a CPU, however many connections there are.
        tokio::time::sleep(started.elapsed() * 20).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    const HANGS: Counters = Counters { unacked: 0, retransmits: 0, unsent: 0, acked: 101, received: 50, sent_ago: 4000, received_ago: 4000, ack_ago: 3960 };

    #[test]
    fn who_waits_is_told_from_who_rests() {
        let now = |c: &Counters| { let f = fares(None, c, 100); (f.state, f.since) };
        assert_eq!(now(&HANGS), ("silent", 96), "an answer and the next request in one tick, then an acknowledgement alone");
        assert_eq!(now(&Counters { ack_ago: 4000, ..HANGS }), ("fine", 100), "the last to come was the answer");
        assert_eq!(now(&Counters { sent_ago: 3000, ack_ago: 3000, ..HANGS }), ("silent", 97));
        assert_eq!(now(&Counters { sent_ago: 5000, ..HANGS }), ("fine", 100));
        assert_eq!(now(&Counters { received: 0, ack_ago: 4000, ..HANGS }), ("silent", 96), "nothing ever came");
        assert_eq!(now(&Counters { received: 0, acked: 1, ack_ago: 4000, ..HANGS }), ("fine", 100), "nothing was ever asked");
        // A keep-alive is acknowledged too, long after: it does not turn rest into waiting.
        let rests = fares(None, &Counters { ack_ago: 4000, ..HANGS }, 100);
        assert_eq!(fares(Some(&rests), &Counters { sent_ago: 9_000_000, received_ago: 9_000_000, ack_ago: 10, ..HANGS }, 9100), rests);
    }

    #[test]
    fn stuck_counts_from_the_last_progress() {
        let lost = Counters { unacked: 3, retransmits: 2, ..HANGS };
        let first = fares(None, &lost, 100);
        assert_eq!((first.state, first.since), ("lost", 100));
        assert_eq!(fares(Some(&first), &Counters { retransmits: 5, received: 90, ..lost }, 130).since, 100, "what comes in does not matter");
        assert_eq!(fares(Some(&first), &Counters { acked: 102, ..lost }, 130).since, 130, "some of it arrived");
        assert_eq!(fares(Some(&first), &HANGS, 130).state, "silent", "it all arrived, and now an answer is due");
        assert_eq!(fares(None, &Counters { unacked: 3, ..HANGS }, 100).state, "fine", "on its way");
        assert_eq!(fares(None, &Counters { unsent: 9000, ..HANGS }, 100).state, "not-reading");
    }

    #[test]
    fn many_connections_have_the_state_of_the_worst_that_lasts() {
        let ip = |n: u8| IpAddr::from([10, 0, 0, n]);
        let state = |stuck: &[(&'static str, u64, IpAddr)]| oldest(stuck, 10, 100).map(|s| (s.state, s.stuck.unwrap()));
        assert_eq!(state(&[]), None);
        assert_eq!(state(&[("silent", 99, ip(1)), ("lost", 98, ip(2))]), Some(("lost", (98, "10.0.0.2".into(), 1))), "none long enough: the oldest");
        assert_eq!(state(&[("silent", 50, ip(1)), ("silent", 60, ip(1)), ("silent", 99, ip(3)), ("lost", 98, ip(2))]),
                   Some(("silent", (50, "10.0.0.1".into(), 2))));
        let many: Vec<_> = (1..9).map(|n| ("lost", 80 + n as u64, ip(n))).collect();
        assert_eq!(state(&many), Some(("lost", (81, "10.0.0.1, 10.0.0.2, 10.0.0.3, 10.0.0.4, 10.0.0.5 and 3 more".into(), 8))));
    }

    #[test]
    fn a_port_is_open_only_where_it_was_asked_for() {
        for (want, socket, is) in [
            ("0.0.0.0:8000", "0.0.0.0", true), ("0.0.0.0:8000", "::", true), ("10.0.0.5:8000", "0.0.0.0", true),
            ("10.0.0.5:8000", "10.0.0.5", true), ("*:8000", "127.0.0.1", true), ("[::]:8000", "::", true),
            // Listening on this host alone, where others should reach it: a common mistake in a configuration.
            ("0.0.0.0:8000", "127.0.0.1", false), ("10.0.0.5:8000", "127.0.0.1", false),
            ("[::]:8000", "0.0.0.0", false), ("*:8001", "0.0.0.0", false),
        ] {
            let mut s = Socket { local: (socket.parse().unwrap(), 8000), remote: ("::".parse().unwrap(), 0), cookie: 1, waiting: 0,
                                 backlog: 1, v6only: false, cgroup: None, counters: None };
            assert_eq!(takes(address(want).unwrap(), &s), is, "{want} with a socket on {socket}");
            s.v6only = true;
            assert_eq!(takes(address(want).unwrap(), &s), is && (socket != "::" || want == "[::]:8000"), "{want}, IPv6 only");
        }
    }

    fn order(json: serde_json::Value) -> Order {
        let mut o = serde_json::json!({"version": 1, "watchpoints": [
            {"id": "ports", "source": "listener", "key": ["unit", "at"], "measure": "state", "trigger": {"state": ["closed", "full", "lost", "not-reading"]}}]});
        o.as_object_mut().unwrap().extend(json.as_object().unwrap().clone());
        serde_json::from_value(o).unwrap()
    }

    fn states(lines: Vec<String>) -> Vec<(String, String, String)> {
        lines.iter().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()).map(|l| {
            let f = |k: &str| l[k].as_str().unwrap_or("").to_string();
            (f("name"), f("state"), f("peers"))
        }).collect()
    }

    #[test]
    fn each_port_is_said_at_first_and_when_it_changes() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap().to_string();
        let port = |at: &str| serde_json::json!({"unit": "app.service", "at": at, "hold_s": 0, "why": "x"});
        let mut looker = Looker::new(&order(serde_json::json!({"listeners": [port(&at), port("127.0.0.1:1")]})));
        let said = |s: &str, at: &str| (at.to_string(), s.to_string(), String::new());
        assert_eq!(states(looker.look(1).unwrap()), [said("listening", &at), said("closed", "127.0.0.1:1")], "never opened is closed");
        assert_eq!(looker.look(2).unwrap(), Vec::<String>::new());
        drop(l);
        assert_eq!(states(looker.look(3).unwrap()), [said("closed", &at)]);
    }

    const SERVER: &str = r#"
import socket, threading, time
def serve(port, talk, backlog=64):
    s = socket.socket(); s.setsockopt(1, 2, 1); s.bind(("0.0.0.0", port)); s.listen(backlog)
    def loop():
        while talk:
            c = s.accept()[0]; c.setsockopt(6, 1, 1); threading.Thread(target=talk, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start(); return s
def answers(c):
    for l in c.makefile("rb", 0):
        if l == b"large\n": c.sendall(b"y" * 4000 + b"\n")
        elif l != b"hang\n": c.sendall(b"ok\n")
keep = [serve(7001, answers), serve(7002, answers), serve(7003, lambda c: time.sleep(99)), serve(7004, None, 2), serve(7005, answers)]
time.sleep(99)"#;
    const CLIENT: &str = r#"
import socket, time
def to(port):
    c = socket.create_connection(("10.99.2.2", port), 3); c.setsockopt(6, 1, 1); keep.append(c); return c
def ask(c, *what):
    f = c.makefile("rwb", 0)
    for w in what[:-1]: f.write(w); f.readline()
    f.write(what[-1])
    if what[-1] == b"q\n": f.readline()
keep = []
ask(to(7001), b"q\n", b"q\n", b"hang\n")
ask(to(7001), b"q\n", b"q\n")
ask(to(7002), b"q\n", b"large\n")
c = to(7003); c.setblocking(False)
try:
    while True: c.send(b"z" * 65536)
except BlockingIOError: pass
for _ in range(3): to(7004)
busy = to(7005)
while True: ask(busy, b"q\n", b"q\n"); time.sleep(.001)"#;

    /// Every state on a real network: a client, a server and a router that drops packets over 1400 bytes, as a firewall may.
    /// As root: sudo <the test binary> stuck_connections --ignored --nocapture
    #[test]
    #[ignore]
    fn stuck_connections() {
        let id = std::process::id() % 100_000;
        let [c, r, s] = ["c", "r", "s"].map(|n| format!("beat-{n}-{id}"));
        struct Networks(Vec<String>, Vec<std::process::Child>);
        impl Drop for Networks {
            fn drop(&mut self) {
                self.1.iter_mut().for_each(|p| { let _ = (p.kill(), p.wait()); });
                self.0.iter().for_each(|n| { let _ = Command::new("ip").args(["netns", "del", n]).status(); });
            }
        }
        let sh = |line: String| assert!(Command::new("sh").args(["-ec", &line]).status().unwrap().success(), "{line}");
        let mut up = Networks(vec![c.clone(), r.clone(), s.clone()], Vec::new());
        sh(format!("
            for n in {c} {r} {s}; do ip netns add $n; ip -n $n link set lo up; done
            ip link add e0 netns {c} type veth peer name e1 netns {r}; ip link add e0 netns {s} type veth peer name e2 netns {r}
            ip -n {c} addr add 10.99.1.2/24 dev e0; ip -n {r} addr add 10.99.1.1/24 dev e1
            ip -n {s} addr add 10.99.2.2/24 dev e0; ip -n {r} addr add 10.99.2.1/24 dev e2
            ip -n {c} link set e0 up; ip -n {s} link set e0 up; ip -n {r} link set e1 up; ip -n {r} link set e2 up
            ip -n {c} route add default via 10.99.1.1; ip -n {s} route add default via 10.99.2.1
            ip netns exec {r} sysctl -qw net.ipv4.ip_forward=1
            ip netns exec {r} iptables -A FORWARD -s 10.99.2.2 -m length --length 1401:65535 -j DROP"));
        for (n, script) in [(&s, SERVER), (&c, CLIENT)] {
            up.1.push(Command::new("ip").args(["netns", "exec", n, "python3", "-Ic", script]).stdin(Stdio::null()).spawn().unwrap());
            std::thread::sleep(Duration::from_secs(1));
        }
        // The programs run where this test does.
        let me = std::fs::read_to_string("/proc/self/cgroup").unwrap();
        let unit = me.lines().find_map(|l| l.strip_prefix("0::")).unwrap().rsplit('/').next().unwrap().to_string();
        let to = |unit: &str, port: u16| serde_json::json!({"unit": unit, "to": format!("{unit}:{port}"), "at": [format!("10.99.2.2:{port}")], "hold_s": 3, "why": "x"});
        let client = order(serde_json::json!({"connections": [to(&unit, 7001), to(&unit, 7002), to(&unit, 7003), to(&unit, 7004), to(&unit, 7005), to("other.service", 7001)]}));
        let server = order(serde_json::json!({"listeners": ([7001, 7002, 7003, 7004, 7005].map(|p|
            serde_json::json!({"unit": "s", "at": format!("0.0.0.0:{p}"), "hold_s": 3, "why": "x"})))}));
        // What each end says after 10 s of looking, and the time its state counts from. A thread sees one network.
        let look = |network: &str, order: Order| {
            let network = std::fs::File::open(format!("/run/netns/{network}")).unwrap();
            std::thread::spawn(move || {
                assert_eq!(unsafe { libc::setns(std::os::fd::AsRawFd::as_raw_fd(&network), libc::CLONE_NEWNET) }, 0);
                let mut looker = Looker::new(&order);
                let mut last = std::collections::BTreeMap::new();
                for _ in 0..5 {
                    let t = crate::unix_now() as u64;
                    for l in looker.look(t).unwrap() {
                        let l: serde_json::Value = serde_json::from_str(&l).unwrap();
                        let long = l["since"].as_u64().is_none_or(|s| t - s >= 3);
                        last.insert(l["name"].as_str().unwrap().to_string(), (l["state"].as_str().unwrap().to_string(), l["peers"].as_str().unwrap_or("").to_string(), long));
                    }
                    std::thread::sleep(Duration::from_secs(2));
                }
                last
            })
        };
        let (client, server) = (look(&c, client), look(&s, server));
        let (client, server) = (client.join().unwrap(), server.join().unwrap());
        println!("the client's end: {client:#?}\nthe server's end: {server:#?}");
        let is = |state: &str, peer: &str| (state.to_string(), peer.to_string(), true);
        assert_eq!(client[&format!("{unit}:7001")], is("silent", "10.99.2.2"));
        assert_eq!(client[&format!("{unit}:7002")], is("silent", "10.99.2.2"), "the answer was lost, the request was not");
        assert_eq!(client[&format!("{unit}:7003")], is("not-reading", "10.99.2.2"));
        assert_eq!(client["other.service:7001"], is("fine", ""), "another service's connection");
        let busy = &client[&format!("{unit}:7005")];
        assert!(busy.0 == "fine" || !busy.2, "a busy connection is never stuck for long: {busy:?}");
        assert_eq!(server["0.0.0.0:7001"], is("listening", ""));
        assert_eq!(server["0.0.0.0:7002"], is("lost", "10.99.1.2"));
        assert_eq!(server["0.0.0.0:7003"], is("listening", ""));
        assert_eq!(server["0.0.0.0:7004"], is("full", ""));
        assert_eq!(server["0.0.0.0:7005"], is("listening", ""));
    }
}
