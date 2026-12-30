//! The sources `listener` and `connection`: the ports that an order says should be listened on, and what it says its
//! services connect to.
//!
//! sockwatch sees them (sensor/bpf): programs in the kernel that follow each send, segment and change of state on the ports an
//! order names. They open no connection, change nothing, and read no byte of what a connection carries. sockwatch runs in a
//! unit of its own (watch_unit.rs) and writes a line each second. `beat-sensor watch` reads it here, outside the sandboxes,
//! because it knows the host's units. What goes to the watcher is the name the order gave, a state from a closed list,
//! since when, and addresses at the other end.
//!
//! A connection is stuck in one of three ways, and each points somewhere else:
//!   silent       everything we sent arrived, and no answer came: the program at the other end
//!   lost         what we send is not acknowledged, and is sent again: the way there, or the other host
//!   not-reading  the other end takes no more: its program is too slow, or stuck
//! How long is too long is the order's to say, for one connection, and the engine's to judge (norm's `State`).

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use norm::{address, Order};
use serde::Deserialize;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

/// `full`: as many connections wait to be accepted as may, and a client was turned away.
pub const LISTENER: &[&str] = &["listening", "closed", "full", "lost", "not-reading"];
pub const CONNECTION: &[&str] = &["fine", "silent", "lost", "not-reading"];
/// Addresses at the other end that are named.
const PEERS: usize = 5;

/// A line of sockwatch.
#[derive(Deserialize)]
pub struct Seen {
    stuck: Vec<Stuck>,
    listening: Vec<Listening>,
}

/// A connection that is stuck, or was since the last line. `way` is `to` the port, or `from` it: then the port is ours.
#[derive(Deserialize)]
struct Stuck {
    way: String,
    port: u16,
    local: IpAddr,
    remote: IpAddr,
    state: String,
    ms: u64,
    cgroup: u64,
}

#[derive(Deserialize)]
struct Listening {
    on: IpAddr,
    port: u16,
    v6only: bool,
    full: bool,
}

/// What sockwatch is to look at. A wait under a second is every busy server's, so a shorter `hold_s` is a second.
pub fn arguments(order: &Order) -> Vec<String> {
    let port = |a: &String| address(a).map_or(0, |(_, port)| port);
    let ms = |hold_s: u64| hold_s.max(1) * 1000;
    let clients = order.watchpoints.iter().any(|w| w.source == "listener" && w.trigger.state.iter().any(|s| s == "lost" || s == "not-reading"));
    let mut args = BTreeSet::new();
    for l in &order.listeners {
        args.insert(format!("listen:{}", port(&l.at)));
        if clients {
            args.insert(format!("from:{}:{}", port(&l.at), ms(l.hold_s)));
        }
    }
    for c in &order.connections {
        args.extend(c.at.iter().map(|a| format!("to:{}:{}", port(a), ms(c.hold_s))));
    }
    args.into_iter().collect()
}

type Want = (Option<IpAddr>, u16);

/// Whether what listens on `s` takes what comes to `want`.
fn takes(want: Want, s: &Listening) -> bool {
    let (on, port) = (s.on, s.port);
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
    /// Whether a socket was made in `unit`. True where nothing can tell: cgroups of version 1.
    fn made(&mut self, unit: &str, id: u64) -> bool {
        if !self.root.join("cgroup.controllers").exists() {
            return true;
        }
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
    units: Units,
}

impl Looker {
    pub fn new(order: &Order) -> Looker {
        let wants = |at: &[String]| at.iter().filter_map(|a| address(a)).collect::<Vec<_>>();
        let listeners = order.listeners.iter().map(|l| Watched {
            source: "listener", unit: l.unit.clone(), name: l.at.clone(), at: wants(std::slice::from_ref(&l.at)), hold_s: l.hold_s, said: None });
        let connections = order.connections.iter().map(|c| Watched {
            source: "connection", unit: c.unit.clone(), name: c.to.clone(), at: wants(&c.at), hold_s: c.hold_s, said: None });
        Looker {
            watched: listeners.chain(connections).collect(),
            units: Units { root: Path::new("/sys/fs/cgroup"), paths: HashMap::new() },
        }
    }

    /// The lines there are to say at `t`: every state at first, then what changed, and every time what is stuck, because
    /// only sockwatch can say that it still is.
    pub fn look(&mut self, seen: &Seen, t: u64) -> Vec<String> {
        // For each of the watched, its connections that are stuck: how, since when, and who is at the other end.
        let mut stuck: Vec<Vec<(&'static str, u64, IpAddr)>> = vec![Vec::new(); self.watched.len()];
        for s in &seen.stuck {
            let Some(state) = CONNECTION.iter().find(|c| **c == s.state) else { continue };
            for (w, stuck) in self.watched.iter().zip(&mut stuck) {
                let ours = match w.source {
                    "listener" => s.way == "from" && at(w.at[0], (s.local, s.port)),
                    _ => s.way == "to" && w.at.iter().any(|a| at(*a, (s.remote, s.port))) && self.units.made(&w.unit, s.cgroup),
                };
                if ours {
                    stuck.push((state, t.saturating_sub(s.ms / 1000), s.remote));
                }
            }
        }
        let mut out = Vec::new();
        for (w, stuck) in self.watched.iter_mut().zip(stuck) {
            let own = match w.source {
                "listener" => {
                    let mut on = seen.listening.iter().filter(|s| takes(w.at[0], s)).peekable();
                    if on.peek().is_none() { Some("closed") } else { on.any(|s| s.full).then_some("full") }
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
        out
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

/// Reads sockwatch's lines, and writes what there is to say. A line that is not one ends it, and with it the watcher: closed
/// is not the same as not seen.
pub async fn watch(order: Order, from: impl AsyncBufRead + Unpin, mut to: impl AsyncWrite + Unpin) -> std::io::Result<()> {
    let mut looker = Looker::new(&order);
    let mut lines = from.lines();
    while let Some(line) = lines.next_line().await? {
        let seen = serde_json::from_str(&line).inspect_err(|e| eprintln!("watch: a line of sockwatch: {e}"))?;
        for line in looker.look(&seen, crate::unix_now() as u64) {
            to.write_all(format!("{line}\n").as_bytes()).await?;
        }
        to.flush().await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    use std::time::Duration;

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
            let mut s = Listening { on: socket.parse().unwrap(), port: 8000, v6only: false, full: false };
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

    fn seen(json: serde_json::Value) -> Seen {
        let mut s = serde_json::json!({"stuck": [], "tried": [], "listening": []});
        s.as_object_mut().unwrap().extend(json.as_object().unwrap().clone());
        serde_json::from_value(s).unwrap()
    }

    #[test]
    fn each_port_is_said_at_first_and_when_it_changes() {
        let port = |at: &str| serde_json::json!({"unit": "app.service", "at": at, "hold_s": 0, "why": "x"});
        let mut looker = Looker::new(&order(serde_json::json!({"listeners": [port("0.0.0.0:8000"), port("127.0.0.1:1")]})));
        let said = |s: &str, at: &str| (at.to_string(), s.to_string(), String::new());
        let on = |full: bool| seen(serde_json::json!({"listening": [{"on": "::", "port": 8000, "v6only": false, "full": full}]}));
        assert_eq!(states(looker.look(&on(false), 1)), [said("listening", "0.0.0.0:8000"), said("closed", "127.0.0.1:1")], "never opened is closed");
        assert_eq!(looker.look(&on(false), 2), Vec::<String>::new());
        assert_eq!(states(looker.look(&on(true), 3)), [said("full", "0.0.0.0:8000")]);
        assert_eq!(states(looker.look(&seen(serde_json::json!({})), 4)), [said("closed", "0.0.0.0:8000")]);
    }

    #[test]
    fn a_stuck_connection_is_said_each_time_of_its_end_that_is_watched() {
        let stuck = |way: &str, state: &str, ms: u64| serde_json::json!({"way": way, "port": 5432, "local": "10.0.0.1", "remote": "10.0.0.2",
                                                                         "state": state, "ms": ms, "cgroup": 0});
        let mut o = order(serde_json::json!({"connections": [{"unit": "kernel", "to": "db", "at": ["10.0.0.2:5432"], "hold_s": 3, "why": "x"}],
                                             "listeners": [{"unit": "pg", "at": "10.0.0.1:5432", "hold_s": 9, "why": "x"}]}));
        assert_eq!(arguments(&o), ["from:5432:9000", "listen:5432", "to:5432:3000"]);
        o.watchpoints[0].trigger.state = vec!["closed".into()];
        assert_eq!(arguments(&o), ["listen:5432", "to:5432:3000"], "a busy port's clients are followed only if somebody asks");
        let mut looker = Looker::new(&o);
        // Any cgroup will do, as on a host where nothing can tell.
        looker.units.root = Path::new("/nonexistent");
        let mut look = |s: serde_json::Value| states(looker.look(&seen(serde_json::json!({"stuck": [s]})), 100));
        let said = |name: &str, state: &str, peers: &str| (name.to_string(), state.to_string(), peers.to_string());
        assert_eq!(look(stuck("to", "silent", 4000)), [said("10.0.0.1:5432", "closed", ""), said("db", "silent", "10.0.0.2")]);
        assert_eq!(look(stuck("to", "silent", 5000)), [said("db", "silent", "10.0.0.2")], "again: only that says it lasts");
        assert_eq!(look(stuck("from", "lost", 5000)), [said("db", "fine", "")], "another end's; and what listens is closed first");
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
        elif l == b"slow\n": time.sleep(1.5); c.sendall(b"ok\n")
        elif l != b"hang\n": c.sendall(b"ok\n")
keep = [serve(7001, answers), serve(7002, answers), serve(7003, lambda c: time.sleep(99)), serve(7004, None, 2), serve(7005, answers), serve(7006, answers)]
closes = serve(7009, None); time.sleep(6); closes.close()
time.sleep(99)"#;
    const CLIENT: &str = r#"
import socket, threading, time
def to(port):
    c = socket.create_connection(("10.99.2.2", port), 3); c.setsockopt(6, 1, 1); keep.append(c); return c
def ask(c, *what):
    f = c.makefile("rwb", 0)
    for w in what[:-1]: f.write(w); f.readline()
    f.write(what[-1])
    if what[-1] in (b"q\n", b"slow\n"): f.readline()
keep = []
ask(to(7001), b"q\n", b"q\n", b"hang\n")
ask(to(7001), b"q\n", b"q\n")
ask(to(7002), b"q\n", b"large\n")
c = to(7003); c.setblocking(False)
try:
    while True: c.send(b"z" * 65536)
except BlockingIOError: pass
for _ in range(3): to(7004)
def one_more():
    try: to(7004)
    except OSError: pass
threading.Thread(target=one_more, daemon=True).start()
ask(to(7006), b"q\n", b"slow\n")
busy = to(7005)
while True: ask(busy, b"q\n", b"q\n"); time.sleep(.001)"#;

    /// Every state on a real network: a client, a server and a router that drops packets over 1400 bytes, as a firewall may.
    /// As root, with sockwatch (nix build .#libbpf-tools):
    /// sudo BEAT_TEST_SOCKWATCH=.../bin/sockwatch <the test binary> stuck_connections --ignored --nocapture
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
        // The programs run where this test does.
        let me = std::fs::read_to_string("/proc/self/cgroup").unwrap();
        let unit = me.lines().find_map(|l| l.strip_prefix("0::")).unwrap().rsplit('/').next().unwrap().to_string();
        let to = |unit: &str, port: u16| serde_json::json!({"unit": unit, "to": format!("{unit}:{port}"), "at": [format!("10.99.2.2:{port}")],
                                                            "hold_s": if port == 7006 { 1 } else { 3 }, "why": "x"});
        let client = order(serde_json::json!({"connections": [to(&unit, 7001), to(&unit, 7002), to(&unit, 7003), to(&unit, 7004), to(&unit, 7005),
                                                              to(&unit, 7006), to("other.service", 7001)]}));
        let server = order(serde_json::json!({"listeners": ([7001, 7002, 7003, 7004, 7005, 7009].map(|p|
            serde_json::json!({"unit": "s", "at": format!("0.0.0.0:{p}"), "hold_s": 3, "why": "x"})))}));
        let sockwatch = std::env::var("BEAT_TEST_SOCKWATCH").expect("BEAT_TEST_SOCKWATCH");
        // Each thing that one end says over 12 s, once: its name, its state, who is at the other end, how many, and whether it
        // has lasted as long as the order says.
        type Said = BTreeSet<(String, String, String, u64, bool)>;
        let look = |network: &str, order: &Order| -> std::thread::JoinHandle<(Said, Said)> {
            let mut run = Command::new("ip").args(["netns", "exec", network, &sockwatch]).args(arguments(order)).stdout(Stdio::piped()).spawn().unwrap();
            let mut looker = Looker::new(order);
            std::thread::spawn(move || {
                let (mut all, mut last) = (Said::new(), std::collections::BTreeMap::new());
                let lines = std::io::BufRead::lines(std::io::BufReader::new(run.stdout.take().unwrap()));
                for line in lines.take(12) {
                    let t = crate::unix_now() as u64;
                    for l in looker.look(&serde_json::from_str(&line.unwrap()).unwrap(), t) {
                        let l: serde_json::Value = serde_json::from_str(&l).unwrap();
                        let f = |k: &str| l[k].as_str().unwrap_or("").to_string();
                        let hold = if f("name").ends_with(":7006") { 1 } else { 3 };
                        let said = (f("name"), f("state"), f("peers"), l["count"].as_u64().unwrap_or(0), l["since"].as_u64().is_none_or(|s| t - s >= hold));
                        all.insert(said.clone());
                        last.insert(f("name"), said);
                    }
                }
                let _ = (run.kill(), run.wait());
                (all, last.into_values().collect())
            })
        };
        let mut start = |network: &str, script: &str| {
            up.1.push(Command::new("ip").args(["netns", "exec", network, "python3", "-Ic", script]).stdin(Stdio::null()).spawn().unwrap());
            std::thread::sleep(Duration::from_secs(1));
        };
        start(&s, SERVER);
        // One sockwatch at each end from before anything went wrong, and one that finds it all stuck already.
        let before = (look(&c, &client), look(&s, &server));
        std::thread::sleep(Duration::from_secs(1));
        start(&c, CLIENT);
        std::thread::sleep(Duration::from_secs(2));
        let after = (look(&c, &client), look(&s, &server));
        for (when, (client, server)) in [("before", before), ("after", after)] {
            let ((all, client), (_, server)) = (client.join().unwrap(), server.join().unwrap());
            println!("{when}: the client's end: {client:#?}\nthe server's end: {server:#?}");
            let is = |name: &str, state: &str, peer: &str| (name.to_string(), state.to_string(), peer.to_string(), !peer.is_empty() as u64, true);
            let own = |port: u16| format!("{unit}:{port}");
            assert_eq!(client, Said::from([
                is(&own(7001), "silent", "10.99.2.2"),
                is(&own(7002), "silent", "10.99.2.2"), // the answer was lost, the request was not
                is(&own(7003), "not-reading", "10.99.2.2"),
                is(&own(7004), "fine", ""),
                is(&own(7005), "fine", ""), // busy
                is(&own(7006), "fine", ""),
                is("other.service:7001", "fine", ""), // another service's connection
            ]), "{when}");
            assert_eq!(server, Said::from([
                is("0.0.0.0:7001", "listening", ""),
                is("0.0.0.0:7002", "lost", "10.99.1.2"),
                is("0.0.0.0:7003", "listening", ""),
                is("0.0.0.0:7004", "full", ""),
                is("0.0.0.0:7005", "listening", ""),
                is("0.0.0.0:7009", "closed", ""),
            ]), "{when}");
            assert!(!all.iter().any(|(name, state, ..)| *name == own(7005) && state != "fine"), "a busy connection is never stuck: {all:?}");
            assert_eq!(all.contains(&is(&own(7006), "silent", "10.99.2.2")), when == "before", "one wait of 1.5 s: {all:?}");
        }
    }
}
