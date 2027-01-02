//! The sources `listener` and `connection`: the ports that an order says should be listened on, and what it says its
//! services connect to.
//!
//! sockwatch sees them (sensor/bpf): programs in the kernel that follow each send, segment and change of state on the ports an
//! order names. They open no connection, change nothing, and read no byte of what a connection carries. sockwatch runs in a
//! unit of its own (watch_unit.rs) and writes a line each second. `beat-sensor watch` reads it here, outside the sandboxes,
//! because it knows the host's units. What goes to the watcher is the name the order gave, a state from a closed list,
//! since when, and addresses at the other end.
//!
//! What can be wrong, and where each points:
//!   closed         nothing listens on the port
//!   full           as many connections wait to be accepted as may, and a client was turned away
//!   failing        attempts to connect fail, or connections are cut while an answer is to come
//!   lost           what is sent is not acknowledged, and is sent again: the way there, or the other host
//!   not-reading    the other end takes no more: its program is too slow, or stuck
//!   silent         everything we sent arrived, and no answer came: the program at the other end
//!   not-answering  a client asked, and our service has sent nothing since
//!   quiet          nothing came for longer than the protocol ever leaves between two messages
//!   absent         fewer connections are open than there always should be
//! None is wrong by itself. Which of them say something of a connection, and how long is too long, is the order's to say
//! (`checks`). Where the order names no port (`*:*`), it is the unit's sockets that are looked at, by the cgroup that each was
//! made in. It is judged here, because a wait is over or not by what sockwatch says, and no later clock can tell.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use norm::state::FINE;
use norm::{address, Check, Checks, Order};
use serde::Deserialize;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

pub const LISTENER: &[&str] = &["closed", "full", "lost", "not-reading", "not-answering", "quiet", "absent"];
pub const CONNECTION: &[&str] = &["failing", "lost", "not-reading", "silent", "quiet", "absent"];
/// Those of single connections, which sockwatch times.
const STUCK: &[&str] = &["lost", "not-reading", "silent", "not-answering", "quiet"];
/// Addresses at the other end that are named.
const PEERS: usize = 5;

/// A line of sockwatch.
#[derive(Deserialize)]
pub struct Seen {
    stuck: Vec<Stuck>,
    tried: Vec<Tried>,
    listening: Vec<Listening>,
    open: Vec<Open>,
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

/// Attempts to connect that ended since the last line, all in the same way: `reached`, or how they failed. `cut` were
/// reached before.
#[derive(Deserialize)]
struct Tried {
    port: u16,
    remote: IpAddr,
    how: String,
    n: u64,
    cgroup: u64,
}

/// How many connections are open, to `at` or from it.
#[derive(Deserialize)]
struct Open {
    way: String,
    port: u16,
    at: IpAddr,
    n: u64,
    cgroup: u64,
}

#[derive(Deserialize)]
struct Listening {
    #[serde(default)]
    cgroup: u64,
    on: IpAddr,
    port: u16,
    v6only: bool,
    full: bool,
}

/// What sockwatch is to look at. A wait under a second is every busy server's, so a shorter `hold_s` is a second.
pub fn arguments(order: &Order) -> Vec<String> {
    let conns = |way: &str, a: &String, unit: &str, checks: &Checks| {
        let ms = checks.iter().filter(|(s, _)| STUCK.contains(&s.as_str())).map(|(_, c)| c.hold_s.max(1) * 1000).min().unwrap_or(86_400_000);
        let also = |state: &str, word: &'static str| if checks.contains_key(state) { word } else { "" };
        socket(way, a, unit, &format!(":{ms}{}{}", also("quiet", ":quiet"), also("absent", ":open")))
    };
    let mut args = BTreeSet::new();
    for l in &order.listeners {
        args.insert(socket("listen", &l.at, &l.unit, ""));
        // A busy port's clients are followed only if somebody asks.
        if l.checks.keys().any(|s| s == "absent" || STUCK.contains(&s.as_str())) {
            args.insert(conns("from", &l.at, &l.unit, &l.checks));
        }
    }
    for c in &order.connections {
        args.extend(c.at.iter().map(|a| conns("to", a, &c.unit, &c.checks)));
    }
    args.into_iter().collect()
}

/// An argument for sockwatch: about a port, or about a unit where the order leaves the port open.
fn socket(way: &str, at: &str, unit: &str, how: &str) -> String {
    match address(at) {
        Some((_, 0)) | None => format!("{way}:*{how}={unit}"),
        Some((_, port)) => format!("{way}:{port}{how}"),
    }
}

/// Whether the order leaves a port open. Then the unit of each socket must be known: cgroups of version 2.
pub fn by_unit(order: &Order) -> bool {
    arguments(order).iter().any(|a| a.contains('='))
}

/// An address, or any, and a port, or 0 for any.
type Want = (Option<IpAddr>, u16);

/// Whether what listens on `s` takes what comes to `want`.
fn takes(want: Want, s: &Listening) -> bool {
    let (on, port) = (s.on, s.port);
    let every = on == IpAddr::from(Ipv6Addr::UNSPECIFIED);
    (want.1 == 0 || port == want.1) && match want.0 {
        None => true,
        Some(ip @ IpAddr::V4(_)) => on == ip || on == IpAddr::from(Ipv4Addr::UNSPECIFIED) || every && !s.v6only,
        Some(ip) => on == ip || every,
    }
}

/// Whether an address is one of `want`: an address of its own, or any.
fn at(want: Want, (ip, port): (IpAddr, u16)) -> bool {
    (want.1 == 0 || port == want.1) && want.0.is_none_or(|w| w == ip || w.is_unspecified())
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

/// What the processes of a unit are doing: how many in each state, such as `1 sleeping (S), 2 stopped (T)`. The letter is
/// the kernel's. `None` where the unit has no process, or cannot be found.
fn processes(root: &Path, unit: &str) -> Option<String> {
    fn find(dir: &Path, unit: &str) -> Option<std::path::PathBuf> {
        let dirs: Vec<_> = std::fs::read_dir(dir).ok()?.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path()).collect();
        dirs.iter().find(|d| d.file_name().is_some_and(|n| n == unit)).cloned().or_else(|| dirs.iter().find_map(|d| find(d, unit)))
    }
    fn states(dir: &Path, out: &mut BTreeMap<char, u32>) {
        for pid in std::fs::read_to_string(dir.join("cgroup.procs")).unwrap_or_default().lines() {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
            if let Some(state) = stat.rsplit_once(") ").and_then(|(_, s)| s.chars().next()) {
                *out.entry(state).or_default() += 1;
            }
        }
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())) {
            states(&e.path(), out);
        }
    }
    let (dir, mut by) = (find(root, unit)?, BTreeMap::new());
    states(&dir, &mut by);
    let word = |s: char| match s { 'R' => "running", 'S' | 'I' => "sleeping", 'D' => "waiting in the kernel", 'T' => "stopped", 't' => "traced", 'Z' => "dead", _ => "other" };
    let mut said: Vec<_> = by.iter().map(|(s, n)| format!("{n} {} ({s})", word(*s))).collect();
    if std::fs::read_to_string(dir.join("cgroup.events")).is_ok_and(|e| e.lines().any(|l| l == "frozen 1")) {
        said.push("the unit is frozen".into());
    }
    (!said.is_empty()).then(|| said.join(", "))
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
    /// Where `at` leaves the port open: what else the order names of this unit, and watches there.
    but: Vec<Want>,
    checks: Checks,
    /// Since when the port, or the connections together, are in a state.
    since: BTreeMap<&'static str, u64>,
    tries: Tries,
    ends: Ends,
    /// What was wrong at the last look. None before the first.
    said: Option<BTreeSet<&'static str>>,
}

/// Something that has lasted as long as the order says.
#[derive(Clone, Debug, Default, PartialEq)]
struct Wrong {
    state: &'static str,
    since: u64,
    /// Of connections: at which ends, and how many. Of attempts, how many failed, how most did, and what share.
    peers: String,
    count: Option<u64>,
    outcome: Option<String>,
    share: Option<f64>,
}

impl Watched {
    /// A state that the port or all connections together are in, or not: since when, if that is long enough.
    fn lasts(&mut self, state: &'static str, is: impl FnOnce(&Check) -> bool, t: u64) -> Option<Wrong> {
        let check = self.checks.get(state)?;
        if !is(check) {
            self.since.remove(state);
            return None;
        }
        let since = *self.since.entry(state).or_insert(t);
        (t >= since + check.hold_s).then(|| Wrong { state, since, ..Wrong::default() })
    }
}

/// How the attempts to connect went.
#[derive(Default)]
struct Tries {
    /// The first and the last that failed since one succeeded, how many did, how most of the last did, and where.
    failed: Option<(u64, u64, u64)>,
    how: String,
    peers: BTreeSet<String>,
    /// With a share: (when, all, failed) for each look with any, in the last half of `hold_s`. An outage shorter than the
    /// other half is then never long enough. And since when the share is too high.
    window: VecDeque<(u64, u64, u64)>,
    high: Option<(u64, u64)>,
}

/// Failures it takes to speak of a share: one of one is no share.
const A_FEW: u64 = 3;

impl Tries {
    fn look(&mut self, tried: &[&Tried], check: &Check, t: u64, end: &dyn Fn(IpAddr, u16) -> String) -> Option<Wrong> {
        let sum = |of: &dyn Fn(&str) -> bool| tried.iter().filter(|a| of(&a.how)).map(|a| a.n).sum::<u64>();
        let (reached, bad) = (sum(&|h| h == "reached"), sum(&|h| h != "reached"));
        // One that was cut was reached first.
        let (good, all) = (reached.saturating_sub(sum(&|h| h == "cut")), (reached + sum(&|h| h != "reached" && h != "cut")).max(bad));
        if bad > 0 {
            if self.failed.is_none() && self.high.is_none() {
                self.peers.clear();
            }
            self.how = tried.iter().filter(|a| a.how != "reached").max_by_key(|a| a.n).map_or(String::new(), |a| a.how.clone());
            self.peers.extend(tried.iter().filter(|a| a.how != "reached").map(|a| end(a.remote, a.port)));
        }
        let wrong = |since, count, share| Wrong { state: "failing", since, peers: names(&self.peers), count: Some(count), outcome: Some(self.how.clone()), share };
        let Some(share) = check.share else {
            if good > 0 {
                self.failed = None;
            } else if bad > 0 {
                let (first, _, n) = self.failed.unwrap_or((t, t, 0));
                self.failed = Some((first, t, n + bad));
            }
            // Nothing tried since is no news: it still fails, and only another failure can say that it lasts.
            return self.failed.filter(|(first, last, _)| last - first >= check.hold_s).map(|(first, _, n)| wrong(first, n, None));
        };
        if good + bad > 0 {
            self.window.push_back((t, all, bad));
        }
        while self.window.front().is_some_and(|(at, ..)| at + check.hold_s / 2 <= t) {
            self.window.pop_front();
        }
        let (all, bad) = self.window.iter().fold((0, 0), |(a, b), (_, all, bad)| (a + all, b + bad));
        if let Some((last, ..)) = self.window.back() {
            let is = bad as f64 / all.max(1) as f64;
            self.high = (bad >= A_FEW && is >= share).then(|| (self.high.map_or(t, |(since, _)| since), *last));
            return self.high.filter(|(since, last)| last - since >= check.hold_s).map(|(since, _)| wrong(since, bad, Some((is * 100.0).round() / 100.0)));
        }
        self.high.filter(|(since, last)| last - since >= check.hold_s).map(|(since, _)| wrong(since, 0, None))
    }
}

/// The attempts to connect where the order leaves the port open, by the end that each was to. One that fails is not hidden by
/// those that are well, and how often the client turns to it does not matter.
#[derive(Default)]
struct Ends(BTreeMap<(IpAddr, u16), End>);

#[derive(Default)]
struct End {
    /// The first and the last that failed since one succeeded, how many did, and how.
    failed: Option<(u64, u64, u64)>,
    how: String,
    /// Attempts to other ends since the last to this one.
    passed: u64,
}

/// An end is no longer used once this many times as many attempts as there are ends went to others: who picks any one of them
/// passes one over for so long once in e^10, 22,000 times.
const PASSED: u64 = 10;
/// Ends that are kept: of more, those that were passed over the longest are forgotten.
const ENDS: usize = 256;

impl Ends {
    fn look(&mut self, tried: &[&Tried], check: &Check, t: u64, name: &dyn Fn(IpAddr, u16) -> String) -> Option<Wrong> {
        let mut now: BTreeMap<(IpAddr, u16), Vec<&Tried>> = BTreeMap::new();
        for a in tried {
            now.entry((a.remote, a.port)).or_default().push(a);
        }
        // One that was cut was reached before.
        let all = |of: &[&Tried]| of.iter().filter(|a| a.how != "cut").map(|a| a.n).sum::<u64>();
        let every: u64 = now.values().map(|of| all(of)).sum();
        for e in self.0.values_mut() {
            e.passed += every;
        }
        for (end, of) in &now {
            let e = self.0.entry(*end).or_default();
            e.passed = 0;
            let n = |how: &dyn Fn(&str) -> bool| of.iter().filter(|a| how(&a.how)).map(|a| a.n).sum::<u64>();
            let bad = n(&|h| h != "reached");
            if n(&|h| h == "reached") > n(&|h| h == "cut") {
                e.failed = None;
            } else if bad > 0 {
                let (first, _, before) = e.failed.unwrap_or((t, t, 0));
                e.failed = Some((first, t, before + bad));
                e.how = of.iter().filter(|a| a.how != "reached").max_by_key(|a| a.n).map_or(String::new(), |a| a.how.clone());
            }
        }
        let most = PASSED * self.0.len() as u64;
        self.0.retain(|_, e| e.passed <= most);
        while self.0.len() > ENDS {
            let oldest = self.0.iter().max_by_key(|(_, e)| e.passed).map(|(end, _)| *end);
            self.0.remove(&oldest?);
        }
        let long: Vec<_> = self.0.iter().filter_map(|(end, e)| e.failed.filter(|(first, last, _)| last - first >= check.hold_s).map(|f| (end, e, f))).collect();
        let (_, worst, _) = long.iter().max_by_key(|(_, _, f)| f.2)?;
        Some(Wrong { state: "failing", since: long.iter().map(|(_, _, f)| f.0).min()?, peers: names(&long.iter().map(|((ip, port), ..)| name(*ip, *port)).collect()),
                     count: Some(long.iter().map(|(_, _, f)| f.2).sum()), outcome: Some(worst.how.clone()), share: None })
    }
}

pub struct Looker {
    watched: Vec<Watched>,
    units: Units,
}

impl Looker {
    pub fn new(order: &Order) -> Looker {
        let wants = |at: &[String]| at.iter().filter_map(|a| address(a)).collect::<Vec<_>>();
        let named = |source: &str, unit: &String| -> Vec<Want> {
            let of: Vec<&String> = if source == "listener" { order.listeners.iter().filter(|l| l.unit == *unit).map(|l| &l.at).collect() }
                                   else { order.connections.iter().filter(|c| c.unit == *unit).flat_map(|c| &c.at).collect() };
            of.into_iter().filter_map(|a| address(a)).filter(|(_, port)| *port != 0).collect()
        };
        let watched = |source, unit: &String, name: &String, at: &[String], checks: &Checks| Watched {
            source, unit: unit.clone(), name: name.clone(), at: wants(at), but: named(source, unit), checks: checks.clone(), since: BTreeMap::new(), tries: Tries::default(), ends: Ends::default(), said: None };
        let listeners = order.listeners.iter().map(|l| watched("listener", &l.unit, &l.at, std::slice::from_ref(&l.at), &l.checks));
        let connections = order.connections.iter().map(|c| watched("connection", &c.unit, &c.to, &c.at, &c.checks));
        Looker {
            watched: listeners.chain(connections).collect(),
            units: Units { root: Path::new("/sys/fs/cgroup"), paths: HashMap::new() },
        }
    }

    /// The lines there are to say at `t`: what is wrong that was not at the last look, and `fine` once nothing is, and at first.
    pub fn look(&mut self, seen: &Seen, t: u64) -> Vec<String> {
        let mut out = Vec::new();
        for w in &mut self.watched {
            let units = &mut self.units;
            let mut wrong = Vec::new();
            let listens = w.source == "listener";
            let open = w.at.iter().any(|a| a.1 == 0);
            let mut ours = |way: &str, end: IpAddr, port: u16, cgroup: u64| {
                way == (if listens { "from" } else { "to" }) && w.at.iter().any(|a| at(*a, (end, port)))
                    && !(open && w.but.iter().any(|a| at(*a, (end, port)))) && (listens && !open || units.made(&w.unit, cgroup))
            };
            // Where the order does not say the port, the hit does.
            let end = |remote: IpAddr, port: u16| match (open, listens) {
                (false, _) => remote.to_string(),
                (true, false) => std::net::SocketAddr::new(remote, port).to_string(),
                (true, true) => format!("{remote} to port {port}"),
            };
            for state in STUCK {
                let Some(check) = w.checks.get(*state) else { continue };
                let long: Vec<_> = seen.stuck.iter().filter(|s| s.state == *state && s.ms >= check.hold_s * 1000
                    && ours(&s.way, if listens { s.local } else { s.remote }, s.port, s.cgroup)).collect();
                if let Some(ms) = long.iter().map(|s| s.ms).max() {
                    wrong.push(Wrong { state, since: t.saturating_sub(ms / 1000), peers: names(&long.iter().map(|s| end(s.remote, s.port)).collect()),
                                       count: Some(long.len() as u64), ..Wrong::default() });
                }
            }
            if let Some(check) = w.checks.get("failing") {
                let tried: Vec<_> = seen.tried.iter().filter(|a| ours("to", a.remote, a.port, a.cgroup)).collect();
                wrong.extend(if open && check.share.is_none() { w.ends.look(&tried, check, t, &end) } else { w.tries.look(&tried, check, t, &end) });
            }
            if w.checks.contains_key("absent") {
                let open = seen.open.iter().filter(|o| ours(&o.way, o.at, o.port, o.cgroup)).map(|o| o.n).sum::<u64>();
                wrong.extend(w.lasts("absent", |c| open < c.least.unwrap_or(1), t).map(|w| Wrong { count: Some(open), ..w }));
            }
            if listens {
                let on: Vec<_> = seen.listening.iter().filter(|s| takes(w.at[0], s)
                    && (!open || !w.but.iter().any(|a| takes(*a, s)) && units.made(&w.unit, s.cgroup))).collect();
                wrong.extend(w.lasts("closed", |_| on.is_empty(), t));
                wrong.extend(w.lasts("full", |_| on.iter().any(|s| s.full), t));
            }
            let states: BTreeSet<_> = wrong.iter().map(|w| w.state).collect();
            let was = w.said.replace(states.clone());
            if states.is_empty() && was.as_ref().is_none_or(|was| !was.is_empty()) {
                out.push(serde_json::json!({"source": w.source, "unit": w.unit, "name": w.name, "state": FINE}).to_string());
            }
            for x in wrong.iter().filter(|x| !was.as_ref().is_some_and(|was| was.contains(x.state))) {
                let processes = ["not-answering", "full"].contains(&x.state).then(|| processes(self.units.root, &w.unit)).flatten();
                out.push(serde_json::json!({"source": w.source, "unit": w.unit, "name": w.name, "state": x.state, "since": x.since,
                                            "peers": x.peers, "count": x.count, "outcome": x.outcome, "share": x.share, "processes": processes}).to_string());
            }
        }
        out
    }
}

/// The first few addresses, and how many more.
fn names(of: &BTreeSet<String>) -> String {
    let mut names = of.iter().take(PEERS).cloned().collect::<Vec<_>>().join(", ");
    if of.len() > PEERS {
        names += &format!(" and {} more", of.len() - PEERS);
    }
    names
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
    fn a_port_is_open_only_where_it_was_asked_for() {
        for (want, socket, is) in [
            ("0.0.0.0:8000", "0.0.0.0", true), ("0.0.0.0:8000", "::", true), ("10.0.0.5:8000", "0.0.0.0", true),
            ("10.0.0.5:8000", "10.0.0.5", true), ("*:8000", "127.0.0.1", true), ("[::]:8000", "::", true),
            // Listening on this host alone, where others should reach it: a common mistake in a configuration.
            ("0.0.0.0:8000", "127.0.0.1", false), ("10.0.0.5:8000", "127.0.0.1", false),
            ("[::]:8000", "0.0.0.0", false), ("*:8001", "0.0.0.0", false),
        ] {
            let mut s = Listening { cgroup: 0, on: socket.parse().unwrap(), port: 8000, v6only: false, full: false };
            assert_eq!(takes(address(want).unwrap(), &s), is, "{want} with a socket on {socket}");
            s.v6only = true;
            assert_eq!(takes(address(want).unwrap(), &s), is && (socket != "::" || want == "[::]:8000"), "{want}, IPv6 only");
        }
    }

    fn order(json: serde_json::Value) -> Order {
        let mut o = serde_json::json!({"version": 1, "watchpoints": []});
        o.as_object_mut().unwrap().extend(json.as_object().unwrap().clone());
        serde_json::from_value(o).unwrap()
    }

    /// (name, state, since, peers, count) of each line.
    fn said(lines: Vec<String>) -> Vec<(String, String, u64, String, u64)> {
        lines.iter().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()).map(|l| {
            let f = |k: &str| l[k].as_str().unwrap_or("").to_string();
            (f("name"), f("state"), l["since"].as_u64().unwrap_or(0), f("peers"), l["count"].as_u64().unwrap_or(0))
        }).collect()
    }

    fn says(name: &str, state: &str, since: u64, peers: &str, count: u64) -> (String, String, u64, String, u64) {
        (name.into(), state.into(), since, peers.into(), count)
    }

    fn seen(json: serde_json::Value) -> Seen {
        let mut s = serde_json::json!({"stuck": [], "tried": [], "listening": [], "open": []});
        s.as_object_mut().unwrap().extend(json.as_object().unwrap().clone());
        serde_json::from_value(s).unwrap()
    }

    /// Checks by state: `hold_s`, with what else it needs.
    fn checks(of: serde_json::Value) -> serde_json::Value {
        of.as_object().unwrap().iter().map(|(state, c)| {
            let mut c = if c.is_object() { c.clone() } else { serde_json::json!({"hold_s": c}) };
            c["why"] = "x".into();
            (state.clone(), c)
        }).collect::<serde_json::Map<_, _>>().into()
    }

    #[test]
    fn a_port_is_judged_by_its_own_checks() {
        let port = |at: &str, of| serde_json::json!({"unit": "app.service", "at": at, "checks": checks(of)});
        let mut looker = Looker::new(&order(serde_json::json!({"listeners": [
            port("0.0.0.0:8000", serde_json::json!({"closed": 5, "full": 0})), port("127.0.0.1:1", serde_json::json!({"closed": 0}))]})));
        let on = |full: bool| seen(serde_json::json!({"listening": [{"on": "::", "port": 8000, "v6only": false, "full": full}]}));
        let none = || seen(serde_json::json!({}));
        assert_eq!(said(looker.look(&on(false), 1)), [says("0.0.0.0:8000", "fine", 0, "", 0), says("127.0.0.1:1", "closed", 1, "", 0)], "never opened is closed");
        assert_eq!(looker.look(&on(false), 2), Vec::<String>::new());
        assert_eq!(said(looker.look(&on(true), 3)), [says("0.0.0.0:8000", "full", 3, "", 0)]);
        assert_eq!(said(looker.look(&none(), 4)), [says("0.0.0.0:8000", "fine", 0, "", 0)], "closed, and not for long");
        assert_eq!(looker.look(&none(), 8), Vec::<String>::new());
        assert_eq!(said(looker.look(&none(), 9)), [says("0.0.0.0:8000", "closed", 4, "", 0)]);
        assert_eq!(said(looker.look(&on(false), 10)), [says("0.0.0.0:8000", "fine", 0, "", 0)]);
    }

    #[test]
    fn a_connection_is_judged_by_its_own_checks() {
        let stuck = |way: &str, state: &str, remote: &str, ms: u64| serde_json::json!({"way": way, "port": 5432, "local": "10.0.0.1", "remote": remote,
                                                                                       "state": state, "ms": ms, "cgroup": 0});
        let conn = |to: &str, of| serde_json::json!({"unit": "kernel", "to": to, "at": ["*:5432"], "checks": checks(of)});
        let o = order(serde_json::json!({
            "connections": [conn("db", serde_json::json!({"silent": 9, "lost": 3})), conn("logs", serde_json::json!({"lost": 60, "quiet": 90, "absent": {"hold_s": 2, "least": 2}}))],
            "listeners": [{"unit": "pg", "at": "10.0.0.1:5432", "checks": checks(serde_json::json!({"not-answering": 30}))},
                          {"unit": "web", "at": "*:80", "checks": checks(serde_json::json!({"closed": 30}))}]}));
        assert_eq!(arguments(&o), ["from:5432:30000", "listen:5432", "listen:80", "to:5432:3000", "to:5432:60000:quiet:open"]);
        let mut looker = Looker::new(&o);
        // Any cgroup will do, as on a host where nothing can tell.
        looker.units.root = Path::new("/nonexistent");
        let mut look = |t, s: serde_json::Value, open: u64| -> Vec<_> {
            let open = serde_json::json!([{"way": "to", "port": 5432, "at": "10.0.0.2", "n": open, "cgroup": 0}]);
            said(looker.look(&seen(serde_json::json!({"stuck": s, "open": open})), t)).into_iter().filter(|s| s.0 != "*:80").collect()
        };
        assert_eq!(look(100, serde_json::json!([]), 2).len(), 3, "each at first");
        assert_eq!(look(101, serde_json::json!([stuck("to", "silent", "10.0.0.2", 8900), stuck("to", "lost", "10.0.0.2", 2900)]), 2), []);
        // Two things at once, each with a time of its own. The worst does not hide the other.
        assert_eq!(look(110, serde_json::json!([stuck("to", "silent", "10.0.0.3", 9000), stuck("to", "silent", "10.0.0.2", 12000), stuck("to", "lost", "10.0.0.2", 4000)]), 2),
                   [says("db", "lost", 106, "10.0.0.2", 1), says("db", "silent", 98, "10.0.0.2, 10.0.0.3", 2)]);
        assert_eq!(look(111, serde_json::json!([stuck("to", "silent", "10.0.0.3", 10000)]), 2), [], "still wrong");
        assert_eq!(look(112, serde_json::json!([stuck("from", "not-answering", "10.0.0.9", 30000)]), 1),
                   [says("10.0.0.1:5432", "not-answering", 82, "10.0.0.9", 1), says("db", "fine", 0, "", 0)]);
        assert_eq!(look(114, serde_json::json!([]), 1), [says("10.0.0.1:5432", "fine", 0, "", 0), says("logs", "absent", 112, "", 1)]);
        assert_eq!(names(&(1..9).map(|n| format!("10.0.0.{n}")).collect()), "10.0.0.1, 10.0.0.2, 10.0.0.3, 10.0.0.4, 10.0.0.5 and 3 more");
    }

    /// When `failing` is said of attempts, (second, how, how many), and what of it: (since, count, how, share). And when it is over.
    fn failing(check: serde_json::Value, tried: &[(u64, &str, u64)], end: u64) -> Vec<(u64, Option<(u64, u64, String, Option<f64>)>)> {
        let check: Check = serde_json::from_value(checks(serde_json::json!({"failing": check}))["failing"].clone()).unwrap();
        let (mut tries, mut was, mut out) = (Tries::default(), false, Vec::new());
        for t in 0..end {
            let now: Vec<_> = tried.iter().filter(|(at, ..)| *at == t).map(|(_, how, n)| Tried {
                port: 1, remote: IpAddr::from([10, 0, 0, 1]), how: how.to_string(), n: *n, cgroup: 0 }).collect();
            let wrong = tries.look(&now.iter().collect::<Vec<_>>(), &check, t, &|ip, _| ip.to_string());
            if wrong.is_some() != was {
                was = wrong.is_some();
                out.push((t, wrong.map(|w| (w.since, w.count.unwrap(), w.outcome.unwrap(), w.share))));
            }
        }
        out
    }

    #[test]
    fn attempts_fail_for_as_long_as_none_succeeds() {
        let said = |since, n, how: &str| Some((since, n, how.to_string(), None));
        let every = |from: u64, to: u64, how: &'static str| (from..to).map(move |t| (t, how, 1));
        let restart: Vec<_> = every(0, 100, "reached").chain(every(100, 108, "refused")).chain(every(108, 200, "reached")).collect();
        assert_eq!(failing(30.into(), &restart, 200), []);
        let down: Vec<_> = every(100, 160, "refused").chain([(170, "reached", 1)]).collect();
        assert_eq!(failing(30.into(), &down, 200), [(130, said(100, 31, "refused")), (170, None)]);
        // A nightly job has one attempt. It failed until one succeeds; but one alone says nothing about 30 s.
        assert_eq!(failing(0.into(), &[(5, "timeout", 1), (90, "reached", 1)], 100), [(5, said(5, 1, "timeout")), (90, None)]);
        assert_eq!(failing(30.into(), &[(5, "timeout", 1)], 100), []);
        // Every connection is reached, and cut before it answers.
        let cut: Vec<_> = every(0, 60, "reached").chain(every(0, 60, "cut")).collect();
        assert_eq!(failing(30.into(), &cut, 60), [(30, said(0, 31, "cut"))]);
    }

    #[test]
    fn one_of_four_fails_by_its_share() {
        let check = || serde_json::json!({"hold_s": 60, "share": 0.1});
        let one_of_4: Vec<_> = (100..400).flat_map(|t| [(t, "reached", 3), (t, "refused", 1)]).chain((400..500).map(|t| (t, "reached", 4))).collect();
        let said = failing(check(), &one_of_4, 500);
        assert_eq!(said[0], (162, Some((102, 30, "refused".into(), Some(0.25)))));
        assert!(said.len() == 2 && (410..430).contains(&said[1].0), "over when the share is low again: {said:?}");
        assert_eq!(failing(60.into(), &one_of_4, 500), [], "a success always follows, so without a share it is missed");
        // A restart of all of them, and a few that fail now and then.
        let restart: Vec<_> = (0..100).map(|t| (t, "reached", 4)).chain((100..125).map(|t| (t, "refused", 4))).chain((125..300).map(|t| (t, "reached", 4))).collect();
        assert_eq!(failing(check(), &restart, 300), []);
        let few: Vec<_> = (0..600).flat_map(|t| [(t, "reached", 4), (t, "cut", (t % 10 == 0) as u64)]).collect();
        assert_eq!(failing(check(), &few, 600), []);
        assert_eq!(failing(check(), &[(5, "refused", 1), (100, "refused", 1)], 300), [], "one of one is no share");
    }

    /// A service that takes any port, and a client that is told where: the order names neither.
    #[test]
    fn what_has_no_port_is_judged_by_its_unit() {
        let root = std::env::temp_dir().join(format!("beat-any-port-{}", std::process::id()));
        for (dir, _) in [("system.slice/web.service", 0), ("system.slice/app.service/worker", 0), ("system.slice/other.service", 0)] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        std::fs::write(root.join("cgroup.controllers"), "").unwrap();
        let id = |dir: &str| std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(root.join(dir)).unwrap());
        let (web, app, other) = (id("system.slice/web.service"), id("system.slice/app.service/worker"), id("system.slice/other.service"));
        let o = order(serde_json::json!({
            "listeners": [{"unit": "web.service", "at": "*:*", "checks": checks(serde_json::json!({"closed": 0, "not-answering": 3}))},
                          {"unit": "web.service", "at": "127.0.0.1:81", "checks": checks(serde_json::json!({"closed": 0}))}],
            "connections": [{"unit": "app.service", "to": "any web", "at": ["*:*"], "checks": checks(serde_json::json!({"failing": 0, "silent": 3}))},
                            {"unit": "app.service", "to": "db", "at": ["10.0.0.9:5432"], "checks": checks(serde_json::json!({"failing": 0}))}]}));
        assert_eq!(arguments(&o), ["from:*:3000=web.service", "listen:*=web.service", "listen:81", "to:*:3000=app.service", "to:5432:86400000"]);
        assert!(by_unit(&o));
        let mut looker = Looker::new(&o);
        looker.units.root = Box::leak(root.clone().into_boxed_path());
        let on = |port: u16, on: &str, cgroup: u64| serde_json::json!({"on": on, "port": port, "v6only": false, "full": false, "cgroup": cgroup});
        let tried = |port: u16, ip: &str, cgroup: u64| serde_json::json!({"port": port, "remote": ip, "how": "refused", "n": 1, "cgroup": cgroup});
        let stuck = |way: &str, state: &str, port: u16, cgroup: u64| serde_json::json!({"way": way, "port": port, "local": "10.0.0.1", "remote": "10.0.0.7", "state": state, "ms": 4000, "cgroup": cgroup});
        let mut look = |t: u64, s: serde_json::Value| said(looker.look(&seen(s), t)).into_iter().filter(|s| s.1 != "fine").collect::<Vec<_>>();
        // Another unit's port is not its own, and one that the order names is not any other.
        assert_eq!(look(1, serde_json::json!({"listening": [on(81, "127.0.0.1", web), on(40001, "0.0.0.0", other)]})), [says("*:*", "closed", 1, "", 0)]);
        assert_eq!(look(2, serde_json::json!({"listening": [on(81, "127.0.0.1", web), on(40002, "0.0.0.0", web)],
            "stuck": [stuck("from", "not-answering", 40002, web), stuck("from", "not-answering", 40001, other), stuck("to", "silent", 40003, other)]})),
            [says("*:*", "not-answering", 0, "10.0.0.7 to port 40002", 1)]);
        // Another port after a restart is as good.
        assert_eq!(look(3, serde_json::json!({"listening": [on(81, "127.0.0.1", web), on(40009, "0.0.0.0", web)],
            "tried": [tried(40005, "10.0.0.7", app), tried(40006, "10.0.0.8", other), tried(5432, "10.0.0.9", app)]})),
            [says("any web", "failing", 3, "10.0.0.7:40005", 1), says("db", "failing", 3, "10.0.0.9", 1)]);
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// With real units on this host: what systemd names, the kernel's programs find, also after a restart.
    /// sudo BEAT_TEST_SOCKWATCH=.../bin/sockwatch <the test binary> any_port_of_a_unit --ignored --nocapture
    #[test]
    #[ignore]
    fn any_port_of_a_unit() {
        let (me, dir) = (std::process::id(), std::env::temp_dir().join(format!("beat-any-{}", std::process::id())));
        std::fs::create_dir_all(&dir).unwrap();
        let (web, app) = (format!("beat-any-web-{me}.service"), format!("beat-any-app-{me}.service"));
        struct Gone(Vec<String>, std::path::PathBuf);
        impl Drop for Gone {
            fn drop(&mut self) {
                let _ = Command::new("systemctl").arg("stop").args(&self.0).status();
                let _ = std::fs::remove_dir_all(&self.1);
            }
        }
        let _gone = Gone(vec![app.clone(), web.clone()], dir.clone());
        let python = String::from_utf8(Command::new("sh").args(["-c", "command -v python3"]).output().unwrap().stdout).unwrap();
        let start = |unit: &str, script: &str| assert!(Command::new("systemd-run").args(["--quiet", "--collect", "--unit", unit, python.trim(), "-Ic", script, dir.to_str().unwrap()])
            .status().unwrap().success());
        let stop = |unit: &str| assert!(Command::new("systemctl").args(["stop", unit]).status().unwrap().success());
        let web_script = r#"
import socket, sys, threading
s = socket.create_server(("127.0.0.1", 0)); open(sys.argv[1] + "/port", "w").write(str(s.getsockname()[1])); keep = []
def talk(c):
    for l in c.makefile("rb", 0):
        if l == b"q\n": c.sendall(b"ok\n")
while True: c = s.accept()[0]; keep.append(c); threading.Thread(target=talk, args=(c,), daemon=True).start()"#;
        // One server of two is not there. Its first connection hangs for as long as the other end is up.
        let app_script = r#"
import itertools, socket, sys, time
hung = None
for n in itertools.count():
    time.sleep(.1)
    try:
        port = int(open(sys.argv[1] + "/port").read())
        if not hung: hung = socket.create_connection(("127.0.0.1", port)); hung.sendall(b"hang\n")
        c = socket.create_connection(("127.0.0.1", port if n % 2 else 1), 1); c.sendall(b"q\n"); c.recv(9); c.close()
    except OSError: pass"#;
        let o = order(serde_json::json!({
            "listeners": [{"unit": web, "at": "*:*", "checks": checks(serde_json::json!({"closed": 2, "not-answering": 2}))}],
            "connections": [{"unit": app, "to": "any web", "at": ["*:*"], "checks": checks(serde_json::json!({"failing": 2, "silent": 2}))}]}));
        let sockwatch = std::env::var("BEAT_TEST_SOCKWATCH").expect("BEAT_TEST_SOCKWATCH");
        struct Look(std::process::Child, std::sync::mpsc::Receiver<(String, String, String)>);
        impl Drop for Look { fn drop(&mut self) { let _ = (self.0.kill(), self.0.wait()); } }
        let look = || {
            let mut run = Command::new(&sockwatch).args(arguments(&o)).stdout(Stdio::piped()).spawn().unwrap();
            let (out, mut looker, (tx, rx)) = (run.stdout.take().unwrap(), Looker::new(&o), std::sync::mpsc::channel());
            std::thread::spawn(move || for line in std::io::BufRead::lines(std::io::BufReader::new(out)).map_while(Result::ok) {
                for (name, state, _, peers, _) in said(looker.look(&serde_json::from_str(&line).unwrap(), crate::unix_now() as u64)) {
                    let _ = tx.send((name, state, peers));
                }
            });
            Look(run, rx)
        };
        // The lines until this one; it must come within 12 s.
        let until = |l: &Look, name: &str, state: &str, peers: &str| {
            let mut all = Vec::new();
            loop {
                let x = l.1.recv_timeout(Duration::from_secs(12)).unwrap_or_else(|_| panic!("no {name} {state} {peers:?} after {all:?}"));
                all.push(x.clone());
                if x == (name.to_string(), state.to_string(), peers.to_string()) { return all; }
            }
        };
        let port = || std::fs::read_to_string(dir.join("port")).unwrap();
        // Of this process, which is in neither unit: never said.
        let _idle = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let first = look();
        until(&first, "*:*", "closed", "");
        start(&web, web_script);
        until(&first, "*:*", "fine", "");
        start(&app, app_script);
        let all = [until(&first, "*:*", "not-answering", &format!("127.0.0.1 to port {}", port())), until(&first, "any web", "failing", "127.0.0.1:1")].concat();
        assert!(!all.iter().any(|(_, state, _)| state == "closed"), "{all:?}");
        // One that starts now knows which end is whose, though it saw neither connect.
        let late = look();
        until(&late, "*:*", "not-answering", &format!("127.0.0.1 to port {}", port()));
        // Another port and another cgroup, and the same unit.
        let before = port();
        stop(&web);
        start(&web, web_script);
        let all = until(&first, "*:*", "fine", "");
        assert!(!all.iter().any(|(_, state, _)| state == "closed"), "{all:?}");
        std::thread::sleep(Duration::from_secs(4));
        assert_ne!(port(), before);
        assert!(!first.1.try_iter().any(|(name, state, _)| name == "*:*" && state == "closed"), "it follows the port");
        stop(&web);
        until(&first, "*:*", "closed", "");
    }

    /// A service that was paused is `active`, and its port is open: its processes say what is wrong.
    #[test]
    fn a_paused_service_says_so() {
        let root = std::env::temp_dir().join(format!("beat-processes-{}", std::process::id()));
        let (unit, worker) = (root.join("system.slice/web.service"), root.join("system.slice/web.service/worker"));
        std::fs::create_dir_all(&worker).unwrap();
        let mut children: Vec<_> = (0..3).map(|_| Command::new("sleep").arg("60").spawn().unwrap()).collect();
        let pids: Vec<_> = children.iter().map(|c| c.id().to_string()).collect();
        std::fs::write(unit.join("cgroup.procs"), &pids[0]).unwrap();
        std::fs::write(worker.join("cgroup.procs"), pids[1..].join("\n")).unwrap();
        assert!(Command::new("kill").args(["-STOP", &pids[1], &pids[2]]).status().unwrap().success());
        std::thread::sleep(Duration::from_millis(200));
        let said = [processes(&root, "web.service"), processes(&root, "other.service")];
        std::fs::write(unit.join("cgroup.events"), "populated 1\nfrozen 1\n").unwrap();
        let frozen = processes(&root, "web.service").unwrap();
        children.iter_mut().for_each(|c| { let _ = (c.kill(), c.wait()); });
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(said, [Some("1 sleeping (S), 2 stopped (T)".into()), None]);
        assert!(frozen.ends_with(", the unit is frozen"), "{frozen}");
    }

    /// The network lab, 2027-01-02: a client asks any one of three servers every 2 s, and one was stopped. By chance it was not
    /// asked for 34 s, and a share of all attempts never stayed high for long enough.
    #[test]
    fn one_end_of_several_fails_by_itself() {
        let (mut ends, check) = (Ends::default(), serde_json::from_value::<Check>(serde_json::json!({"hold_s": 30, "why": "x"})).unwrap());
        let bad = [0, 8, 10, 12, 14, 48, 52, 54, 56, 58, 64, 66, 70, 72, 82, 92];
        let mut said = Vec::new();
        for t in (0..160).step_by(2) {
            let (ip, how) = if bad.contains(&t) { ("10.0.0.1", "refused") } else if t % 4 == 0 { ("10.0.0.2", "reached") } else { ("10.0.0.3", "reached") };
            let tried = Tried { port: 40001, remote: ip.parse().unwrap(), how: how.into(), n: 1, cgroup: 0 };
            let wrong = ends.look(&[&tried], &check, t, &|ip, port| format!("{ip}:{port}"));
            if wrong.is_some() != (said.len() % 2 == 1) {
                said.push((t, wrong.map(|w| (w.since, w.peers, w.count.unwrap(), w.outcome.unwrap()))));
            }
        }
        // It is over once the client asks the others alone: the server has another port now, or is off the list.
        assert_eq!(said, [(48, Some((0, "10.0.0.1:40001".into(), 6, "refused".into()))), (154, None)]);
        // One that is reached again is well at once; one that is cut before it answers is not.
        let mut look = |t, of: &[(&str, &str)]| {
            let tried: Vec<_> = of.iter().map(|(ip, how)| Tried { port: 80, remote: ip.parse().unwrap(), how: how.to_string(), n: 1, cgroup: 0 }).collect();
            ends.look(&tried.iter().collect::<Vec<_>>(), &check, t, &|ip, _| ip.to_string()).map(|w| (w.peers, w.outcome.unwrap()))
        };
        assert_eq!(look(200, &[("10.0.0.7", "reached"), ("10.0.0.7", "cut"), ("10.0.0.8", "timeout")]), None);
        assert_eq!(look(230, &[("10.0.0.7", "reached"), ("10.0.0.7", "cut"), ("10.0.0.8", "reached")]), Some(("10.0.0.7".into(), "cut".into())));
        assert_eq!(look(231, &[("10.0.0.7", "reached")]), None);
        for n in 0..1000u32 {
            look(300, &[(&std::net::Ipv4Addr::from(n + 1).to_string(), "refused")]);
        }
        assert!(ends.0.len() <= ENDS);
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
def cuts(c):
    c.recv(9)
    if time.time() % 1 < .5: c.setsockopt(1, 13, bytes([1,0,0,0,0,0,0,0]))
    c.close()
def resets(c): c.recv(9); c.sendall(b"ok\n"); time.sleep(.1); c.setsockopt(1, 13, bytes([1,0,0,0,0,0,0,0])); c.close()
def beats(n):
    def talk(c):
        for _ in range(n): c.sendall(b"beat"); time.sleep(.5)
        time.sleep(99)
    return talk
def pings(c): c.recv(9); c.sendall(b"ok\n"); time.sleep(1.3); c.sendall(b"p" * 17); time.sleep(99)
def takes(c):
    while c.recv(1 << 20): pass
more = [serve(p, t) for p, t in [(7014, answers), (7015, cuts), (7016, resets), (7017, beats(3)), (7018, beats(99)), (7019, answers), (7020, answers), (7021, takes), (7022, answers), (7023, answers), (7026, pings)]]
keep = [serve(7001, answers), serve(7002, answers), serve(7003, lambda c: time.sleep(99)), serve(7004, None, 2), serve(7005, answers), serve(7006, answers)]
closes = serve(7009, None); 
six = socket.create_server(("fd99::2:2", 7024), family=socket.AF_INET6); more.append(serve(7025, answers))
def quiet_six():
    while True: more.append(six.accept())
threading.Thread(target=quiet_six, daemon=True).start()
time.sleep(6); closes.close()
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
c = to(7023); ask(c, b"q\n", b"q\n"); time.sleep(.1); ask(c, b"hang\n")
ask(to(7002), b"q\n", b"large\n")
c = to(7003); c.setblocking(False)
try:
    while True: c.send(b"z" * 65536)
except BlockingIOError: pass
def sends_back(c): ask(c, b"q\n"); c.sendall(c.makefile("rb", 0).read(17))
threading.Thread(target=sends_back, args=(to(7026),), daemon=True).start()
for _ in range(3): to(7004)
def one_more():
    try: to(7004)
    except OSError: pass
threading.Thread(target=one_more, daemon=True).start()
ask(to(7006), b"q\n", b"slow\n")
def forever(what, every=.2):
    def loop():
        while True:
            try: what()
            except OSError: pass
            time.sleep(every)
    threading.Thread(target=loop, daemon=True).start()
def once(port, ip="10.99.2.2", say=b"q\n", own=None):
    s = socket.socket(); s.settimeout(1)
    if own: s.setsockopt(1, 2, 1); s.bind(("0.0.0.0", own))
    s.connect((ip, port)); s.sendall(say); s.recv(9); return s
turn = iter(range(10**9))
forever(lambda: once(7010))
forever(lambda: once(7011))
# With no time of its own: on a link without delay, the router's word comes inside connect(), and only the next try fails by it.
forever(lambda: socket.create_connection(("10.99.3.1", 7013)))
forever(lambda: once(7014, "10.99.2.%d" % (2 + next(turn) % 4)), .05)
forever(lambda: once(7015))
forever(lambda: (once(7016), time.sleep(.2)))
threading.Thread(target=lambda: socket.create_connection(("10.99.2.2", 7012)), daemon=True).start()
# IPv6, and an IPv6 socket to an IPv4 address, as Java makes them all.
for to_, port in (("fd99::2:2", 7024), ("::ffff:10.99.2.2", 7025)):
    v6 = socket.socket(socket.AF_INET6); v6.connect((to_, port)); v6.sendall(b"hang\n"); keep.append(v6)
for p in (7017, 7018, 7019, 7020): to(p)
large = to(7021); forever(lambda: large.sendall(b"z" * 100000), .5)
keep.append(once(7022, own=50000)); forever(lambda: once(7022, own=50000))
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
            ip -n {c} addr add fd99::1:2/112 dev e0 nodad; ip -n {r} addr add fd99::1:1/112 dev e1 nodad; ip -n {c} route add default via fd99::1:1
            ip -n {s} addr add fd99::2:2/112 dev e0 nodad; ip -n {r} addr add fd99::2:1/112 dev e2 nodad; ip -n {s} route add default via fd99::2:1
            ip netns exec {r} sysctl -qw net.ipv6.conf.all.forwarding=1
            for i in 3 4 5; do ip -n {s} addr add 10.99.2.$i/24 dev e0; done; ip -n {r} route add unreachable 10.99.3.0/24
            ip netns exec {r} sysctl -qw net.ipv4.ip_forward=1 net.ipv4.icmp_ratelimit=0
            ip netns exec {r} iptables -A FORWARD -p tcp --dport 7011:7012 -j DROP
            ip netns exec {r} iptables -A FORWARD -p tcp -d 10.99.2.5 --dport 7014 -j REJECT --reject-with tcp-reset
            ip netns exec {r} iptables -A FORWARD -s 10.99.2.2 -m length --length 1401:65535 -j DROP"));
        // The programs run where this test does.
        let me = std::fs::read_to_string("/proc/self/cgroup").unwrap();
        let unit = me.lines().find_map(|l| l.strip_prefix("0::")).unwrap().rsplit('/').next().unwrap().to_string();
        let to = |unit: &str, name: &str, at: &[&str], of| serde_json::json!({"unit": unit, "to": name, "at": at, "checks": checks(of)});
        let at = |port: u16, of| to(&unit, &port.to_string(), &[&format!("10.99.2.2:{port}")], of);
        let stuck = |hold: u64| serde_json::json!({"silent": hold, "lost": hold, "not-reading": hold, "failing": hold});
        let four = ["10.99.2.2:7014", "10.99.2.3:7014", "10.99.2.4:7014", "10.99.2.5:7014"];
        let client = order(serde_json::json!({"connections": [
            at(7001, stuck(3)), at(7002, stuck(3)), at(7003, stuck(3)), at(7005, stuck(3)), at(7006, stuck(1)), to("other.service", "other", &["10.99.2.2:7001"], stuck(3)),
            at(7010, stuck(3)), at(7011, stuck(3)), at(7012, serde_json::json!({"failing": 0})), to(&unit, "7013", &["10.99.3.1:7013"], stuck(3)),
            to(&unit, "one of 4", &four, serde_json::json!({"failing": {"hold_s": 4, "share": 0.1}})), to(&unit, "any of 4", &four, serde_json::json!({"failing": 4})),
            at(7015, stuck(3)), at(7016, stuck(3)), at(7017, serde_json::json!({"quiet": 3})), at(7018, serde_json::json!({"quiet": 3})),
            at(7019, serde_json::json!({"absent": {"hold_s": 3, "least": 2}})), at(7020, serde_json::json!({"absent": {"hold_s": 3, "least": 1}})),
            at(7021, stuck(3)), at(7022, stuck(3)), at(7023, stuck(3)),
            to(&unit, "7024", &["[fd99::2:2]:7024"], stuck(3)), at(7025, stuck(3)), at(7026, stuck(3))]}));
        let mut server = order(serde_json::json!({"listeners": ([7001, 7002, 7003, 7004, 7005, 7006, 7009, 7021, 7023, 7026].map(|p|
            serde_json::json!({"unit": "s", "at": format!("0.0.0.0:{p}"), "checks": checks(if p == 7004 { serde_json::json!({"full": 3}) } else {
                let hold = if p == 7006 { 1 } else { 3 };
                serde_json::json!({"closed": 3, "full": 3, "lost": 3, "not-reading": 3, "not-answering": hold})})})))}));
        server.listeners.push(serde_json::from_value(serde_json::json!({"unit": "s", "at": "[fd99::2:2]:7024",
            "checks": checks(serde_json::json!({"closed": 3, "not-answering": 3}))})).unwrap());
        let sockwatch = std::env::var("BEAT_TEST_SOCKWATCH").expect("BEAT_TEST_SOCKWATCH");
        // What one end says over 12 s, (name, state, who is at the other end, how attempts end), and what is wrong at the end of it.
        type Said = BTreeSet<(String, String, String, String)>;
        let look = |network: &str, order: &Order| -> std::thread::JoinHandle<(Said, BTreeSet<(String, String)>)> {
            let mut run = Command::new("ip").args(["netns", "exec", network, &sockwatch]).args(arguments(order)).stdout(Stdio::piped()).spawn().unwrap();
            let mut looker = Looker::new(order);
            std::thread::spawn(move || {
                let mut all = Said::new();
                for line in std::io::BufRead::lines(std::io::BufReader::new(run.stdout.take().unwrap())).take(12) {
                    for l in looker.look(&serde_json::from_str(&line.unwrap()).unwrap(), crate::unix_now() as u64) {
                        let l: serde_json::Value = serde_json::from_str(&l).unwrap();
                        let f = |k: &str| l[k].as_str().unwrap_or("").to_string();
                        if f("state") != FINE {
                            all.insert((f("name"), f("state"), f("peers"), f("outcome")));
                        }
                    }
                }
                let _ = (run.kill(), run.wait());
                let last = looker.watched.iter().flat_map(|w| w.said.iter().flatten().map(|s| (w.name.clone(), s.to_string()))).collect();
                (all, last)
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
            let ((mut client, mut at_last), (mut server, mut server_at_last)) = (client.join().unwrap(), server.join().unwrap());
            let expect = |of: &[(&str, &str, &str, &str)]| of.iter().map(|(a, b, c, d)| (a.to_string(), b.to_string(), c.to_string(), d.to_string())).collect::<Said>();
            let first = when == "before";
            let mut want = expect(&[
                ("7001", "silent", "10.99.2.2", ""),
                ("7023", "silent", "10.99.2.2", ""),
                ("7024", "silent", "fd99::2:2", ""),
                ("7025", "silent", "10.99.2.2", ""),
                ("7002", "silent", "10.99.2.2", ""), // the answer was lost, the request was not
                ("7003", "not-reading", "10.99.2.2", ""),
                ("7010", "failing", "10.99.2.2", "refused"),
                ("7011", "failing", "10.99.2.2", "timeout"),
                ("7013", "failing", "10.99.3.1", "unreachable"),
                ("one of 4", "failing", "10.99.2.5", "refused"),
                ("7015", "failing", "10.99.2.2", "cut"),
                ("7017", "quiet", "10.99.2.2", ""),
                ("7019", "absent", "", ""),
                ("7022", "failing", "10.99.2.2", "no port left"),
            ]);
            // Nothing of: 7026, where a ping was sent back; 7005, which is busy; another service's; any of the 4; one that is reset when idle; a heart that beats; a
            // long upload.
            let mut last: BTreeSet<_> = want.iter().map(|(name, state, ..)| (name.clone(), state.clone())).collect();
            if first {
                last.insert(("7012".into(), "failing".into())); // the program waits still
                want.extend(expect(&[("7012", "failing", "10.99.2.2", "timeout"), ("7006", "silent", "10.99.2.2", "")])); // one wait of 1.5 s
            } else {
                // 7012's second try was near the start of this look: seen or not. 7026's ping was before it, so there is only who sent
                // last, and no telling if both did in one tick of the kernel's clock.
                client.retain(|s| !["7012", "7026"].contains(&&s.0[..]));
                at_last.retain(|s| !["7012", "7026"].contains(&&s.0[..]));
            }
            assert_eq!((client, at_last), (want, last), "{when}");
            let mut want = expect(&[
                ("[fd99::2:2]:7024", "not-answering", "fd99::1:2", ""),
                ("0.0.0.0:7023", "not-answering", "10.99.1.2", ""),
                ("0.0.0.0:7002", "lost", "10.99.1.2", ""),
                ("0.0.0.0:7003", "not-answering", "10.99.1.2", ""), // it does not even read
                ("0.0.0.0:7004", "full", "", ""),
                ("0.0.0.0:7009", "closed", "", ""),
            ]);
            let mut last: BTreeSet<_> = want.iter().map(|(name, state, ..)| (name.clone(), state.clone())).collect();
            if first {
                want.extend(expect(&[("0.0.0.0:7006", "not-answering", "10.99.1.2", ""), ("0.0.0.0:7001", "not-answering", "10.99.1.2", "")]));
                last.insert(("0.0.0.0:7001".into(), "not-answering".into()));
            } else {
                // The request came in one tick of the kernel's clock with the answer before it: by its times it was answered.
                server.retain(|s| !["0.0.0.0:7001", "0.0.0.0:7026"].contains(&&s.0[..]));
                server_at_last.retain(|s| !["0.0.0.0:7001", "0.0.0.0:7026"].contains(&&s.0[..]));
            }
            assert_eq!((server, server_at_last), (want, last), "{when}");
        }
    }
}
