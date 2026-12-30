//! The host's standing order: taken from the service, checked, kept, run, and its hits sent (docs/protocol.md,
//! "Standing orders"; docs/security.md, "What a watchpoint can do").
//!
//! A sensor holds one order. It is signed as a question is (seal.rs `check_member`), and lives for weeks, so what a
//! question's deadline does for a question is done here by three checks:
//!   version   when the order was issued, in unix seconds. Only a newer one replaces the one held, also across a restart
//!             (the order is kept in --order's file), so an old one sent again is refused. One from the future is too:
//!             no later order could replace it.
//!   expires   at most 30 days ahead (norm::bounds), and not after its owner's credential.
//!   standing  everything is checked again every RECHECK: an order ends when its owner is denied, or its root or
//!             collector key is removed from the host.
//! The service publishes an order to its host, and the bus keeps nothing: one published while the host was away is
//! published again when a heartbeat shows the host without it. A heartbeat goes out at once when anything here changes,
//! so whoever set an order sees which hosts run it, and which refused it and why.
//! An order without watchpoints ends the one before it: ending one takes a member's signature, as setting one does.
//!
//! The watcher runs as `beat-sensor watch` (watch_unit.rs), started again when it dies. It reads what anyone on the host
//! can write to a log, so what it says is read as hits of this order and nothing else before it is sealed.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD, Engine};
use futures::StreamExt;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::{oneshot, Notify};

use crate::{seal, unix_now, watch, watch_unit, wire, Config, Delivery};

/// How often the sensor checks the order it holds again (nothing is sent for it).
const RECHECK: Duration = Duration::from_secs(10);
/// First wait before a watcher that died is started again, doubled up to RESTART_MAX; from the start after it ran for
/// STEADY. Each start learns again, so one that keeps dying watches nothing: the heartbeat says so.
const RESTART_FIRST: Duration = Duration::from_secs(10);
const RESTART_MAX: Duration = Duration::from_secs(600);
const STEADY: Duration = Duration::from_secs(3600);
/// Hits waiting to be sent. Past it new ones are counted, not kept: in an outage the first say how it began.
const WAITING_MAX: usize = 1000;
/// Hits in one message: a hit is at most about 2 KB (four fields of 256 bytes), the bus's limit 1 MB.
const BATCH_MAX: usize = 100;

/// An order as it came: what its signatures cover, and what it says.
#[derive(Debug)]
pub struct Taken {
    headers: seal::Headers,
    payload: Vec<u8>,
    order: norm::Order,
    /// Beat-Key: what its hits are sealed to.
    key: String,
}

impl Taken {
    /// An order without watchpoints ends the one before it.
    fn ends(&self) -> bool {
        self.order.watchpoints.is_empty()
    }

    fn same(&self, other: &Taken) -> bool {
        self.payload == other.payload && self.key == other.key
    }
}

/// Whom this sensor obeys, and who it is.
struct Trust<'a> {
    name: &'a str,
    roots: &'a std::path::Path,
    collectors: &'a std::path::Path,
    deny: &'a seal::Deny,
}

fn trusting<T>(cfg: &Config, f: impl FnOnce(&Trust) -> T) -> T {
    f(&Trust { name: &cfg.name, roots: &cfg.roots, collectors: &cfg.collectors, deny: &cfg.deny.lock().unwrap() })
}

/// An order this sensor runs, at `now`; Err says why not.
fn check(trust: &Trust, headers: seal::Headers, payload: Vec<u8>, now: i64) -> Result<Taken, String> {
    let member = seal::check_member("order", "order", &headers, &payload, trust.roots, trust.collectors, trust.deny, now)?;
    let targets = seal::get(&headers, "Beat-Targets").ok_or("order without Beat-Targets")?;
    if !targets.split(',').any(|t| t.trim() == trust.name) {
        return Err(format!("order for {targets}, not for this host"));
    }
    let key = seal::get(&headers, "Beat-Key").ok_or("order without Beat-Key")?.to_string();
    let order: norm::Order = serde_json::from_slice(&payload).map_err(|e| format!("not an order: {e}"))?;
    if order.owner != member.name {
        return Err(format!("order of {:?}, signed by {:?}", order.owner, member.name));
    }
    if order.version > (now + seal::CRED_SKEW_S) as u64 {
        return Err(format!("order version {} is in the future: it is when the order was issued", order.version));
    }
    let taken = Taken { headers, payload, order, key };
    if !taken.ends() {
        norm::bounds::check(&taken.order, watch::SOURCES, &norm::bounds::Bounds::SENSOR, now as u64)?;
        if taken.order.expires as i64 > member.not_after {
            return Err("the order expires after its owner's credential does".into());
        }
    }
    Ok(taken)
}

/// Whether `new` may take the place of `held`: a newer version, or the same order again (countersigned anew).
fn replaces(new: &Taken, held: Option<&Taken>) -> Result<(), String> {
    match held {
        Some(h) if new.order.version < h.order.version => Err(format!(
            "order version {} is older than the one held, {} (a replay?)", new.order.version, h.order.version)),
        Some(h) if new.order.version == h.order.version && new.payload != h.payload =>
            Err(format!("order version {} is held already, and says something else", new.order.version)),
        _ => Ok(()),
    }
}

/// What the heartbeat says of the order.
#[derive(Default)]
struct State {
    held: Option<Arc<Taken>>,
    /// `starting`, `watching`, `failing` (it died and is to be started again), `ended` (its time is over, or a member
    /// ended it), `refused` (held, and no longer allowed); empty before the first order.
    phase: &'static str,
    /// Why it is not watching; when it is, what it goes without.
    why: Option<String>,
    restarts: u64,
    /// The last order not taken: its version, when it says one, and why.
    refused: Option<(Option<u64>, String)>,
}

pub struct Orders {
    /// The order as it was signed (--order); beside it, the plain one the watcher reads.
    file: PathBuf,
    /// `beat-sensor watch`'s other arguments.
    args: Vec<String>,
    systemd: PathBuf,
    state: Mutex<State>,
    waiting: Mutex<Waiting>,
    more: Notify,
    /// Something the heartbeat says has changed.
    pub changed: Notify,
}

impl Orders {
    /// With the order kept from before, so that the first heartbeat has it.
    pub fn new(file: PathBuf, args: Vec<String>, systemd: PathBuf) -> Self {
        let o = Orders { file, args, systemd, state: Default::default(), waiting: Default::default(), more: Notify::new(), changed: Notify::new() };
        match o.load() {
            Ok(Some(t)) => *o.state.lock().unwrap() = State { held: Some(Arc::new(t)), phase: "starting", ..State::default() },
            Ok(None) => {}
            Err(e) => eprintln!("--order {}: {e}", o.file.display()),
        }
        o
    }

    pub fn heartbeat(&self) -> Value {
        let s = self.state.lock().unwrap();
        let held = s.held.as_ref();
        json!({"version": held.map(|t| t.order.version), "owner": held.map(|t| t.order.owner.clone()),
               "state": s.phase, "why": s.why, "restarts": s.restarts,
               "refused": s.refused.as_ref().map(|(version, why)| json!({"version": version, "why": why})),
               "waiting": self.waiting.lock().unwrap().hits.len(),
               // A question may read what each series did this far back (`series-since` in the pack): clients know a
               // host has the history before asking.
               "series_s": crate::watch::SERIES_KEPT_S})
    }

    fn held(&self) -> Option<Arc<Taken>> {
        self.state.lock().unwrap().held.clone()
    }

    fn phase(&self, phase: &'static str, why: Option<String>) {
        let why = why.map(|w| w.chars().take(300).collect());
        let mut s = self.state.lock().unwrap();
        if (s.phase, &s.why) != (phase, &why) {
            (s.phase, s.why) = (phase, why);
            self.changed.notify_one();
        }
    }

    /// The order kept from before this sensor started, whether it still stands or not: its version counts either way.
    fn load(&self) -> Result<Option<Taken>, String> {
        let text = match std::fs::read(&self.file) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        let v: Value = serde_json::from_slice(&text).map_err(|e| e.to_string())?;
        let headers: seal::Headers = v["headers"].as_object().ok_or("no headers")?.iter()
            .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string()))).collect();
        let payload = STANDARD.decode(v["payload"].as_str().ok_or("no payload")?).map_err(|e| e.to_string())?;
        let order = serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
        let key = seal::get(&headers, "Beat-Key").ok_or("no Beat-Key")?.to_string();
        Ok(Some(Taken { headers, payload, order, key }))
    }

    /// Kept before it runs: an order that a restart would forget could be replaced by an older one.
    fn keep(&self, t: &Taken) -> std::io::Result<()> {
        let headers: serde_json::Map<String, Value> = t.headers.iter().map(|(k, v)| (k.clone(), v.clone().into())).collect();
        let signed = wire::canonical(&json!({"headers": headers, "payload": STANDARD.encode(&t.payload)}));
        let tmp = self.file.with_extension("tmp");
        std::fs::write(&tmp, signed)?;
        std::fs::rename(&tmp, &self.file)
    }

    /// The order as the watcher reads it, which checks it again (watch.rs).
    fn plain(&self) -> PathBuf {
        self.file.with_extension("watching.json")
    }

    /// Takes an order the service handed over, if it is one for this sensor and newer than the one held.
    fn take(&self, trust: &Trust, headers: seal::Headers, payload: Vec<u8>, now: i64) -> Result<(), String> {
        let new = check(trust, headers, payload, now)?;
        let held = self.held();
        replaces(&new, held.as_deref())?;
        if held.is_some_and(|h| h.payload == new.payload && h.headers.iter().all(|x| new.headers.contains(x))) {
            return Ok(()); // published again before our heartbeat said we have it
        }
        self.keep(&new).map_err(|e| format!("order version {}: not kept in {}: {e}", new.order.version, self.file.display()))?;
        match new.ends() {
            true => eprintln!("order {} of {} taken: it ends the one before it", new.order.version, new.order.owner),
            false => eprintln!("order {} of {} taken: {} watchpoints, until {}", new.order.version, new.order.owner,
                               new.order.watchpoints.len(), crate::iso_at(new.order.expires as i64)),
        }
        let mut s = self.state.lock().unwrap();
        (s.held, s.refused, s.restarts) = (Some(Arc::new(new)), None, 0);
        self.changed.notify_one();
        Ok(())
    }

    /// Says once that an order was refused, however often it is published.
    fn refuse(&self, payload: &[u8], why: String) {
        let version = serde_json::from_slice::<Value>(payload).ok().and_then(|o| o["version"].as_u64());
        let refused = Some((version, why.chars().take(300).collect()));
        let mut s = self.state.lock().unwrap();
        if s.refused != refused {
            eprintln!("refused an order: {why}");
            s.refused = refused;
            self.changed.notify_one();
        }
    }

    /// The order to run now, if any; else the state says why there is none.
    fn standing(&self, trust: &Trust, now: i64) -> Option<Arc<Taken>> {
        let held = self.held()?;
        if held.ends() {
            self.phase("ended", Some(format!("by {}", held.order.owner)));
        } else if held.order.expires as i64 <= now {
            self.phase("ended", Some("it has expired".into()));
        } else if let Err(why) = check(trust, held.headers.clone(), held.payload.clone(), now) {
            if self.state.lock().unwrap().phase != "refused" {
                eprintln!("order {} no longer stands: {why}", held.order.version);
            }
            self.phase("refused", Some(why));
        } else {
            return Some(held);
        }
        None
    }
}

/// Keeps the host's watcher what its order says, for as long as the sensor runs.
pub async fn follow(cfg: Arc<Config>, client: async_nats::Client, mut orders: async_nats::Subscriber) {
    let Some(o) = &cfg.orders else { return };
    watch_unit::stop(&o.systemd).await; // a sensor that was killed may have left them
    tokio::spawn(send(cfg.clone(), client.clone()));
    let mut recheck = tokio::time::interval(RECHECK);
    let mut running: Option<Running> = None;
    loop {
        let standing = trusting(&cfg, |t| o.standing(t, unix_now()));
        if !matches!((&running, &standing), (Some(r), Some(s)) if r.order.same(s)) {
            if let Some(r) = running.take() {
                r.stop().await;
            }
            running = standing.map(|s| Running::start(cfg.clone(), s));
        }
        tokio::select! {
            _ = recheck.tick() => {}
            Some(msg) = orders.next() => {
                let taken = seal::headers_of(&msg).and_then(|h| trusting(&cfg, |t| o.take(t, h, msg.payload.to_vec(), unix_now())));
                if let Err(why) = taken {
                    o.refuse(&msg.payload, why);
                }
            }
        }
    }
}

struct Running {
    order: Arc<Taken>,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Running {
    fn start(cfg: Arc<Config>, order: Arc<Taken>) -> Self {
        let (stop, stopped) = oneshot::channel();
        Running { task: tokio::spawn(keep_watching(cfg, order.clone(), stopped)), order, stop }
    }

    async fn stop(self) {
        let _ = self.stop.send(());
        let _ = self.task.await;
    }
}

/// Runs the watcher until the order's time is over or `stop`, and again when it dies.
async fn keep_watching(cfg: Arc<Config>, order: Arc<Taken>, mut stop: oneshot::Receiver<()>) {
    let o = cfg.orders.as_ref().expect("it follows orders");
    let mut wait = RESTART_FIRST;
    loop {
        o.phase("starting", None);
        let started = Instant::now();
        let why = match watch_once(o, &order, &mut stop).await {
            Ended::Stopped => return,
            Ended::Died(why) => why,
        };
        if order.order.expires as i64 <= unix_now() {
            return; // `standing` says so
        }
        if started.elapsed() >= STEADY {
            wait = RESTART_FIRST;
        }
        eprintln!("the watcher ended: {why}; starting it again in {} s", wait.as_secs());
        o.phase("failing", Some(why));
        o.state.lock().unwrap().restarts += 1;
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = &mut stop => return,
        }
        wait = (wait * 2).min(RESTART_MAX);
    }
}

enum Ended {
    Stopped,
    Died(String),
}

async fn watch_once(o: &Orders, order: &Taken, stop: &mut oneshot::Receiver<()>) -> Ended {
    let start = || -> std::io::Result<tokio::process::Child> {
        std::fs::write(o.plain(), &order.payload)?; // each time: it must be this order, whatever a crash left there
        tokio::process::Command::new(std::env::current_exe()?).arg("watch").arg("--order").arg(o.plain()).args(&o.args)
            .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()
    };
    let mut child = match start() {
        Ok(c) => c,
        Err(e) => return Ended::Died(format!("starting it: {e}")),
    };
    let mut hits = BufReader::new(child.stdout.take().expect("piped"));
    let mut said = BufReader::new(child.stderr.take().expect("piped")).lines();
    let (mut last, mut odd, mut without) = (String::new(), 0u64, None);
    let reading = async {
        let hits = async {
            while let Some(line) = watch::next_line(&mut hits).await {
                match hit_of(&line, order) {
                    Some(h) => o.hit(order, h),
                    None => odd += 1,
                }
            }
        };
        let said = async {
            while let Ok(Some(line)) = said.next_line().await {
                eprintln!("{line}");
                if let Some(w) = line.strip_prefix(watch_unit::WITHOUT) {
                    without = Some(without.map_or(w.to_string(), |before: String| format!("{before}; {w}")));
                }
                if line.starts_with(watch::STARTED) {
                    o.phase("watching", without.clone());
                }
                // `beat-sensor watch` ends by saying that its unit did. Why is in the line before, when there is one.
                let only_that = line.starts_with("Error: ") && line.contains(" ended: exit status");
                if !(only_that && !last.is_empty() && !last.starts_with(watch::STARTED)) {
                    last = line;
                }
            }
        };
        tokio::join!(hits, said);
    };
    let stopped = tokio::select! {
        _ = reading => false,
        _ = &mut *stop => true,
    };
    if stopped {
        // It stops its units on TERM (watch_unit.rs). What it says from here on is not read: the order is over.
        if let Some(pid) = child.id() {
            unsafe { libc::kill(pid as i32, libc::SIGTERM) };
        }
        if tokio::time::timeout(Duration::from_secs(15), child.wait()).await.is_err() {
            let _ = child.kill().await;
            watch_unit::stop(&o.systemd).await;
        }
        return Ended::Stopped;
    }
    let status = child.wait().await;
    if odd > 0 {
        eprintln!("the watcher said {odd} lines that are not hits of its order");
    }
    Ended::Died(match status {
        Ok(_) if !last.is_empty() => last.trim_start_matches("Error: ").to_string(),
        Ok(s) => s.to_string(),
        Err(e) => e.to_string(),
    })
}

/// A line of the watcher's as a hit of this order: of a watchpoint it has, and with only a hit's own fields.
fn hit_of(line: &str, order: &Taken) -> Option<Value> {
    let hit: norm::Hit = serde_json::from_str(line).ok()?;
    let ours = hit.order == order.order.version && order.order.watchpoints.iter().any(|w| w.id == hit.watchpoint);
    ours.then(|| serde_json::to_value(hit).ok()).flatten()
}

#[derive(Default)]
struct Waiting {
    hits: VecDeque<(Arc<Destination>, Value)>,
    lost: u64,
}

/// Whose hits: the order's version and the key they are sealed to.
#[derive(PartialEq)]
struct Destination {
    version: u64,
    key: String,
}

impl Waiting {
    fn push(&mut self, to: Arc<Destination>, hit: Value) {
        if self.hits.len() < WAITING_MAX {
            self.hits.push_back((to, hit));
        } else {
            self.lost += 1;
        }
    }

    /// The oldest, up to BATCH_MAX of one order, and how many were not kept since the last batch.
    fn batch(&mut self) -> Option<(Arc<Destination>, Vec<Value>, u64)> {
        let to = self.hits.front()?.0.clone();
        let n = self.hits.iter().take(BATCH_MAX).take_while(|(t, _)| *t == to).count();
        let hits = self.hits.drain(..n).map(|(_, h)| h).collect();
        Some((to, hits, std::mem::take(&mut self.lost)))
    }
}

impl Orders {
    fn hit(&self, order: &Taken, hit: Value) {
        let to = Arc::new(Destination { version: order.order.version, key: order.key.clone() });
        self.waiting.lock().unwrap().push(to, hit);
        self.more.notify_one();
    }
}

/// Sends what waits, sealed and signed, each batch until the service says it is stored. A batch keeps its name and its
/// bytes however often it is sent, so one stored twice is one.
async fn send(cfg: Arc<Config>, client: async_nats::Client) {
    let o = cfg.orders.as_ref().expect("it follows orders");
    let boot = crate::iso_now_ms();
    let mut n = 0u64;
    loop {
        let batch = o.waiting.lock().unwrap().batch();
        let Some((to, hits, lost)) = batch else {
            o.more.notified().await;
            tokio::time::sleep(Duration::from_secs(1)).await; // what comes with it
            continue;
        };
        n += 1;
        let (version, name, count) = (to.version.to_string(), format!("{boot}/{n}"), hits.len());
        let body = wire::canonical(&json!({"v": 1, "hits": hits, "lost": lost}));
        let body = match seal::seal(&to.key, "hits", &version, &cfg.name, &body) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("order {version}: cannot seal {count} hits: {e}");
                continue;
            }
        };
        let fields: seal::Headers = [("Beat-Order", version.as_str()), ("Beat-Batch", &name), ("Beat-Target", &cfg.name),
                                     ("Beat-Sensor", &cfg.version)]
            .iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let headers = crate::header_map(seal::sign(&cfg.key, "hits", fields, &body));
        loop {
            match crate::deliver(&cfg.connections, &client, wire::hits_subject(&cfg.name), headers.clone(), body.clone(),
                                 unix_now() + 60).await {
                Delivery::Stored => eprintln!("order {version}: {count} hits sent"),
                Delivery::Refused(why) => eprintln!("order {version}: {count} hits refused: {why}"),
                Delivery::GaveUp(_) => {
                    eprintln!("order {version}: {count} hits not taken yet; trying again in a minute");
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    continue;
                }
            }
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    /// A host that obeys one root and one collector key, and a member, as the vectors have them (tests/seal_vectors.json:
    /// the root's key countersigns too).
    struct Host {
        dir: PathBuf,
        root: SigningKey,
        member: SigningKey,
        vectors: Value,
        deny: seal::Deny,
    }

    const NOW: i64 = 1_800_000_010; // credential.now + 10

    fn key(v: &Value) -> SigningKey {
        SigningKey::from_bytes(&STANDARD.decode(v.as_str().unwrap()).unwrap().try_into().unwrap())
    }

    impl Host {
        fn new(test: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("beat-orders-{test}-{}", std::process::id()));
            let vectors: Value = serde_json::from_str(&std::fs::read_to_string(crate::test_vectors("seal_vectors.json")).unwrap()).unwrap();
            let (root, member) = (key(&vectors["seed"]), key(&vectors["credential"]["member_seed"]));
            for d in ["roots", "collectors", "state"] {
                std::fs::create_dir_all(dir.join(d)).unwrap();
            }
            let public = STANDARD.encode(root.verifying_key().as_bytes());
            std::fs::write(dir.join("roots/r1.pub"), &public).unwrap();
            std::fs::write(dir.join("collectors/c1.pub"), &public).unwrap();
            Host { dir, root, member, vectors, deny: Default::default() }
        }

        fn trust<T>(&self, f: impl FnOnce(&Trust) -> T) -> T {
            f(&Trust { name: "a", roots: &self.dir.join("roots"), collectors: &self.dir.join("collectors"), deny: &self.deny })
        }

        fn orders(&self) -> Orders {
            Orders::new(self.dir.join("state/order.json"), Vec::new(), "/usr/bin".into())
        }

        /// The vector's order with `change` made to it, signed by `member` and `collector`.
        fn signed_by(&self, member: &SigningKey, collector: &SigningKey, targets: &str, change: impl FnOnce(&mut Value)) -> (seal::Headers, Vec<u8>) {
            let o = &self.vectors["order"];
            let mut order: Value = serde_json::from_str(o["payload"].as_str().unwrap()).unwrap();
            change(&mut order);
            let payload = wire::canonical(&order);
            let h: seal::Headers = [("Beat-Cred", o["headers"]["Beat-Cred"].as_str().unwrap()), ("Beat-Key", o["headers"]["Beat-Key"].as_str().unwrap()),
                                    ("Beat-Targets", targets)].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            let mut h = seal::sign(member, "order", h, &payload);
            let counter = collector.sign(&seal::signed_bytes("order", &h, &payload));
            h.push((seal::COUNTERSIGNATURE.into(), STANDARD.encode(counter.to_bytes())));
            (h, payload)
        }

        fn signed(&self, change: impl FnOnce(&mut Value)) -> (seal::Headers, Vec<u8>) {
            self.signed_by(&self.member, &self.root, "a,b", change)
        }

        fn check(&self, (h, p): (seal::Headers, Vec<u8>), now: i64) -> Result<Taken, String> {
            self.trust(|t| check(t, h, p, now))
        }

        fn take(&self, o: &Orders, (h, p): (seal::Headers, Vec<u8>)) -> Result<(), String> {
            self.trust(|t| o.take(t, h, p, NOW))
        }
    }

    impl Drop for Host {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn pythons_order_is_taken() {
        let host = Host::new("python");
        let o = &host.vectors["order"];
        let h: seal::Headers = o["headers"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string())).collect();
        let payload = o["payload"].as_str().unwrap().as_bytes().to_vec();
        assert_eq!(host.check((h.clone(), payload.clone()), NOW).unwrap().order.watchpoints.len(), 2);
        // Anything changed on the way breaks it: what it says, and each header.
        let mut other = payload.clone();
        other.push(b' ');
        assert!(host.check((h.clone(), other), NOW).unwrap_err().contains("bad signature"));
        for (k, v) in [("Beat-Targets", "a,b,c"), ("Beat-Key", "AAAA")] {
            let changed = h.iter().map(|x| if x.0 == k { (k.to_string(), v.to_string()) } else { x.clone() }).collect();
            assert!(host.check((changed, payload.clone()), NOW).unwrap_err().contains("bad signature"), "{k}");
        }
    }

    #[test]
    fn what_is_refused() {
        let host = Host::new("refused");
        let stranger = SigningKey::from_bytes(&[9; 32]);
        let refused = |signed, why: &str| {
            let e = host.check(signed, NOW).unwrap_err();
            assert!(e.contains(why), "{e:?} does not say {why:?}");
        };
        refused(host.signed_by(&stranger, &host.root, "a", |_| ()), "bad signature");
        refused(host.signed_by(&host.member, &stranger, "a", |_| ()), "bad countersignature");
        refused(host.signed_by(&host.member, &host.root, "b", |_| ()), "not for this host");
        refused(host.signed(|o| o["owner"] = "bob".into()), "signed by \"alice\"");
        refused(host.signed(|o| o["version"] = (NOW + 3600).into()), "in the future");
        refused(host.signed(|o| o["version"] = u64::MAX.into()), "in the future");
        refused(host.signed(|o| o["expires"] = (NOW - 1).into()), "expired");
        refused(host.signed(|o| o["expires"] = (NOW + 31 * 86_400).into()), "at most 30");
        refused(host.signed(|o| o["expires"] = (NOW + 30 * 86_400).into()), "after its owner's credential");
        refused(host.signed(|o| o["command"] = "sh".into()), "not an order");
        refused(host.signed(|o| o["watchpoints"][0]["source"] = "files".into()), "no source");
        let (h, p) = host.signed(|_| ());
        refused((h.iter().filter(|(k, _)| k != "Beat-Cred").cloned().collect(), p), "without Beat-Cred");
        // A question is not an order, though the same two signed it.
        let (h, p) = host.signed(|_| ());
        let h: seal::Headers = h.into_iter().filter(|(k, _)| !["Beat-Signature", seal::COUNTERSIGNATURE].contains(&k.as_str())).collect();
        refused((seal::sign(&host.member, "ask", h, &p), p), "bad signature");
    }

    #[test]
    fn only_a_newer_order_replaces_the_one_held() {
        let host = Host::new("newer");
        let o = host.orders();
        let version = |v: i64| host.signed(move |o| o["version"] = v.into());
        host.take(&o, version(NOW - 5)).unwrap();
        assert!(host.take(&o, version(NOW - 6)).unwrap_err().contains("older"));
        host.take(&o, version(NOW - 5)).unwrap(); // the same again
        assert!(host.take(&o, host.signed(|o| { o["version"] = (NOW - 5).into(); o["logs"] = json!(["/var/log/a/b"]) }))
            .unwrap_err().contains("says something else"));
        host.take(&o, version(NOW - 4)).unwrap();
        // Across a restart too, and when a member has ended it.
        let again = host.orders();
        assert_eq!((&again.heartbeat()["version"], &again.heartbeat()["state"]), (&json!(NOW - 4), &json!("starting")));
        assert_eq!(again.heartbeat()["series_s"], 3600, "a client knows the host keeps what each series did");
        assert!(host.take(&again, version(NOW - 5)).unwrap_err().contains("older"));
        assert!(host.trust(|t| again.standing(t, NOW)).is_some());
        host.take(&again, host.signed(|o| { o["version"] = (NOW - 3).into(); o["watchpoints"] = json!([]) })).unwrap();
        assert!(host.trust(|t| again.standing(t, NOW)).is_none());
        assert_eq!(again.heartbeat()["state"], "ended");
        let why = host.take(&again, version(NOW - 4)).unwrap_err();
        again.refuse(&version(NOW - 4).1, why);
        assert_eq!(again.heartbeat()["refused"]["version"], NOW - 4);
        again.refuse(b"not JSON", "x".into());
        assert_eq!(again.heartbeat()["refused"], json!({"version": null, "why": "x"}));
    }

    #[test]
    fn an_order_ends_with_its_time_its_owner_and_its_keys() {
        let mut host = Host::new("ends");
        let o = host.orders();
        host.take(&o, host.signed(|_| ())).unwrap();
        let stands = |host: &Host, now| {
            let s = host.trust(|t| o.standing(t, now)).is_some();
            let h = o.heartbeat();
            (s, h["state"].as_str().unwrap().to_string(), h["why"].as_str().unwrap_or("").to_string())
        };
        assert!(stands(&host, NOW).0);
        assert_eq!(stands(&host, NOW + 86_400).1, "ended");
        let root = std::fs::read(host.dir.join("roots/r1.pub")).unwrap();
        std::fs::write(host.dir.join("roots/r1.pub"), STANDARD.encode(SigningKey::from_bytes(&[9; 32]).verifying_key().as_bytes())).unwrap();
        let (s, state, why) = stands(&host, NOW);
        assert!(!s && state == "refused" && why.contains("not signed by a root"), "{why}");
        std::fs::write(host.dir.join("roots/r1.pub"), root).unwrap();
        assert!(stands(&host, NOW).0);
        host.deny = seal::Deny { seq: 8, entries: vec![("alice".into(), NOW)] };
        let (s, state, why) = stands(&host, NOW);
        assert!(!s && state == "refused" && why.contains("deny list (8)"), "{why}");
    }

    /// The watcher reads what anyone can write: what it says is a hit of this order, or nothing.
    #[test]
    fn the_watcher_says_only_hits() {
        let host = Host::new("hits");
        let t = host.check(host.signed(|_| ()), NOW).unwrap();
        let version = t.order.version;
        let hit = |order: u64, watchpoint: &str| json!({"order": order, "watchpoint": watchpoint, "key": {"program": "/tmp/x"}, "t": 1,
                                                        "trigger": "new", "passwords": "hunter2"}).to_string();
        let h = hit_of(&hit(version, "programs"), &t).unwrap();
        assert_eq!((h["key"]["program"].as_str(), h.get("passwords")), (Some("/tmp/x"), None));
        for bad in [hit(version - 1, "programs"), hit(version, "another"), "root:x:0:0".into(), "{}".into()] {
            assert!(hit_of(&bad, &t).is_none(), "{bad}");
        }
    }

    #[test]
    fn waiting_hits_go_by_order_and_the_first_are_kept() {
        let mut w = Waiting::default();
        let to = |version| Arc::new(Destination { version, key: "k".into() });
        assert!(w.batch().is_none());
        for i in 0..WAITING_MAX + 7 {
            w.push(to(if i < 150 { 1 } else { 2 }), json!(i));
        }
        let sizes: Vec<(u64, usize, u64, Value)> = std::iter::from_fn(|| w.batch()).map(|(t, h, lost)| (t.version, h.len(), lost, h[0].clone())).collect();
        assert_eq!(sizes[..3], [(1, 100, 7, json!(0)), (1, 50, 0, json!(100)), (2, 100, 0, json!(150))]);
        assert_eq!(sizes.iter().map(|s| s.1).sum::<usize>(), WAITING_MAX);
    }
}
