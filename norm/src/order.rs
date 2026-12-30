//! Standing orders: the sensor's instructions as data, and the engine that runs one over observations.
//!
//! An order is a list of watchpoints. Each is the same pipeline, every stage from a closed list:
//! source → key → measure → model → trigger → hit. Collection (the source) is the sensor's; the engine gets
//! observations already tagged with their source's name. A hit says "something happened that I am not sure
//! of": where, when, by how much. Whether it matters is decided by dispatch, never here.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::proportion::Proportion;
use crate::state::{Lasting, Rule};
use crate::{Change, CounterSpec, Model, Norm, Season, Shape};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Order {
    pub version: u64,
    /// Whose order it is, and when it stops being in force (seconds since the epoch). A sensor refuses an order
    /// without them (bounds.rs); a replay does not care.
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub expires: u64,
    /// Log files to follow, beside the journal: absolute paths. Their lines are observations of the source `log`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub logs: Vec<String>,
    /// Files and directories to watch for changes: absolute paths. Each change is an observation of the source `file`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
    /// Ports that should be listened on. Whether each one is, is the state of the source `listener`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listeners: Vec<Listener>,
    /// What services connect to. How their connections fare is the state of the source `connection`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connections: Vec<Connection>,
    #[serde(default)]
    pub settings: OrderSettings,
    pub watchpoints: Vec<Watchpoint>,
}

impl Order {
    fn rule<'a>(&self, wp: &'a Watchpoint, key: &BTreeMap<String, String>) -> Rule<'a> {
        Rule { wanted: &wp.trigger.state, hold: self.hold_s(&wp.source, key), settle: self.settings.interval_s }
    }

    /// How long the state of one key must last before it is a hit: what the order says for it.
    fn hold_s(&self, source: &str, key: &BTreeMap<String, String>) -> u64 {
        let is = |field: &str, value: &str| key.get(field).is_some_and(|v| v == value);
        match source {
            "listener" => self.listeners.iter().find(|l| is("unit", &l.unit) && is("at", &l.at)).map_or(0, |l| l.hold_s),
            "connection" => self.connections.iter().find(|c| is("unit", &c.unit) && is("to", &c.to)).map_or(0, |c| c.hold_s),
            _ => 0,
        }
    }
}

/// A TCP port that a service should be listening on.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listener {
    pub unit: String,
    /// `ADDRESS:PORT` as the service is configured, `0.0.0.0:PORT` or `[::]:PORT` for every address of the host, or
    /// `*:PORT` where any address will do.
    pub at: String,
    /// How long it must be closed before that is a hit: longer than an ordinary restart. There is no default, because
    /// only who knows the service can say, and `why` says what they took it from.
    pub hold_s: u64,
    pub why: String,
}

/// Something that a service connects to.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Connection {
    /// The service that connects, or `kernel` for the kernel's own connections, such as NFS.
    pub unit: String,
    /// The other end as the service's configuration names it, such as `db-2:5432`. A hit says it as it is here.
    pub to: String,
    /// What that is on the network: `ADDRESS:PORT`, or `*:PORT` where the addresses change.
    pub at: Vec<String>,
    /// How long one connection may be stuck before that is a hit: longer than the slowest ordinary answer. As for a
    /// listener, there is no default, and `why` says what it was taken from.
    pub hold_s: u64,
    pub why: String,
}

/// `ADDRESS:PORT`, `[ADDRESS]:PORT` or `*:PORT`: the address (None for any) and the port.
pub fn address(at: &str) -> Option<(Option<IpAddr>, u16)> {
    let (addr, port) = match at.strip_prefix("*:") {
        Some(port) => (None, port.parse().ok()?),
        None => at.parse::<std::net::SocketAddr>().map(|a| (Some(a.ip()), a.port())).ok()?,
    };
    (port != 0).then_some((addr, port))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OrderSettings {
    /// Seconds per interval: counts, values and ratios are closed once an interval.
    pub interval_s: u64,
    /// Nothing is new, and no model departs, before this long after the first observation.
    pub learn_s: u64,
    /// Keys per watchpoint; more share the key `*other*`, sent once.
    pub max_keys: usize,
}

impl Default for OrderSettings {
    fn default() -> Self {
        OrderSettings { interval_s: 60, learn_s: 20 * 60, max_keys: 1000 }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Watchpoint {
    pub id: String,
    /// The name of a source in the order; the sensor tags each observation with it.
    pub source: String,
    /// The source's fields that split observations into series.
    #[serde(default)]
    pub key: Vec<String>,
    pub measure: Measure,
    #[serde(default)]
    pub model: ModelSpec,
    pub trigger: Trigger,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Measure {
    /// Occurrences per interval, per key; zero when there were none.
    Count,
    /// The mean of the interval's values.
    Value,
    /// The share of the interval's observations whose fields match all of these.
    Ratio(BTreeMap<String, String>),
    /// Whether the key was seen before.
    FirstSeen,
    /// Every observation.
    Each,
    /// What the key's `state` is, and for how long. An observation says the state it has from then on.
    State,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelSpec {
    /// Learn, then level or sparse count.
    #[default]
    Auto,
    Level,
    Sparse,
    Seasonal(Season),
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trigger {
    /// With `first_seen`: report a key the first time, after the learning period.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub new: bool,
    /// With `each`: report every observation, grouped per key per interval.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub always: bool,
    /// The model's departures: up, down, back, new normal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub departure: Option<Departure>,
    /// Fixed bounds: the crossing and the return are reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub above: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub below: Option<f64>,
    /// With `state`: the states that are a hit once one has lasted as long as the order says for that key (`hold_s`). The
    /// return from it is reported too, and only then: a shorter one says nothing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub state: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Departure {
    #[serde(default = "default_k")]
    pub k: f64,
    #[serde(default)]
    pub floor: f64,
    #[serde(default = "default_true")]
    pub adopt: bool,
}

fn default_k() -> f64 {
    4.0
}

fn default_true() -> bool {
    true
}

/// One observation from the sensor's collection.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Observation {
    pub t: u64,
    pub source: String,
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
    #[serde(default)]
    pub value: Option<f64>,
    /// How many occurrences this observation stands for (a recording may carry counts); 1 by default.
    #[serde(default)]
    pub count: Option<f64>,
    /// For a state that one of many connections is in: since when the oldest of them is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<u64>,
    /// Caused by the sensor itself: dropped before any watchpoint.
    #[serde(default)]
    pub own: bool,
}

/// What leaves the host: where, when, which trigger, by how much. Never a value read from a file.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Hit {
    pub order: u64,
    pub watchpoint: String,
    pub key: BTreeMap<String, String>,
    pub t: u64,
    /// `new`, `always`, `departure`, `above`, `below`, `state`, `overflow` (more keys than the order allows), or `quota` (more
    /// hits than the sensor sends: `reached`, then `back` with how many were held).
    pub trigger: String,
    /// For departure: `up`, `down`, `back`, `new_normal`; for above and below: `crossed`, `back`;
    /// for a state: its name, `back`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<String>,
    /// How far from normal, in the measure's unit. For a state: how many seconds it has lasted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<Model>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub who: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
    /// For a state of connections: the addresses at the other end, the first few, and `count` how many connections.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peers: Option<String>,
}

/// One series' value in the interval just closed, and what its model expected (None while it learns), with the
/// time its departure began if one lasts. Kept on the host for the last hours, so that a question can say what a
/// series did since a hit (the watcher's series files).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Point {
    pub watchpoint: String,
    pub key: BTreeMap<String, String>,
    pub x: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<u64>,
}

/// Runs an order over observations.
pub struct Engine {
    order: Order,
    start: Option<u64>,
    wires: Vec<Wire>,
    points: Vec<Point>,
}

struct Wire {
    /// The series layer, for watchpoints with a model.
    norm: Option<Norm>,
    /// Ratios: a p-chart per key, with the watchpoint's shape.
    ratios: Option<(Shape, HashMap<String, Proportion>)>,
    keys: HashMap<String, Key>,
    seen: HashSet<String>,
    overflowed: bool,
}

#[derive(Default)]
struct Key {
    fields: BTreeMap<String, String>,
    count: f64,
    sum: f64,
    n: f64,
    matched: f64,
    who: Option<String>,
    above: bool,
    below: bool,
    /// For a state: its story, and for one of connections, who is at the other end and how many there are.
    state: Lasting,
    peers: Option<String>,
    stuck: Option<u64>,
}

const OTHER: &str = "*other*";

impl Engine {
    pub fn new(order: Order) -> Self {
        let wires = order.watchpoints.iter().map(|wp| Wire::new(wp, &order.settings)).collect();
        Engine { order, start: None, wires, points: Vec::new() }
    }

    pub fn order(&self) -> &Order {
        &self.order
    }

    /// The series' values of the interval `interval` last closed.
    pub fn points(&self) -> &[Point] {
        &self.points
    }

    /// One observation; `new` hits come at once, the rest when the interval closes.
    pub fn observe(&mut self, obs: &Observation) -> Vec<Hit> {
        if obs.own {
            return Vec::new();
        }
        let start = *self.start.get_or_insert(obs.t);
        let learning = obs.t.saturating_sub(start) < self.order.settings.learn_s;
        let mut out = self.due(obs.t); // before a state ends, whether it had lasted long enough
        for (wp, wire) in self.order.watchpoints.iter().zip(&mut self.wires) {
            if wp.source != obs.source {
                continue;
            }
            let mut fields: BTreeMap<String, String> = wp
                .key
                .iter()
                .map(|f| (f.clone(), obs.fields.get(f).cloned().unwrap_or_else(|| "-".into())))
                .collect();
            let mut name = fields.values().cloned().collect::<Vec<_>>().join("\u{1f}");
            let known = wire.keys.contains_key(&name) || wire.seen.contains(&name);
            if !known && wire.keys.len() + wire.seen.len() >= self.order.settings.max_keys {
                if !wire.overflowed {
                    wire.overflowed = true;
                    out.push(hit(&self.order, wp, BTreeMap::new(), obs.t, "overflow"));
                }
                (name, fields) = (OTHER.into(), BTreeMap::from([("*".into(), OTHER.into())]));
            }
            let who = obs.fields.get("who").cloned();
            let n = obs.count.unwrap_or(1.0);
            match &wp.measure {
                Measure::FirstSeen => {
                    if wire.seen.insert(name) && !learning && wp.trigger.new {
                        let mut r = hit(&self.order, wp, fields, obs.t, "new");
                        r.who = who;
                        out.push(r);
                    }
                }
                measure => {
                    let k = wire.keys.entry(name).or_insert_with(|| Key { fields, ..Key::default() });
                    match measure {
                        Measure::Count | Measure::Each => k.count += n,
                        Measure::Value => {
                            k.sum += obs.value.unwrap_or(0.0);
                            k.n += 1.0;
                        }
                        Measure::Ratio(m) => {
                            k.n += n;
                            if m.iter().all(|(f, v)| obs.fields.get(f) == Some(v)) {
                                k.matched += n;
                            }
                        }
                        Measure::State => {
                            k.state.saw(obs.fields.get("state").map_or("-", |s| s), obs.t, obs.since);
                            k.peers = obs.fields.get("peers").cloned();
                            k.stuck = obs.count.map(|n| n as u64);
                        }
                        Measure::FirstSeen => unreachable!(),
                    }
                    if who.is_some() {
                        k.who = who;
                    }
                }
            }
        }
        out.extend(self.due(obs.t));
        out
    }

    /// When there is next something to say about a state, if nothing is seen before: `due` says it.
    pub fn due_at(&self) -> Option<u64> {
        self.order.watchpoints.iter().zip(&self.wires).filter(|(wp, _)| wp.measure == Measure::State)
            .flat_map(|(wp, wire)| wire.keys.values().filter_map(|k| k.state.next(self.order.rule(wp, &k.fields))))
            .min()
    }

    /// What there is to say about states at `t`: those that have lasted long enough, and those that are over.
    pub fn due(&mut self, t: u64) -> Vec<Hit> {
        let mut out = Vec::new();
        for (wp, wire) in self.order.watchpoints.iter().zip(&mut self.wires).filter(|(wp, _)| wp.measure == Measure::State) {
            for k in wire.keys.values_mut() {
                for (change, by) in k.state.step(t, self.order.rule(wp, &k.fields)) {
                    let back = change == "back";
                    out.push(Hit {
                        change: Some(change), by: Some(by as f64), peers: k.peers.clone().filter(|_| !back),
                        count: k.stuck.filter(|_| !back), ..hit(&self.order, wp, k.fields.clone(), t, "state")
                    });
                }
            }
        }
        out.sort_by(|a, b| (&a.watchpoint, &a.key).cmp(&(&b.watchpoint, &b.key)));
        out
    }

    /// Closes the interval ending at `t`: each key's measure goes through its model and triggers.
    pub fn interval(&mut self, t: u64) -> Vec<Hit> {
        let mut out = Vec::new();
        self.points.clear();
        for (wp, wire) in self.order.watchpoints.iter().zip(&mut self.wires) {
            if let (Some(norm), Some(start)) = (&mut wire.norm, self.start) {
                norm.begin(start);
            }
            let mut names: Vec<&String> = wire.keys.keys().collect();
            names.sort();
            let names: Vec<String> = names.into_iter().cloned().collect();
            for name in names {
                let k = wire.keys.get_mut(&name).expect("listed above");
                let (matched, total) = (k.matched, k.n);
                let x = match &wp.measure {
                    Measure::Count => Some(k.count),
                    Measure::Value | Measure::Ratio(_) if k.n == 0.0 => None,
                    Measure::Value => Some(k.sum / k.n),
                    Measure::Ratio(_) => Some(k.matched / k.n),
                    Measure::Each => {
                        if k.count > 0.0 && wp.trigger.always {
                            let mut r = hit(&self.order, wp, k.fields.clone(), t, "always");
                            (r.count, r.who) = (Some(k.count as u64), k.who.take());
                            out.push(r);
                        }
                        None
                    }
                    Measure::FirstSeen | Measure::State => None,
                };
                (k.count, k.sum, k.n, k.matched) = (0.0, 0.0, 0.0, 0.0);
                let Some(x) = x else { continue };
                let sig = match (&mut wire.norm, &mut wire.ratios) {
                    (_, Some((shape, ratios))) => {
                        let p = ratios.entry(name.clone()).or_insert_with(Proportion::new);
                        let change = p.observe(t, matched, total, &shape.default, &shape.settings);
                        change.map(|change| crate::Signal { t, what: name.clone(), change })
                    }
                    (Some(norm), None) => norm.counter(t, &name, x),
                    (None, None) => None,
                };
                let expect = match (&wire.norm, &wire.ratios) {
                    (_, Some((shape, ratios))) => ratios.get(&name).map(|p| p.expect(&shape.settings)),
                    (Some(norm), None) => norm.expect(&name, t),
                    (None, None) => None,
                };
                self.points.push(Point {
                    watchpoint: wp.id.clone(), key: k.fields.clone(), x: round(x),
                    expected: expect.map(|e| round(e.0)), since: expect.and_then(|e| e.1),
                });
                {
                    let sig = sig.filter(|_| wp.trigger.departure.is_some());
                    if let Some(sig) = sig {
                        let (change, by, score, model) = match sig.change {
                            Change::Up { by, score, model, .. } => ("up", by, Some(score), Some(model)),
                            Change::Down { by, score, model, .. } => ("down", by, Some(score), Some(model)),
                            Change::Back { peak, .. } => ("back", peak, None, None),
                            Change::NewNormal { by } => ("new_normal", by, None, None),
                            Change::New | Change::Model { .. } => continue,
                        };
                        let mut r = hit(&self.order, wp, k.fields.clone(), t, "departure");
                        (r.change, r.by, r.score, r.model) = (Some(change.into()), Some(round(by)), score.map(round), model);
                        r.who = k.who.clone();
                        out.push(r);
                    }
                }
                for (bound, limit, state, crossed) in [
                    ("above", wp.trigger.above, &mut k.above, x > wp.trigger.above.unwrap_or(f64::INFINITY)),
                    ("below", wp.trigger.below, &mut k.below, x < wp.trigger.below.unwrap_or(f64::NEG_INFINITY)),
                ] {
                    let Some(limit) = limit else { continue };
                    if crossed != *state {
                        *state = crossed;
                        let mut r = hit(&self.order, wp, k.fields.clone(), t, bound);
                        r.change = Some(if crossed { "crossed" } else { "back" }.into());
                        r.by = Some(round(x - limit));
                        out.push(r);
                    }
                }
                k.who = None;
            }
        }
        out
    }
}

impl Wire {
    fn new(wp: &Watchpoint, settings: &OrderSettings) -> Self {
        let modelled = matches!(wp.measure, Measure::Count | Measure::Value | Measure::Ratio(_))
            && (wp.trigger.departure.is_some() || wp.model != ModelSpec::Auto);
        let shape = modelled.then(|| {
            let dep = wp.trigger.departure.clone().unwrap_or(Departure { k: default_k(), floor: 0.0, adopt: true });
            let mut shape = Shape::default();
            shape.settings.k = dep.k;
            shape.settings.interval_s = settings.interval_s;
            shape.settings.warmup = (settings.learn_s / settings.interval_s).max(1) as u32;
            let (model, season) = match &wp.model {
                ModelSpec::Auto => (None, None),
                ModelSpec::Level => (Some(Model::Level), None),
                ModelSpec::Sparse => (Some(Model::Sparse), None),
                ModelSpec::Seasonal(s) => (None, Some(*s)),
            };
            shape.default = CounterSpec { floor: dep.floor, adopt: dep.adopt, season, model };
            shape
        });
        let (norm, ratios) = match (shape, &wp.measure) {
            (Some(shape), Measure::Ratio(_)) => (None, Some((shape, HashMap::new()))),
            (shape, _) => (shape.map(Norm::new), None),
        };
        Wire { norm, ratios, keys: HashMap::new(), seen: HashSet::new(), overflowed: false }
    }
}

fn hit(order: &Order, wp: &Watchpoint, key: BTreeMap<String, String>, t: u64, trigger: &str) -> Hit {
    Hit {
        order: order.version,
        watchpoint: wp.id.clone(),
        key,
        t,
        trigger: trigger.into(),
        change: None,
        by: None,
        score: None,
        model: None,
        who: None,
        count: None,
        peers: None,
    }
}

fn round(x: f64) -> f64 {
    (x * 1000.0).round() / 1000.0
}
