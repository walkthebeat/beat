//! Tripwire orders: the sensor's instructions as data, and the engine that runs one over observations.
//!
//! An order is a list of tripwires. Each is the same pipeline, every stage from a closed list:
//! source → key → measure → model → trigger → report. Collection (the source) is the sensor's; the engine gets
//! observations already tagged with their source's name. A report says "something happened that I am not sure
//! of": where, when, by how much. Whether it matters is decided in the centre, never here.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::proportion::Proportion;
use crate::{Change, CounterSpec, Model, Norm, Season, Shape};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Order {
    pub version: u64,
    #[serde(default)]
    pub settings: OrderSettings,
    pub tripwires: Vec<Tripwire>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct OrderSettings {
    /// Seconds per interval: counts, values and ratios are closed once an interval.
    pub interval_s: u64,
    /// Nothing is new, and no model departs, before this long after the first observation.
    pub learn_s: u64,
    /// Keys per tripwire; more share the key `*other*`, reported once.
    pub max_keys: usize,
}

impl Default for OrderSettings {
    fn default() -> Self {
        OrderSettings { interval_s: 60, learn_s: 20 * 60, max_keys: 1000 }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Tripwire {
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
}

#[derive(Clone, Debug, Serialize, Deserialize)]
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
    /// Caused by the sensor itself: dropped before any tripwire.
    #[serde(default)]
    pub own: bool,
}

/// What leaves the host: where, when, which trigger, by how much. Never a value read from a file.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub order: u64,
    pub tripwire: String,
    pub key: BTreeMap<String, String>,
    pub t: u64,
    /// `new`, `always`, `departure`, `above`, `below`, or `overflow` (more keys than the order allows).
    pub trigger: String,
    /// For departure: `up`, `down`, `back`, `new_normal`; for above and below: `crossed`, `back`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<String>,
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
}

/// Runs an order over observations.
pub struct Engine {
    order: Order,
    start: Option<u64>,
    wires: Vec<Wire>,
}

struct Wire {
    /// The series layer, for tripwires with a model.
    norm: Option<Norm>,
    /// Ratios: a p-chart per key, with the tripwire's shape.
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
}

const OTHER: &str = "*other*";

impl Engine {
    pub fn new(order: Order) -> Self {
        let wires = order.tripwires.iter().map(|tw| Wire::new(tw, &order.settings)).collect();
        Engine { order, start: None, wires }
    }

    pub fn order(&self) -> &Order {
        &self.order
    }

    /// One observation; `new` reports come at once, the rest when the interval closes.
    pub fn observe(&mut self, obs: &Observation) -> Vec<Report> {
        if obs.own {
            return Vec::new();
        }
        let start = *self.start.get_or_insert(obs.t);
        let learning = obs.t.saturating_sub(start) < self.order.settings.learn_s;
        let mut out = Vec::new();
        for (tw, wire) in self.order.tripwires.iter().zip(&mut self.wires) {
            if tw.source != obs.source {
                continue;
            }
            let mut fields: BTreeMap<String, String> = tw
                .key
                .iter()
                .map(|f| (f.clone(), obs.fields.get(f).cloned().unwrap_or_else(|| "-".into())))
                .collect();
            let mut name = fields.values().cloned().collect::<Vec<_>>().join("\u{1f}");
            let known = wire.keys.contains_key(&name) || wire.seen.contains(&name);
            if !known && wire.keys.len() + wire.seen.len() >= self.order.settings.max_keys {
                if !wire.overflowed {
                    wire.overflowed = true;
                    out.push(report(&self.order, tw, BTreeMap::new(), obs.t, "overflow"));
                }
                (name, fields) = (OTHER.into(), BTreeMap::from([("*".into(), OTHER.into())]));
            }
            let who = obs.fields.get("who").cloned();
            let n = obs.count.unwrap_or(1.0);
            match &tw.measure {
                Measure::FirstSeen => {
                    if wire.seen.insert(name) && !learning && tw.trigger.new {
                        let mut r = report(&self.order, tw, fields, obs.t, "new");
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
                        Measure::FirstSeen => unreachable!(),
                    }
                    if who.is_some() {
                        k.who = who;
                    }
                }
            }
        }
        out
    }

    /// Closes the interval ending at `t`: each key's measure goes through its model and triggers.
    pub fn interval(&mut self, t: u64) -> Vec<Report> {
        let mut out = Vec::new();
        for (tw, wire) in self.order.tripwires.iter().zip(&mut self.wires) {
            if let (Some(norm), Some(start)) = (&mut wire.norm, self.start) {
                norm.begin(start);
            }
            let mut names: Vec<&String> = wire.keys.keys().collect();
            names.sort();
            let names: Vec<String> = names.into_iter().cloned().collect();
            for name in names {
                let k = wire.keys.get_mut(&name).expect("listed above");
                let (matched, total) = (k.matched, k.n);
                let x = match &tw.measure {
                    Measure::Count => Some(k.count),
                    Measure::Value | Measure::Ratio(_) if k.n == 0.0 => None,
                    Measure::Value => Some(k.sum / k.n),
                    Measure::Ratio(_) => Some(k.matched / k.n),
                    Measure::Each => {
                        if k.count > 0.0 && tw.trigger.always {
                            let mut r = report(&self.order, tw, k.fields.clone(), t, "always");
                            (r.count, r.who) = (Some(k.count as u64), k.who.take());
                            out.push(r);
                        }
                        None
                    }
                    Measure::FirstSeen => None,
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
                {
                    let sig = sig.filter(|_| tw.trigger.departure.is_some());
                    if let Some(sig) = sig {
                        let (change, by, score, model) = match sig.change {
                            Change::Up { by, score, model, .. } => ("up", by, Some(score), Some(model)),
                            Change::Down { by, score, model, .. } => ("down", by, Some(score), Some(model)),
                            Change::Back { peak, .. } => ("back", peak, None, None),
                            Change::NewNormal { by } => ("new_normal", by, None, None),
                            Change::New | Change::Model { .. } => continue,
                        };
                        let mut r = report(&self.order, tw, k.fields.clone(), t, "departure");
                        (r.change, r.by, r.score, r.model) = (Some(change.into()), Some(round(by)), score.map(round), model);
                        r.who = k.who.clone();
                        out.push(r);
                    }
                }
                for (bound, limit, state, crossed) in [
                    ("above", tw.trigger.above, &mut k.above, x > tw.trigger.above.unwrap_or(f64::INFINITY)),
                    ("below", tw.trigger.below, &mut k.below, x < tw.trigger.below.unwrap_or(f64::NEG_INFINITY)),
                ] {
                    let Some(limit) = limit else { continue };
                    if crossed != *state {
                        *state = crossed;
                        let mut r = report(&self.order, tw, k.fields.clone(), t, bound);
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
    fn new(tw: &Tripwire, settings: &OrderSettings) -> Self {
        let modelled = matches!(tw.measure, Measure::Count | Measure::Value | Measure::Ratio(_))
            && (tw.trigger.departure.is_some() || tw.model != ModelSpec::Auto);
        let shape = modelled.then(|| {
            let dep = tw.trigger.departure.clone().unwrap_or(Departure { k: default_k(), floor: 0.0, adopt: true });
            let mut shape = Shape::default();
            shape.settings.k = dep.k;
            shape.settings.interval_s = settings.interval_s;
            shape.settings.warmup = (settings.learn_s / settings.interval_s).max(1) as u32;
            let (model, season) = match &tw.model {
                ModelSpec::Auto => (None, None),
                ModelSpec::Level => (Some(Model::Level), None),
                ModelSpec::Sparse => (Some(Model::Sparse), None),
                ModelSpec::Seasonal(s) => (None, Some(*s)),
            };
            shape.default = CounterSpec { floor: dep.floor, adopt: dep.adopt, season, model };
            shape
        });
        let (norm, ratios) = match (shape, &tw.measure) {
            (Some(shape), Measure::Ratio(_)) => (None, Some((shape, HashMap::new()))),
            (shape, _) => (shape.map(Norm::new), None),
        };
        Wire { norm, ratios, keys: HashMap::new(), seen: HashSet::new(), overflowed: false }
    }
}

fn report(order: &Order, tw: &Tripwire, key: BTreeMap<String, String>, t: u64, trigger: &str) -> Report {
    Report {
        order: order.version,
        tripwire: tw.id.clone(),
        key,
        t,
        trigger: trigger.into(),
        change: None,
        by: None,
        score: None,
        model: None,
        who: None,
        count: None,
    }
}

fn round(x: f64) -> f64 {
    (x * 1000.0).round() / 1000.0
}
