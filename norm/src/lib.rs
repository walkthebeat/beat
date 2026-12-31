//! norm learns what normal looks like for each counter and event the sensor is told to watch, and says when
//! something departs from it. It never says whether a departure matters: that is the agent's question.
//!
//! The caller feeds observations with their time ([`Norm::counter`], [`Norm::event`]) and closes each interval
//! ([`Norm::interval`]). norm answers with [`Signal`]s: where something changed, by how much, and how surprising
//! it was. It reads no clock and does no I/O, so the same code runs in the sensor and on simulated series.
//!
//! State is constant per counter once its model is chosen, and per event key: see `README.md`.

pub mod bounds;
mod hourly;
mod level;
mod order;
mod proportion;
mod seasonal;
mod sparse;
pub mod state;
pub mod template;

use std::collections::{HashMap, VecDeque};

pub use order::{address, Check, Checks, Departure, Connection, Engine, Listener, Measure, ModelSpec, Observation, Order, Hit, Point, Trigger, Watchpoint};

use hourly::Hourly;
use level::Level;
use seasonal::Seasonal;
use sparse::Sparse;

/// The knobs, with spike 16's values as defaults.
#[derive(Clone, Debug)]
pub struct Settings {
    /// Seconds between intervals: counters are sampled and event counts closed once per interval.
    pub interval_s: u64,
    /// Level model: a sample departs when it is more than `k` standard deviations from the mean.
    pub k: f64,
    /// Level model: the weight of each new sample in the moving mean and variance.
    pub alpha: f64,
    /// Samples a counter learns from before it may signal, and intervals at the start during which nothing is new.
    pub warmup: u32,
    /// A departure that lasts this long becomes the new normal (reported), unless the counter may not adopt.
    pub adopt_after_s: u64,
    /// Sparse-count model: a count departs when its chance under the learned rate is below 10^-sparse_score.
    pub sparse_score: f64,
    /// At the end of warm-up, a counter with at least this share of zero samples, all whole numbers, is sparse.
    pub sparse_share: f64,
    /// Sparse-count model: the rate is the mean of at most this many intervals (a week of minutes).
    pub horizon: u32,
    /// Event keys keep this many of their last timestamps.
    pub last_n: usize,
    /// Seasonal model (Brutlag 2000): smoothing of the level, the slope, and the seasonal coefficients and
    /// deviations, per sample.
    pub hw_alpha: f64,
    pub hw_beta: f64,
    pub hw_gamma: f64,
    /// Seasonal model: the band is the forecast plus or minus `hw_delta` seasonal deviations (RRDtool: 2).
    pub hw_delta: f64,
    /// Seasonal model: a departure is `hw_threshold` violations in the last `hw_window` samples (RRDtool: 7 of 9).
    pub hw_window: u32,
    pub hw_threshold: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            interval_s: 60,
            k: 4.0,
            alpha: 0.05,
            warmup: 20,
            adopt_after_s: 30 * 60,
            sparse_score: 4.0,
            sparse_share: 0.9,
            horizon: 7 * 24 * 60,
            last_n: 8,
            hw_alpha: 0.05,
            hw_beta: 0.0005,
            hw_gamma: 0.1,
            hw_delta: 2.0,
            hw_window: 9,
            hw_threshold: 7,
        }
    }
}

/// What the order says about one counter.
#[derive(Clone, Debug)]
pub struct CounterSpec {
    /// The smallest departure worth reporting, in the counter's own unit.
    pub floor: f64,
    /// Whether a lasting departure may become the new normal on the sensor. Without it, only an acknowledgement
    /// moves the baseline.
    pub adopt: bool,
    /// The counter's rhythm, when the order names one: it then uses the seasonal model.
    pub season: Option<Season>,
    /// The model the order fixes for the counter; None lets warm-up choose between level and sparse count.
    pub model: Option<Model>,
}

impl Default for CounterSpec {
    fn default() -> Self {
        CounterSpec { floor: 3.0, adopt: true, season: None, model: None }
    }
}

/// A rhythm: its period, and the width of the slots it is learned in (a day in 5-minute slots is 288 slots).
#[derive(Clone, Copy, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Season {
    pub period_s: u64,
    pub slot_s: u64,
}

/// The shape of the statistics norm keeps for a set of series: settings, a spec for named series, and the spec
/// of every other series. An order's watchpoint becomes one shape (order.rs).
#[derive(Clone, Debug, Default)]
pub struct Shape {
    pub settings: Settings,
    pub counters: HashMap<String, CounterSpec>,
    pub default: CounterSpec,
}

impl Shape {
    pub fn counter(mut self, name: &str, floor: f64, adopt: bool) -> Self {
        self.counters.insert(name.to_string(), CounterSpec { floor, adopt, ..CounterSpec::default() });
        self
    }

    pub fn seasonal(mut self, name: &str, floor: f64, season: Season) -> Self {
        let spec = CounterSpec { floor, season: Some(season), ..CounterSpec::default() };
        self.counters.insert(name.to_string(), spec);
        self
    }

    fn spec(&self, name: &str) -> CounterSpec {
        self.counters.get(name).cloned().unwrap_or_else(|| self.default.clone())
    }
}

/// The model describing a counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Model {
    /// A moving mean and variance.
    Level,
    /// The rate of a rare thing, judged as a Poisson count.
    Sparse,
    /// Holt-Winters with seasonal deviations and a failure window (Brutlag).
    Seasonal,
}

/// One change, for the centre.
#[derive(Clone, Debug, PartialEq)]
pub struct Signal {
    pub t: u64,
    /// A counter's name, an event key, or `rate <event key>` for an event's rate.
    pub what: String,
    pub change: Change,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Change {
    /// An event key never seen before.
    New,
    /// The counter departed upwards (or downwards) from what its model expected. `score` says how far, in the
    /// model's terms: standard deviations for level (at least `k` when it fires), -log10 of the chance for
    /// sparse count.
    Up { by: f64, baseline: f64, score: f64, model: Model },
    Down { by: f64, baseline: f64, score: f64, model: Model },
    /// The counter came back after a departure; `peak` is the largest departure from the baseline.
    Back { after_s: u64, peak: f64 },
    /// The departure lasted, and the model adopted it as normal; `by` is how far the baseline moved.
    NewNormal { by: f64 },
    /// The counter's model was chosen (or changed), and why.
    Model { model: Model, why: String },
}

/// The state of one counter: its model and a week of hourly means.
struct Counter {
    state: State,
    hourly: Hourly,
}

enum State {
    Warming(Warm),
    Level(Level),
    Sparse(Sparse),
    Seasonal(Seasonal),
}

/// Statistics over the warm-up samples, enough to choose and seed a model.
#[derive(Default)]
struct Warm {
    n: u32,
    mean: f64,
    m2: f64,
    zeros: u32,
    fractional: bool,
}

impl Counter {
    /// A counter that starts with the rest learns first. One born later (`late`) starts as a sparse count of
    /// something never seen: its first occurrence is itself a change (spike 16 missed exactly that).
    /// A counter the order gives a rhythm learns it for one period instead (its own phase I).
    fn new(late: bool, spec: &CounterSpec, s: &Settings) -> Self {
        let state = match spec.season {
            Some(season) => State::Seasonal(Seasonal::new(season)),
            None if late && spec.model != Some(Model::Level) => State::Sparse(Sparse::unseen(s)),
            None => State::Warming(Warm::default()),
        };
        Counter { state, hourly: Hourly::new() }
    }

    fn observe(&mut self, t: u64, x: f64, spec: &CounterSpec, s: &Settings) -> Option<Change> {
        self.hourly.add(t, x);
        match &mut self.state {
            State::Level(m) => m.observe(t, x, spec, s),
            State::Sparse(m) => m.observe(t, x, spec, s),
            State::Seasonal(m) => m.observe(t, x, spec, s),
            State::Warming(w) => {
                w.n += 1;
                let d = x - w.mean;
                w.mean += d / w.n as f64;
                w.m2 += d * (x - w.mean);
                w.zeros += (x == 0.0) as u32;
                w.fractional |= x.fract() != 0.0;
                if w.n < s.warmup {
                    return None;
                }
                let share = w.zeros as f64 / w.n as f64;
                let sparse = match spec.model {
                    Some(m) => m == Model::Sparse,
                    None => !w.fractional && share >= s.sparse_share,
                };
                let (state, model, why) = if sparse {
                    let why = format!("{} samples, {:.0}% zero", w.n, share * 100.0);
                    (State::Sparse(Sparse::from_warmup(w.n, w.mean, w.zeros < w.n)), Model::Sparse, why)
                } else {
                    let var = w.m2 / w.n as f64;
                    let why = format!("{} samples, mean {:.3}, sd {:.3}", w.n, w.mean, var.sqrt());
                    (State::Level(Level::new(w.mean, var)), Model::Level, why)
                };
                self.state = state;
                Some(Change::Model { model, why })
            }
        }
    }

    fn expect(&self, t: u64) -> Option<(f64, Option<u64>)> {
        match &self.state {
            State::Warming(_) => None,
            State::Level(m) => Some(m.expect()),
            State::Sparse(m) => Some(m.expect()),
            State::Seasonal(m) => m.expect(t),
        }
    }

    fn model(&self) -> Option<Model> {
        match self.state {
            State::Warming(_) => None,
            State::Level(_) => Some(Model::Level),
            State::Sparse(_) => Some(Model::Sparse),
            State::Seasonal(_) => Some(Model::Seasonal),
        }
    }
}

/// An event key: when it was first seen, its last timestamps, how often, and its rate as a counter.
struct Event {
    last: VecDeque<u64>,
    count: u64,
    pending: f64,
    rate: Counter,
}

/// What norm knows: one per sensor.
pub struct Norm {
    shape: Shape,
    start: Option<u64>,
    counters: HashMap<String, Counter>,
    events: HashMap<String, Event>,
}

impl Norm {
    pub fn new(shape: Shape) -> Self {
        Norm { shape, start: None, counters: HashMap::new(), events: HashMap::new() }
    }

    /// Sets when observation started, if it has not started yet: a series first seen long after this is born late
    /// (its first occurrence is a change), even if it is the first series this norm sees.
    pub fn begin(&mut self, t: u64) {
        self.start.get_or_insert(t);
    }

    /// Whether `t` is past norm's own warm-up: before it, everything is being learned and nothing is new.
    fn late(&mut self, t: u64) -> bool {
        let start = *self.start.get_or_insert(t);
        let s = &self.shape.settings;
        t.saturating_sub(start) >= s.warmup as u64 * s.interval_s
    }

    /// One sample of a counter, once per interval.
    pub fn counter(&mut self, t: u64, name: &str, x: f64) -> Option<Signal> {
        let late = self.late(t);
        let s = &self.shape.settings;
        let spec = self.shape.spec(name);
        if !self.counters.contains_key(name) {
            self.counters.insert(name.to_string(), Counter::new(late, &spec, s));
        }
        let c = self.counters.get_mut(name).expect("inserted above");
        c.observe(t, x, &spec, s).map(|change| Signal { t, what: name.to_string(), change })
    }

    /// One occurrence of an event. Its count in the interval goes to its rate counter when the interval closes.
    pub fn event(&mut self, t: u64, key: &str) -> Option<Signal> {
        let late = self.late(t);
        let s = &self.shape.settings;
        let new = !self.events.contains_key(key);
        if new {
            // The rate learns from the start: the key's first occurrence is reported as New, not as a rate change.
            let spec = self.shape.spec(&format!("rate {key}"));
            let rate = Counter::new(false, &spec, s);
            self.events.insert(key.to_string(), Event { last: VecDeque::with_capacity(s.last_n), count: 0, pending: 0.0, rate });
        }
        let e = self.events.get_mut(key).expect("inserted above");
        if e.last.len() == s.last_n {
            e.last.pop_front();
        }
        e.last.push_back(t);
        e.count += 1;
        e.pending += 1.0;
        (new && late).then(|| Signal { t, what: key.to_string(), change: Change::New })
    }

    /// Closes the interval ending at `t`: each event key's count goes through its rate counter.
    pub fn interval(&mut self, t: u64) -> Vec<Signal> {
        let s = &self.shape.settings;
        let mut out = Vec::new();
        for (key, e) in &mut self.events {
            let name = format!("rate {key}");
            let spec = self.shape.spec(&name);
            if let Some(change) = e.rate.observe(t, e.pending, &spec, s) {
                out.push(Signal { t, what: name, change });
            }
            e.pending = 0.0;
        }
        out.sort_by(|a, b| a.what.cmp(&b.what));
        out
    }

    /// The model a counter (or `rate <event key>`) uses now; None while it learns or if it is unknown.
    pub fn model(&self, name: &str) -> Option<Model> {
        match name.strip_prefix("rate ").and_then(|k| self.events.get(k)) {
            Some(e) => e.rate.model(),
            None => self.counters.get(name)?.model(),
        }
    }

    /// What a counter (or `rate <event key>`) expects at `t`, and since when it departs; None while it learns.
    pub fn expect(&self, name: &str, t: u64) -> Option<(f64, Option<u64>)> {
        match name.strip_prefix("rate ").and_then(|k| self.events.get(k)) {
            Some(e) => e.rate.expect(t),
            None => self.counters.get(name)?.expect(t),
        }
    }

    /// A counter's hourly means for the last week, oldest first: (the hour's start, the mean).
    pub fn history(&self, name: &str) -> Vec<(u64, f64)> {
        match name.strip_prefix("rate ").and_then(|k| self.events.get(k)) {
            Some(e) => e.rate.hourly.history(),
            None => self.counters.get(name).map(|c| c.hourly.history()).unwrap_or_default(),
        }
    }

    /// An event key's last timestamps, oldest first, and how many times it was seen.
    pub fn seen(&self, key: &str) -> Option<(Vec<u64>, u64)> {
        self.events.get(key).map(|e| (e.last.iter().copied().collect(), e.count))
    }
}
