//! norm learns what normal looks like for each counter and event the sensor is told to watch, and says when
//! something departs from it. It never says whether a departure matters: that is the agent's question.
//!
//! The caller feeds observations with their time ([`Norm::counter`], [`Norm::event`]) and closes each interval
//! ([`Norm::interval`]). norm answers with [`Signal`]s: where something changed, by how much, and how surprising
//! it was. It reads no clock and does no I/O, so the same code runs in the sensor and on simulated series.
//!
//! State is constant per counter once its model is chosen, and per event key: see `README.md`.

mod hourly;
mod level;
mod sparse;

use std::collections::{HashMap, VecDeque};

use hourly::Hourly;
use level::Level;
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
    /// The floor of counters the order does not name: departures smaller than this are not reported.
    pub floor: f64,
    /// Event keys keep this many of their last timestamps.
    pub last_n: usize,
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
            floor: 3.0,
            last_n: 8,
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
}

/// The shape norm is told to keep: settings, and what it knows about named counters. Counters and event keys it
/// is not told about get the defaults.
#[derive(Clone, Debug, Default)]
pub struct Order {
    pub settings: Settings,
    pub counters: HashMap<String, CounterSpec>,
}

impl Order {
    pub fn counter(mut self, name: &str, floor: f64, adopt: bool) -> Self {
        self.counters.insert(name.to_string(), CounterSpec { floor, adopt });
        self
    }

    fn spec(&self, name: &str) -> CounterSpec {
        self.counters.get(name).cloned().unwrap_or(CounterSpec { floor: self.settings.floor, adopt: true })
    }
}

/// The model describing a counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Model {
    /// A moving mean and variance.
    Level,
    /// The rate of a rare thing, judged as a Poisson count.
    Sparse,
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
    fn new(late: bool, s: &Settings) -> Self {
        let state = if late { State::Sparse(Sparse::unseen(s)) } else { State::Warming(Warm::default()) };
        Counter { state, hourly: Hourly::new() }
    }

    fn observe(&mut self, t: u64, x: f64, spec: &CounterSpec, s: &Settings) -> Option<Change> {
        self.hourly.add(t, x);
        match &mut self.state {
            State::Level(m) => m.observe(t, x, spec, s),
            State::Sparse(m) => m.observe(t, x, spec, s),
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
                let (state, model, why) = if !w.fractional && share >= s.sparse_share {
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

    fn model(&self) -> Option<Model> {
        match self.state {
            State::Warming(_) => None,
            State::Level(_) => Some(Model::Level),
            State::Sparse(_) => Some(Model::Sparse),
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
    order: Order,
    start: Option<u64>,
    counters: HashMap<String, Counter>,
    events: HashMap<String, Event>,
}

impl Norm {
    pub fn new(order: Order) -> Self {
        Norm { order, start: None, counters: HashMap::new(), events: HashMap::new() }
    }

    /// Whether `t` is past norm's own warm-up: before it, everything is being learned and nothing is new.
    fn late(&mut self, t: u64) -> bool {
        let start = *self.start.get_or_insert(t);
        let s = &self.order.settings;
        t.saturating_sub(start) >= s.warmup as u64 * s.interval_s
    }

    /// One sample of a counter, once per interval.
    pub fn counter(&mut self, t: u64, name: &str, x: f64) -> Option<Signal> {
        let late = self.late(t);
        let s = &self.order.settings;
        let spec = self.order.spec(name);
        let c = self.counters.entry(name.to_string()).or_insert_with(|| Counter::new(late, s));
        c.observe(t, x, &spec, s).map(|change| Signal { t, what: name.to_string(), change })
    }

    /// One occurrence of an event. Its count in the interval goes to its rate counter when the interval closes.
    pub fn event(&mut self, t: u64, key: &str) -> Option<Signal> {
        let late = self.late(t);
        let s = &self.order.settings;
        let mut new = false;
        let e = self.events.entry(key.to_string()).or_insert_with(|| {
            new = true;
            // The rate learns from the start: the key's first occurrence is reported as New, not as a rate change.
            Event { last: VecDeque::with_capacity(s.last_n), count: 0, pending: 0.0, rate: Counter::new(false, s) }
        });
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
        let s = &self.order.settings;
        let mut out = Vec::new();
        for (key, e) in &mut self.events {
            let name = format!("rate {key}");
            let spec = self.order.spec(&name);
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
