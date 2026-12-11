//! Simulated series, each with what should fire written first, and a scorer. Shared by tests/series.rs and
//! examples/score.rs. A week of minutes runs in milliseconds.

#![allow(dead_code)]

use norm::{Change, Model, Norm, Shape, Season, Signal};

/// Monday 2026-12-07 00:00 UTC: series start at midnight, so "day 2, 10:00" is easy to read.
pub const START: u64 = 1_796_601_600;
pub const MIN: u64 = 60;
pub const HOUR: u64 = 3600;
pub const DAY: u64 = 86_400;
pub const WEEK: usize = 7 * 24 * 60;

/// A small deterministic generator (splitmix64): series are the same on every run.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed)
    }
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    pub fn uniform(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
    pub fn normal(&mut self, mean: f64, sd: f64) -> f64 {
        let (u, v) = (self.uniform().max(1e-300), self.uniform());
        mean + sd * (-2.0 * u.ln()).sqrt() * (2.0 * std::f64::consts::PI * v).cos()
    }
    pub fn poisson(&mut self, rate: f64) -> f64 {
        if rate > 30.0 {
            return self.normal(rate, rate.sqrt()).round().max(0.0);
        }
        let (limit, mut p, mut k) = ((-rate).exp(), 1.0, 0.0);
        loop {
            p *= self.uniform();
            if p <= limit {
                return k;
            }
            k += 1.0;
        }
    }
}

/// What the caller tells norm in one minute.
pub enum Feed {
    Counter(&'static str, f64),
    Event(String),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    New,
    Up,
    Down,
    Back,
    NewNormal,
}

/// A signal that should fire: on `what`, of this kind, between `from` and `to` (inclusive).
#[derive(Clone, Debug)]
pub struct Expect {
    pub what: String,
    pub kind: Kind,
    pub from: u64,
    pub to: u64,
}

pub fn expect(what: &str, kind: Kind, at: u64, within: u64) -> Expect {
    Expect { what: what.to_string(), kind, from: at, to: at + within }
}

pub struct Series {
    pub name: &'static str,
    /// What it shows, in one line.
    pub about: &'static str,
    pub order: Shape,
    pub minutes: Vec<Vec<Feed>>,
    pub expect: Vec<Expect>,
    /// The model each named counter should end on.
    pub models: Vec<(&'static str, Model)>,
}

pub struct Score {
    pub signals: Vec<Signal>,
    pub hits: usize,
    pub missed: Vec<Expect>,
    /// Departures nobody expected, and what followed them (their Back or NewNormal).
    pub false_: Vec<Signal>,
    /// Counters on the wrong model: (name, expected, actual).
    pub wrong_models: Vec<(&'static str, Model, Option<Model>)>,
}

fn kind(c: &Change) -> Option<Kind> {
    Some(match c {
        Change::New => Kind::New,
        Change::Up { .. } => Kind::Up,
        Change::Down { .. } => Kind::Down,
        Change::Back { .. } => Kind::Back,
        Change::NewNormal { .. } => Kind::NewNormal,
        Change::Model { .. } => return None,
    })
}

pub fn run(series: &Series) -> Score {
    let mut norm = Norm::new(series.order.clone());
    let mut signals = Vec::new();
    for (i, minute) in series.minutes.iter().enumerate() {
        let t = START + i as u64 * MIN;
        for feed in minute {
            signals.extend(match feed {
                Feed::Counter(name, x) => norm.counter(t, name, *x),
                Feed::Event(key) => norm.event(t, key),
            });
        }
        signals.extend(norm.interval(t));
    }
    let mut used = vec![false; signals.len()];
    let mut missed = Vec::new();
    for e in &series.expect {
        let found = signals.iter().enumerate().position(|(i, s)| {
            !used[i] && s.what == e.what && kind(&s.change) == Some(e.kind) && (e.from..=e.to).contains(&s.t)
        });
        match found {
            Some(i) => used[i] = true,
            None => missed.push(e.clone()),
        }
    }
    // A Back or NewNormal follows a departure: it is false only if that departure was.
    let mut false_ = Vec::new();
    let mut last_departure_expected = std::collections::HashMap::new();
    for (i, s) in signals.iter().enumerate() {
        match kind(&s.change) {
            None => {}
            Some(Kind::Back | Kind::NewNormal) if !used[i] => {
                if !last_departure_expected.get(&s.what).copied().unwrap_or(false) {
                    false_.push(s.clone());
                }
            }
            Some(k) => {
                if matches!(k, Kind::Up | Kind::Down) {
                    last_departure_expected.insert(s.what.clone(), used[i]);
                }
                if !used[i] {
                    false_.push(s.clone());
                }
            }
        }
    }
    let wrong_models = series
        .models
        .iter()
        .filter_map(|&(name, want)| {
            let got = norm.model(name);
            (got != Some(want)).then_some((name, want, got))
        })
        .collect();
    let hits = series.expect.len() - missed.len();
    Score { signals, hits, missed, false_, wrong_models }
}

/// The time of `day` (0 = the first), `h`:`m`.
pub fn at(day: u64, h: u64, m: u64) -> u64 {
    START + day * DAY + h * HOUR + m * MIN
}

fn counter_series(minutes: usize, mut f: impl FnMut(u64) -> Vec<Feed>) -> Vec<Vec<Feed>> {
    (0..minutes).map(|i| f(START + i as u64 * MIN)).collect()
}

// --- The series ---------------------------------------------------------------------------------------------

/// A healthy counter with noise for a week: nothing should fire.
pub fn flat() -> Series {
    let mut rng = Rng::new(1);
    Series {
        name: "flat",
        about: "a week of noise around a steady level",
        order: Shape::default().counter("cpu busy %", 15.0, true),
        minutes: counter_series(WEEK, |_| vec![Feed::Counter("cpu busy %", rng.normal(30.0, 3.0).max(0.0))]),
        expect: vec![],
        models: vec![("cpu busy %", Model::Level)],
    }
}

/// A short dip that comes back, then a lasting step that becomes the new normal.
pub fn step() -> Series {
    let mut rng = Rng::new(2);
    let (dip, dip_end, step) = (at(1, 10, 0), at(1, 10, 20), at(3, 14, 0));
    let name = "memory available %";
    Series {
        name: "step",
        about: "a 20-minute dip, then a lasting step down",
        order: Shape::default().counter(name, 10.0, true),
        minutes: counter_series(WEEK, |t| {
            let shift = if (dip..dip_end).contains(&t) { -25.0 } else if t >= step { -15.0 } else { 0.0 };
            vec![Feed::Counter(name, rng.normal(70.0 + shift, 1.0))]
        }),
        expect: vec![
            expect(name, Kind::Down, dip, 2 * MIN),
            expect(name, Kind::Back, dip_end, 2 * MIN),
            expect(name, Kind::Down, step, 2 * MIN),
            expect(name, Kind::NewNormal, step + 30 * MIN, 2 * MIN),
        ],
        models: vec![(name, Model::Level)],
    }
}

/// A unit that never exited exits once.
pub fn first() -> Series {
    let when = at(3, 9, 17);
    let name = "exit orders-api.service";
    Series {
        name: "first",
        about: "a counter that was always zero counts one",
        order: Shape::default(),
        minutes: counter_series(WEEK, |t| vec![Feed::Counter(name, (t == when) as u8 as f64)]),
        expect: vec![expect(name, Kind::Up, when, 0), expect(name, Kind::Back, when + MIN, 0)],
        models: vec![(name, Model::Sparse)],
    }
}

/// A rare thing (about twice a day) that bursts once.
pub fn burst() -> Series {
    let mut rng = Rng::new(4);
    let when = at(4, 3, 0);
    let name = "oom kills";
    Series {
        name: "burst",
        about: "a rare count (twice a day) bursts to 5 in one minute",
        order: Shape::default(),
        minutes: counter_series(WEEK, |t| {
            let x = if t == when { 5.0 } else if t == START + 3 * MIN { 1.0 } else { rng.poisson(1.0 / 720.0) };
            vec![Feed::Counter(name, x)]
        }),
        expect: vec![expect(name, Kind::Up, when, 0)],
        models: vec![(name, Model::Sparse)],
    }
}

/// A unit that never exited starts restarting every minute, and keeps on.
pub fn restart_loop() -> Series {
    let from = at(2, 12, 0);
    let name = "exit worker.service";
    Series {
        name: "restart-loop",
        about: "a zero counter goes to 1 a minute and stays there",
        order: Shape::default(),
        minutes: counter_series(WEEK, |t| vec![Feed::Counter(name, (t >= from) as u8 as f64)]),
        expect: vec![expect(name, Kind::Up, from, 0), expect(name, Kind::NewNormal, from + 30 * MIN, 2 * MIN)],
        models: vec![(name, Model::Sparse)],
    }
}

/// An hourly job runs all week; a login nobody made before happens once.
pub fn new_event() -> Series {
    let when = at(2, 15, 42);
    Series {
        name: "new-event",
        about: "an hourly job all week, and one login never seen before",
        order: Shape::default(),
        minutes: counter_series(WEEK, |t| {
            let mut feed = Vec::new();
            if (t - START) % HOUR == 0 {
                feed.push(Feed::Event("exec /usr/sbin/logrotate".into()));
            }
            if t == when {
                feed.push(Feed::Event("login sam".into()));
            }
            feed
        }),
        expect: vec![expect("login sam", Kind::New, when, 0)],
        models: vec![],
    }
}

/// Traffic with a smooth daily rhythm (quiet nights, busy days, quieter weekends), and a burst at 03:00 on day 5.
/// The level model's memory is about 20 minutes, so it follows a slow rhythm; the price is that it also follows
/// slow faults (the trend model's job).
pub fn daily() -> Series {
    let mut rng = Rng::new(7);
    let spike = at(5, 3, 0);
    let name = "orders-api.log INFO";
    Series {
        name: "daily",
        about: "a smooth daily rhythm, and an off-hours burst",
        order: Shape::default().counter(name, 20.0, true),
        minutes: counter_series(WEEK, |t| {
            let hour = ((t - START) % DAY) as f64 / HOUR as f64;
            let weekend = (t - START) / DAY >= 5;
            let day = (-(hour - 14.0).powi(2) / 18.0).exp(); // a peak at 14:00
            let mut rate = 20.0 + 180.0 * day * if weekend { 0.5 } else { 1.0 };
            if (spike..spike + 15 * MIN).contains(&t) {
                rate *= 3.0;
            }
            vec![Feed::Counter(name, rng.poisson(rate))]
        }),
        expect: vec![expect(name, Kind::Up, spike, 2 * MIN)],
        models: vec![],
    }
}

/// A nightly job: disk I/O jumps for 20 minutes at 02:00 every night. Each night is the same, so nothing should
/// fire; the level model fires every night (expected to fail: the case the seasonal model has to beat).
pub fn nightly() -> Series {
    let mut rng = Rng::new(8);
    let name = "io pressure %";
    Series {
        name: "nightly",
        about: "a 20-minute job at 02:00 every night (level is expected to fail)",
        order: Shape::default().counter(name, 10.0, true),
        minutes: counter_series(WEEK, |t| {
            let minute = (t - START) % DAY / MIN;
            let job = (120..140).contains(&minute);
            vec![Feed::Counter(name, rng.normal(if job { 40.0 } else { 2.0 }, 1.0).max(0.0))]
        }),
        expect: vec![],
        models: vec![],
    }
}

/// The nightly job again, with the counter on the seasonal model (a day in 5-minute slots). Day 0 is its phase I.
/// On day 4 the job does not run; on day 5 an off-hours burst of 20 points lasts 15 minutes at 04:00.
pub fn nightly_seasonal() -> Series {
    let mut rng = Rng::new(8);
    let name = "io pressure %";
    let (missing, burst) = (at(4, 2, 0), at(5, 4, 0));
    Series {
        name: "nightly-hw",
        about: "the nightly job on Holt-Winters: one night missing, one off-hours burst",
        order: Shape::default().seasonal(name, 10.0, Season { period_s: DAY, slot_s: 5 * MIN }),
        minutes: counter_series(WEEK, |t| {
            let minute = (t - START) % DAY / MIN;
            let job = (120..140).contains(&minute) && !(missing..missing + 20 * MIN).contains(&t);
            let extra = if (burst..burst + 15 * MIN).contains(&t) { 20.0 } else { 0.0 };
            vec![Feed::Counter(name, rng.normal(if job { 40.0 } else { 2.0 } + extra, 1.0).max(0.0))]
        }),
        // Seven violations in nine samples: the alarm comes 6 minutes after the change at the earliest.
        expect: vec![
            expect(name, Kind::Down, missing + 6 * MIN, 4 * MIN),
            expect(name, Kind::Up, burst + 6 * MIN, 4 * MIN),
        ],
        models: vec![(name, Model::Seasonal)],
    }
}

pub fn all() -> Vec<Series> {
    vec![flat(), step(), first(), burst(), restart_loop(), new_event(), daily(), nightly(), nightly_seasonal()]
}
