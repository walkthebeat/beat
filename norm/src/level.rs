//! The level model: a moving mean and variance (spike 16's, unchanged in behaviour). While a departure lasts, the
//! baseline holds still; the departure ends when the counter comes back, or becomes the new normal.

use crate::{Change, CounterSpec, Model, Settings};

pub(crate) struct Level {
    mean: f64,
    var: f64,
    dev: Option<Dev>,
}

/// A departure in progress.
struct Dev {
    since: u64,
    peak: f64,
    sum: f64,
    n: u32,
}

impl Level {
    pub(crate) fn new(mean: f64, var: f64) -> Self {
        Level { mean, var, dev: None }
    }

    pub(crate) fn observe(&mut self, t: u64, x: f64, spec: &CounterSpec, s: &Settings) -> Option<Change> {
        let d = x - self.mean;
        // The spread, never below what the floor implies: a flat counter's sd of 0 must not make every wobble news.
        let spread = self.var.sqrt().max(spec.floor / s.k);
        let mut out = None;
        if let Some(dev) = &mut self.dev {
            if d.abs() > (dev.peak - self.mean).abs() {
                dev.peak = x;
            }
            dev.sum += x;
            dev.n += 1;
            if d.abs() <= s.k / 2.0 * spread {
                out = Some(Change::Back { after_s: t - dev.since, peak: dev.peak - self.mean });
                self.dev = None;
            } else if spec.adopt && t - dev.since >= s.adopt_after_s {
                let m = dev.sum / dev.n as f64;
                let change = Change::NewNormal { by: m - self.mean };
                self.mean = m;
                self.dev = None;
                return Some(change);
            } else {
                return None;
            }
        } else if d.abs() > s.k * spread {
            self.dev = Some(Dev { since: t, peak: x, sum: x, n: 1 });
            let (by, baseline, score, model) = (d, self.mean, d.abs() / spread, Model::Level);
            return Some(if d > 0.0 {
                Change::Up { by, baseline, score, model }
            } else {
                Change::Down { by, baseline, score, model }
            });
        }
        self.mean += s.alpha * d;
        self.var = (1.0 - s.alpha) * (self.var + s.alpha * d * d);
        out
    }
}
