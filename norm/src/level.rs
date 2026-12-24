//! The level model: a moving mean and variance (spike 16's, unchanged in behaviour). While a departure lasts, the
//! baseline holds still; the departure ends when the counter comes back, or becomes the new normal. One that crosses to
//! the other side of the baseline is another departure, and is reported: a log that doubled and then went silent.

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

    /// What it expects now, and since when a departure lasts.
    pub(crate) fn expect(&self) -> (f64, Option<u64>) {
        (self.mean, self.dev.as_ref().map(|d| d.since))
    }

    pub(crate) fn observe(&mut self, t: u64, x: f64, spec: &CounterSpec, s: &Settings) -> Option<Change> {
        let d = x - self.mean;
        // The spread, never below what the floor implies: a flat counter's sd of 0 must not make every wobble news.
        let spread = self.var.sqrt().max(spec.floor / s.k);
        let mut out = None;
        if self.dev.as_ref().is_some_and(|dev| (dev.peak - self.mean) * d < 0.0) && d.abs() > s.k * spread {
            self.dev = None;
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A lab run, 2026-12-13: a job that logged 2 lines a minute, a release that made it 4, and then the job hung. The
    /// order did not adopt new normals, so the release was still a departure when the silence came.
    #[test]
    fn silence_after_a_rise_is_reported() {
        for adopt in [false, true] {
            let (spec, s) = (CounterSpec { floor: 1.5, adopt, ..CounterSpec::default() }, Settings { k: 3.0, ..Settings::default() });
            let mut m = Level::new(2.0, 0.0);
            let mut fired = Vec::new();
            for i in 0..40u64 {
                let x = if i < 10 { 2.0 } else if i < 25 { 4.0 } else { 0.0 };
                if let Some(c) = m.observe(i * 60, x, &spec, &s) {
                    fired.push((i, c));
                }
            }
            assert!(matches!(fired[..], [(10, Change::Up { .. }), (25, Change::Down { .. })]), "adopt {adopt}: {fired:?}");
        }
    }
}
