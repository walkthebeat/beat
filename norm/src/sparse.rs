//! The sparse-count model: the rate of a rare thing (restarts, OOM kills, failed logins), with each interval's
//! count judged as a Poisson draw at the learned rate. It catches the first occurrence and bursts, which the level
//! model cannot: a counter that is almost always zero has no useful mean and variance. After the first occurrence, the
//! counter's floor holds here too: however rare, a count within it is not worth reporting.

use crate::{Change, CounterSpec, Model, Settings};

pub(crate) struct Sparse {
    /// Expected count per interval: the mean over the last `n` intervals (at most the horizon).
    rate: f64,
    n: u32,
    /// Whether the counter was ever above zero: its first occurrence is always a change, also within the floor.
    seen: bool,
    dev: Option<Dev>,
}

struct Dev {
    since: u64,
    peak: f64,
    sum: f64,
    n: u32,
}

impl Sparse {
    /// From warm-up: `n` samples with this mean. A counter that was always zero gets half an occurrence over the
    /// warm-up as its rate, so the rate is never exactly zero.
    pub(crate) fn from_warmup(n: u32, mean: f64, seen: bool) -> Self {
        let rate = if mean > 0.0 { mean } else { 0.5 / n as f64 };
        Sparse { rate, n, seen, dev: None }
    }

    /// What it expects now, and since when a departure lasts.
    pub(crate) fn expect(&self) -> (f64, Option<u64>) {
        (self.rate, self.dev.as_ref().map(|d| d.since))
    }

    /// A counter that appeared after warm-up: nothing seen yet.
    pub(crate) fn unseen(s: &Settings) -> Self {
        Sparse::from_warmup(s.warmup, 0.0, false)
    }

    pub(crate) fn observe(&mut self, t: u64, x: f64, spec: &CounterSpec, s: &Settings) -> Option<Change> {
        let x = x.max(0.0).round();
        let score = surprise(x, self.rate);
        let mut out = None;
        if let Some(dev) = &mut self.dev {
            dev.peak = dev.peak.max(x);
            dev.sum += x;
            dev.n += 1;
            if score < s.sparse_score / 2.0 {
                out = Some(Change::Back { after_s: t - dev.since, peak: dev.peak - self.rate });
                self.dev = None;
            } else if spec.adopt && t - dev.since >= s.adopt_after_s {
                let rate = dev.sum / dev.n as f64;
                let change = Change::NewNormal { by: rate - self.rate };
                (self.rate, self.n) = (rate, dev.n);
                self.dev = None;
                return Some(change);
            } else {
                return None;
            }
        } else if (score >= s.sparse_score && x - self.rate > spec.floor) || (x >= 1.0 && !self.seen) {
            self.seen = true;
            self.dev = Some(Dev { since: t, peak: x, sum: x, n: 1 });
            return Some(Change::Up { by: x - self.rate, baseline: self.rate, score, model: Model::Sparse });
        }
        self.seen |= x >= 1.0;
        self.n = (self.n + 1).min(s.horizon);
        self.rate += (x - self.rate) / self.n as f64;
        out
    }
}

/// How surprising a count of `x` is at `rate`: -log10 of the chance of `x` or more.
pub(crate) fn surprise(x: f64, rate: f64) -> f64 {
    if x < 1.0 {
        return 0.0;
    }
    let l = rate.max(1e-12);
    // P(X >= x) = sum over i >= x of e^-l l^i / i!, summed relative to its first term.
    let ln_first = -l + x * l.ln() - ln_factorial(x);
    let (mut sum, mut term, mut i) = (0.0, 1.0, x);
    while term > 1e-12 * sum || i < l {
        sum += term;
        i += 1.0;
        term *= l / i;
        if i > x + l + 1000.0 {
            break;
        }
    }
    (-(ln_first + sum.ln()) / std::f64::consts::LN_10).max(0.0)
}

fn ln_factorial(x: f64) -> f64 {
    if x < 30.0 {
        (2..=x as u64).map(|i| (i as f64).ln()).sum()
    } else {
        // Stirling's series: exact to well below the precision a threshold needs.
        x * x.ln() - x + 0.5 * (2.0 * std::f64::consts::PI * x).ln() + 1.0 / (12.0 * x) - 1.0 / (360.0 * x.powi(3))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A lab run, 2027-01-01: an hourly cron job of three lines, on a unit otherwise silent, was a hit each hour under a floor of 5.
    #[test]
    fn a_count_within_the_floor_is_a_change_only_the_first_time() {
        let s = Settings::default();
        let run = |floor: f64, lines: &[f64]| {
            let (mut m, spec) = (Sparse::unseen(&s), CounterSpec { floor, adopt: false, ..CounterSpec::default() });
            (0..600).filter_map(|i| m.observe(i * 60, lines.get(i as usize % 60).copied().unwrap_or(0.0), &spec, &s))
                .map(|c| matches!(c, Change::Up { .. })).collect::<Vec<_>>()
        };
        assert_eq!(run(5.0, &[3.0]), [true, false]);
        assert!(run(0.0, &[3.0]).len() > 10);
        // A burst above it is one, each time.
        assert!(run(5.0, &[20.0, 20.0, 2.0]).len() > 10);
    }

    #[test]
    fn surprise_matches_the_poisson_tail() {
        // P(X >= 1 | 0.01) = 1 - e^-0.01 = 0.00995
        assert!((surprise(1.0, 0.01) - 2.002).abs() < 0.01);
        // P(X >= 3 | 1) = 1 - e^-1 (1 + 1 + 1/2) = 0.0803
        assert!((surprise(3.0, 1.0) - 1.095).abs() < 0.01);
        // At or below the rate, a count is no surprise.
        assert!(surprise(50.0, 60.0) < 0.2);
        assert_eq!(surprise(0.0, 5.0), 0.0);
        // A burst at a rare rate: P(X >= 5 | 1/720) is about 1.3e-16.
        assert!(surprise(5.0, 1.0 / 720.0) > 15.0);
    }
}
