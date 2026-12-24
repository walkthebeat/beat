//! The model for a ratio (the share of observations that match, such as errors over requests): a p-chart with
//! exact binomial limits (Shewhart). A share computed from 15 requests says much less than one from 1,500, so each
//! interval is judged by the chance of seeing that many matches out of that many observations at the learned
//! proportion, not by the share alone. The proportion is a moving sum of matches over a moving sum of observations,
//! so busy intervals weigh more than quiet ones.

use crate::{Change, CounterSpec, Model, Settings};

pub(crate) struct Proportion {
    /// Moving sums (weight alpha) of matches and observations per interval.
    matched: f64,
    total: f64,
    samples: u32,
    dev: Option<Dev>,
}

struct Dev {
    since: u64,
    peak: f64,
    matched: f64,
    total: f64,
}

impl Proportion {
    pub(crate) fn new() -> Self {
        Proportion { matched: 0.0, total: 0.0, samples: 0, dev: None }
    }

    /// The learned proportion, never exactly 0 or 1: half a match and half a miss are added over the moving window.
    fn p(&self, s: &Settings) -> f64 {
        (self.matched / s.alpha + 0.5) / (self.total / s.alpha + 1.0)
    }

    /// The share it expects now, and since when a departure lasts.
    pub(crate) fn expect(&self, s: &Settings) -> (f64, Option<u64>) {
        (self.p(s), self.dev.as_ref().map(|d| d.since))
    }

    /// One interval: `m` matches out of `n` observations.
    pub(crate) fn observe(&mut self, t: u64, m: f64, n: f64, spec: &CounterSpec, s: &Settings) -> Option<Change> {
        if n <= 0.0 {
            return None;
        }
        let p = self.p(s);
        let share = m / n;
        let d = share - p;
        // How surprising: -log10 of the chance of this many matches or more (or fewer), at the learned proportion.
        let score = if d > 0.0 { surprise_upper(m, n, p) } else { surprise_upper(n - m, n, 1.0 - p) };
        let limit = threshold(s.k);
        let mut out = None;
        // To the other side of what was learned: another departure (level.rs).
        if self.dev.as_ref().is_some_and(|dev| (dev.peak - p) * d < 0.0) && score >= limit && d.abs() > spec.floor {
            self.dev = None;
        }
        if let Some(dev) = &mut self.dev {
            if d.abs() > (dev.peak - p).abs() {
                dev.peak = share;
            }
            (dev.matched, dev.total) = (dev.matched + m, dev.total + n);
            if score < limit / 2.0 || d.abs() <= spec.floor / 2.0 {
                out = Some(Change::Back { after_s: t - dev.since, peak: dev.peak - p });
                self.dev = None;
            } else if spec.adopt && t - dev.since >= s.adopt_after_s {
                let q = dev.matched / dev.total;
                let change = Change::NewNormal { by: q - p };
                (self.matched, self.total) = (q * self.total, self.total);
                self.dev = None;
                return Some(change);
            } else {
                return None;
            }
        } else if self.samples >= s.warmup && score >= limit && d.abs() > spec.floor {
            self.dev = Some(Dev { since: t, peak: share, matched: m, total: n });
            let (by, baseline, model) = (d, p, Model::Level);
            return Some(if d > 0.0 {
                Change::Up { by, baseline, score, model }
            } else {
                Change::Down { by, baseline, score, model }
            });
        }
        self.matched += s.alpha * (m - self.matched);
        self.total += s.alpha * (n - self.total);
        self.samples += 1;
        out
    }
}

/// The score a departure needs: the one-sided normal tail at k standard deviations, as -log10 (k = 4: 4.5).
fn threshold(k: f64) -> f64 {
    // P(Z > k) ~ phi(k) / k (1 - 1/k^2): close enough for k >= 3.
    let tail = (-k * k / 2.0).exp() / (k * (2.0 * std::f64::consts::PI).sqrt()) * (1.0 - 1.0 / (k * k));
    -tail.log10()
}

/// -log10 P(X >= m) for X ~ Binomial(n, p), summed exactly in log space.
fn surprise_upper(m: f64, n: f64, p: f64) -> f64 {
    let (m, n) = (m.round().max(0.0), n.round().max(1.0));
    if m <= 0.0 {
        return 0.0;
    }
    let (lp, lq) = (p.ln(), (1.0 - p).ln());
    let ln_term = |i: f64| ln_choose(n, i) + i * lp + (n - i) * lq;
    let first = ln_term(m);
    let mut sum = 0.0;
    let mut i = m;
    while i <= n {
        let rel = (ln_term(i) - first).exp();
        sum += rel;
        if rel < 1e-12 * sum {
            break;
        }
        i += 1.0;
    }
    (-(first + sum.ln()) / std::f64::consts::LN_10).max(0.0)
}

fn ln_choose(n: f64, k: f64) -> f64 {
    ln_factorial(n) - ln_factorial(k) - ln_factorial(n - k)
}

fn ln_factorial(x: f64) -> f64 {
    if x < 30.0 {
        (2..=x as u64).map(|i| (i as f64).ln()).sum()
    } else {
        x * x.ln() - x + 0.5 * (2.0 * std::f64::consts::PI * x).ln() + 1.0 / (12.0 * x) - 1.0 / (360.0 * x.powi(3))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binomial_tail_and_threshold() {
        // P(X >= 1 | 15, 0.002) = 1 - 0.998^15 = 0.0296
        assert!((surprise_upper(1.0, 15.0, 0.002) - 1.529).abs() < 0.01);
        // 15 errors in 100 at 0.2%: about 1e-23
        assert!((surprise_upper(15.0, 100.0, 0.002) - 23.0).abs() < 1.0);
        assert!((threshold(4.0) - 4.5).abs() < 0.05);
    }

    #[test]
    fn a_share_that_rises_and_then_falls_is_two_departures() {
        let (spec, s) = (CounterSpec { floor: 0.05, adopt: false, ..CounterSpec::default() }, Settings::default());
        let mut m = Proportion::new();
        let mut fired = Vec::new();
        for i in 0..200u64 {
            let share = if i < 100 { 0.5 } else if i < 150 { 0.8 } else { 0.1 };
            if let Some(c) = m.observe(i * 60, share * 100.0, 100.0, &spec, &s) {
                fired.push((i, c));
            }
        }
        assert!(matches!(fired[..], [(100, Change::Up { .. }), (150, Change::Down { .. })]), "{fired:?}");
    }

    #[test]
    fn one_error_at_night_is_not_news_but_an_outage_is() {
        let (spec, s) = (CounterSpec { floor: 0.01, ..CounterSpec::default() }, Settings::default());
        let mut m = Proportion::new();
        let mut fired = Vec::new();
        // Quiet nights (15 requests a minute), busy days (120), an error every 97 minutes; payments failing for 20
        // minutes at 13:20 on day 2. (At night, 15% of 15 requests is 2 errors: weak evidence, and not reported.)
        for i in 0..2600u64 {
            let n = if i % 1440 < 360 { 15.0 } else { 120.0 };
            let errors = if i % 97 == 0 { 1.0 } else { 0.0 } + if (2240..2260).contains(&i) { (0.15 * n as f64).round() } else { 0.0 };
            if let Some(c) = m.observe(i * 60, errors, n, &spec, &s) {
                fired.push((i, c));
            }
        }
        assert!(matches!(fired.first(), Some((2240, Change::Up { .. }))), "{fired:?}");
        assert!(fired.iter().all(|(i, _)| (2240..2265).contains(i)), "{fired:?}");
    }
}
