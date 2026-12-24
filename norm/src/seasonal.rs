//! The seasonal model: Holt-Winters forecasting (Holt 1957, Winters 1960) with a seasonal deviation per slot and a
//! failure window, as Brutlag (2000) describes it and RRDtool implements it (HWPREDICT, SEASONAL, DEVSEASONAL,
//! FAILURES).
//!
//! The forecast for a sample in slot i is a + b + c[i]: the level, the slope, and slot i's seasonal coefficient.
//! The confidence band is the forecast plus or minus delta times d[i], a smoothed absolute residual for that slot,
//! so the band is wide where the counter is normally noisy. A violation is a sample outside the band; the counter
//! departs when `threshold` of the last `window` samples were violations (RRDtool's defaults: 7 of 9).
//!
//! Phase I is the first period: slot means and spreads are collected, then a, c and d are set from them. Brutlag
//! updates every sample with the sample itself. Here the model learns from the sample clipped to the band (robust
//! Holt-Winters, Gelper, Fried & Croux 2010), and, as in the level model, holds still while a departure lasts.

use crate::{Change, CounterSpec, Model, Season, Settings};

pub(crate) struct Seasonal {
    slot_s: u64,
    learn: Option<Learn>,
    a: f64,
    b: f64,
    c: Vec<f64>,
    d: Vec<f64>,
    /// The last `window` samples, one bit each: 1 for a violation.
    window: u32,
    dev: Option<Dev>,
}

/// Phase I: sums per slot over the first period.
struct Learn {
    start: u64,
    sum: Vec<f64>,
    sq: Vec<f64>,
    n: Vec<u32>,
}

struct Dev {
    since: u64,
    peak: f64,
    sum: f64,
    n: u32,
}

impl Seasonal {
    pub(crate) fn new(season: Season) -> Self {
        let slots = (season.period_s / season.slot_s).max(1) as usize;
        Seasonal {
            slot_s: season.slot_s,
            learn: Some(Learn { start: u64::MAX, sum: vec![0.0; slots], sq: vec![0.0; slots], n: vec![0; slots] }),
            a: 0.0,
            b: 0.0,
            c: vec![0.0; slots],
            d: vec![0.0; slots],
            window: 0,
            dev: None,
        }
    }

    /// What it expects at `t`, and since when a departure lasts; None while it learns its period.
    pub(crate) fn expect(&self, t: u64) -> Option<(f64, Option<u64>)> {
        self.learn.is_none().then(|| (self.a + self.b + self.c[self.slot(t)], self.dev.as_ref().map(|d| d.since)))
    }

    fn slot(&self, t: u64) -> usize {
        ((t / self.slot_s) % self.c.len() as u64) as usize
    }

    pub(crate) fn observe(&mut self, t: u64, y: f64, spec: &CounterSpec, s: &Settings) -> Option<Change> {
        let i = self.slot(t);
        if let Some(l) = &mut self.learn {
            if l.start == u64::MAX {
                l.start = t;
            }
            if t - l.start < self.c.len() as u64 * self.slot_s {
                (l.sum[i], l.sq[i], l.n[i]) = (l.sum[i] + y, l.sq[i] + y * y, l.n[i] + 1);
                return None;
            }
            // End of phase I: slot means become the seasonal coefficients around their overall mean, and each
            // slot's standard deviation, as a mean absolute deviation (0.8 sd for normal noise), its spread.
            let seen: Vec<usize> = (0..self.c.len()).filter(|&j| l.n[j] > 0).collect();
            let mean = |j: usize| l.sum[j] / l.n[j] as f64;
            let a = seen.iter().map(|&j| mean(j)).sum::<f64>() / seen.len() as f64;
            let spreads: Vec<f64> =
                seen.iter().map(|&j| ((l.sq[j] / l.n[j] as f64 - mean(j).powi(2)).max(0.0)).sqrt() * 0.8).collect();
            let typical = spreads.iter().sum::<f64>() / spreads.len() as f64;
            for j in 0..self.c.len() {
                (self.c[j], self.d[j]) = if l.n[j] > 0 { (mean(j) - a, typical) } else { (0.0, typical) };
            }
            for (k, &j) in seen.iter().enumerate() {
                self.d[j] = spreads[k].max(typical / 2.0);
            }
            self.a = a;
            self.learn = None;
            let why = format!("one period learned: {} slots of {} s, mean {:.3}", self.c.len(), self.slot_s, a);
            return Some(Change::Model { model: Model::Seasonal, why });
        }

        let forecast = self.a + self.b + self.c[i];
        let r = y - forecast;
        let band = (s.hw_delta * self.d[i]).max(spec.floor);
        let mask = (1u32 << s.hw_window) - 1;
        self.window = ((self.window << 1) | (r.abs() > band) as u32) & mask;
        let violations = self.window.count_ones();
        let mut out = None;
        // To the other side of the forecast: another departure (level.rs).
        if self.dev.as_ref().is_some_and(|dev| dev.peak * r < 0.0) && r.abs() > band {
            self.dev = None;
        }
        if let Some(dev) = &mut self.dev {
            if r.abs() > dev.peak.abs() {
                dev.peak = r;
            }
            dev.sum += r;
            dev.n += 1;
            if violations == 0 {
                out = Some(Change::Back { after_s: t - dev.since, peak: dev.peak });
                self.dev = None;
            } else if spec.adopt && t - dev.since >= s.adopt_after_s {
                let by = dev.sum / dev.n as f64;
                self.a += by;
                self.dev = None;
                self.window = 0;
                return Some(Change::NewNormal { by });
            } else {
                return None;
            }
        } else if violations >= s.hw_threshold {
            self.dev = Some(Dev { since: t, peak: r, sum: r, n: 1 });
            let (by, baseline, score, model) = (r, forecast, r.abs() / self.d[i].max(1e-12), Model::Seasonal);
            return Some(if r > 0.0 {
                Change::Up { by, baseline, score, model }
            } else {
                Change::Down { by, baseline, score, model }
            });
        }
        // Robust updating (Gelper, Fried & Croux 2010): the model learns from the sample clipped to the band, so
        // the violations before an alarm cannot drag the level and the seasonal coefficients towards the change.
        let rc = r.clamp(-band, band);
        let y = forecast + rc;
        let a = s.hw_alpha * (y - self.c[i]) + (1.0 - s.hw_alpha) * (self.a + self.b);
        self.b = s.hw_beta * (a - self.a) + (1.0 - s.hw_beta) * self.b;
        self.a = a;
        self.c[i] = s.hw_gamma * (y - self.a) + (1.0 - s.hw_gamma) * self.c[i];
        self.d[i] = s.hw_gamma * rc.abs() + (1.0 - s.hw_gamma) * self.d[i];
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rhythm_that_rises_and_then_falls_silent_is_two_departures() {
        let (spec, s) = (CounterSpec { floor: 5.0, adopt: false, ..CounterSpec::default() }, Settings::default());
        let mut m = Seasonal::new(Season { period_s: 3600, slot_s: 300 });
        let mut fired = Vec::new();
        for i in 0..240u64 {
            let usual = 50.0 + 20.0 * ((i / 5 % 12) as f64 / 12.0) + (i % 3) as f64;
            let x = if i < 150 { usual } else if i < 190 { usual + 60.0 } else { 0.0 };
            match m.observe(i * 60, x, &spec, &s) {
                Some(Change::Model { .. }) | None => {}
                Some(c) => fired.push((i, c)),
            }
        }
        assert!(matches!(fired[..], [(150..165, Change::Up { .. }), (190..195, Change::Down { .. })]), "{fired:?}");
    }
}
