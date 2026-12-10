//! Scores the models the way change detection is scored in the literature (Montgomery; Basseville & Nikiforov):
//!
//! - **ARL₀**, the in-control average run length: samples between false alarms on a healthy series. At one sample a
//!   minute, 10,080 is one false alarm per counter per week.
//! - **detection delay** (ARL₁): samples from a step change of a given size to the alarm, and the share of steps
//!   detected within a day.
//!
//! Each is next to its theoretical value for the textbook chart with known parameters, so the cost of what norm
//! adds (estimated parameters, adaptation, run rules) is visible. `cargo run --release --example arl`.

#[path = "../tests/common/sim.rs"]
mod sim;

use norm::{Change, Norm, Order, Season};
use sim::{Rng, DAY, MIN, START};

const WEEK: f64 = 10_080.0;
const NAME: &str = "x";

fn is_alarm(c: &Change) -> bool {
    matches!(c, Change::Up { .. } | Change::Down { .. })
}

/// P(|Z| > k) for a standard normal, by Simpson's rule on the density (exact enough far into the tail).
fn normal_two_sided(k: f64) -> f64 {
    let (n, hi) = (20_000, k + 12.0);
    let h = (hi - k) / n as f64;
    let pdf = |x: f64| (-x * x / 2.0).exp() / (2.0 * std::f64::consts::PI).sqrt();
    let mut s = pdf(k) + pdf(hi);
    for i in 1..n {
        s += pdf(k + i as f64 * h) * if i % 2 == 1 { 4.0 } else { 2.0 };
    }
    2.0 * s * h / 3.0
}

/// ln Γ(x), Lanczos (g = 7, 9 terms): for the Student-t density.
fn ln_gamma(x: f64) -> f64 {
    const C: [f64; 9] = [
        0.999_999_999_999_809_9, 676.520_368_121_885_1, -1_259.139_216_722_402_8, 771.323_428_777_653_1,
        -176.615_029_162_140_6, 12.507_343_278_686_905, -0.138_571_095_265_720_12, 9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    let x = x - 1.0;
    let t = x + 7.5;
    let s = C[0] + (1..9).map(|i| C[i] / (x + i as f64)).sum::<f64>();
    0.5 * (2.0 * std::f64::consts::PI).ln() + (x + 0.5) * t.ln() - t + s.ln()
}

/// P(|T| > k) for Student's t with `v` degrees of freedom, by Simpson's rule on the density.
fn t_two_sided(k: f64, v: f64) -> f64 {
    let c = ln_gamma((v + 1.0) / 2.0) - ln_gamma(v / 2.0) - 0.5 * (v * std::f64::consts::PI).ln();
    let pdf = |x: f64| (c - (v + 1.0) / 2.0 * (1.0 + x * x / v).ln()).exp();
    let (n, hi) = (200_000, k + 200.0);
    let h = (hi - k) / n as f64;
    let mut s = pdf(k) + pdf(hi);
    for i in 1..n {
        s += pdf(k + i as f64 * h) * if i % 2 == 1 { 4.0 } else { 2.0 };
    }
    2.0 * s * h / 3.0
}

fn normal_upper(x: f64) -> f64 {
    if x >= 0.0 {
        normal_two_sided(x) / 2.0
    } else {
        1.0 - normal_two_sided(-x) / 2.0
    }
}

/// Runs one counter through norm for `n` samples of `gen` and counts alarms after the model's own warm-up.
fn count_alarms(order: Order, n: u64, mut gen: impl FnMut(u64) -> f64) -> u64 {
    let mut norm = Norm::new(order);
    (0..n)
        .filter(|&i| {
            let t = START + i * MIN;
            norm.counter(t, NAME, gen(t)).is_some_and(|s| is_alarm(&s.change))
        })
        .count() as u64
}

/// Runs `reps` replicates: `before` healthy samples, then `after` samples from the changed generator. Returns the
/// delays (samples from the change to the first alarm, 1 = at once) of the detected ones, and how many were
/// detected. Replicates already in alarm at the change are skipped.
fn delays(
    reps: u64,
    before: u64,
    after: u64,
    order: &Order,
    seed: u64,
    mut gen: impl FnMut(&mut Rng, u64, bool) -> f64,
) -> (Vec<u64>, u64) {
    let (mut found, mut used) = (Vec::new(), 0);
    for r in 0..reps {
        let mut rng = Rng::new(seed * 1000 + r);
        let mut norm = Norm::new(order.clone());
        let mut in_alarm = false;
        for i in 0..before {
            let t = START + i * MIN;
            if let Some(s) = norm.counter(t, NAME, gen(&mut rng, t, false)) {
                match s.change {
                    Change::Up { .. } | Change::Down { .. } => in_alarm = true,
                    Change::Back { .. } | Change::NewNormal { .. } => in_alarm = false,
                    _ => {}
                }
            }
        }
        if in_alarm {
            continue;
        }
        used += 1;
        for i in 0..after {
            let t = START + (before + i) * MIN;
            if norm.counter(t, NAME, gen(&mut rng, t, true)).is_some_and(|s| is_alarm(&s.change)) {
                found.push(i + 1);
                break;
            }
        }
    }
    (found, used)
}

/// "detected within an hour / in a day / of", and the median delay of those within the hour. Detections later than
/// an hour after a step are mostly the ordinary false alarms of a model that has absorbed the step.
fn detection(d: &[u64], used: u64) -> String {
    let mut fast: Vec<u64> = d.iter().copied().filter(|&x| x <= 60).collect();
    fast.sort();
    let median = fast.get(fast.len() / 2).map_or("-".to_string(), |m| m.to_string());
    format!("{} | {} | {used} | {median}", fast.len(), d.len())
}

fn arl(n: u64, alarms: u64) -> String {
    if alarms == 0 {
        format!("> {n}")
    } else {
        format!("{:.0}", n as f64 / alarms as f64)
    }
}

fn per_week(n: u64, alarms: u64) -> String {
    format!("{:.3}", alarms as f64 / n as f64 * WEEK)
}

fn level(alpha: f64, k: f64) -> Order {
    let mut o = Order::default().counter(NAME, 0.0, true);
    (o.settings.alpha, o.settings.k) = (alpha, k);
    o
}

fn main() {
    println!("## Level: EWMA mean and variance, k-sigma limits, floor 0\n");
    println!("Healthy series: normal noise, sd 1. Theory: the Shewhart chart with known mean and sd, ARL₀ = 1 / P(|Z| > k).");
    println!("With the sd estimated: approximately Student's t with v = (2 - alpha) / alpha degrees of freedom.\n");
    println!("| alpha | k | theory ARL₀, known sd | theory ARL₀, estimated sd (t) | measured ARL₀ | false alarms per counter per week |");
    println!("| --- | --- | --- | --- | --- | --- |");
    for alpha in [0.05, 0.01] {
        for k in [3.0, 3.5, 4.0, 4.5, 5.0] {
            let theory = 1.0 / normal_two_sided(k);
            let n = ((theory * 30.0) as u64).clamp(2_000_000, 40_000_000);
            let mut rng = Rng::new(11);
            let alarms = count_alarms(level(alpha, k), n, |_| rng.normal(50.0, 1.0));
            let t = 1.0 / t_two_sided(k, (2.0 - alpha) / alpha);
            println!("| {alpha} | {k} | {theory:.0} | {t:.0} | {} | {} |", arl(n, alarms), per_week(n, alarms));
        }
    }

    println!("\nDetection delay, alpha 0.05: a step of delta sd after 10 hours; 300 replicates, a day to detect.");
    println!("Theory: Shewhart with known parameters, ARL₁ = 1 / P(Z > k - delta); it does not adapt.\n");
    println!("| k | step (sd) | theory ARL₁ | within an hour | in a day | of | median delay within the hour |");
    println!("| --- | --- | --- | --- | --- | --- | --- |");
    for k in [4.0, 5.0] {
        for delta in [1.0, 2.0, 3.0, 4.0, 6.0] {
            let theory = 1.0 / (normal_upper(k - delta) + normal_upper(k + delta));
            let (d, used) = delays(300, 600, 1440, &level(0.05, k), 21, |rng, _, changed| {
                rng.normal(50.0 + if changed { delta } else { 0.0 }, 1.0)
            });
            println!("| {k} | {delta} | {theory:.1} | {} |", detection(&d, used));
        }
    }

    println!("\n## Sparse count: Poisson tail below 10^-4, and always the first occurrence\n");
    println!("Theory: the smallest count x with P(X >= x) <= 10^-4 at the true rate; ARL₀ = 1 / P(X >= x).\n");
    println!("| rate per minute | theory ARL₀ | measured ARL₀ | false alarms per counter per week |");
    println!("| --- | --- | --- | --- |");
    for (label, rate) in [("1/60", 1.0 / 60.0), ("1/720", 1.0 / 720.0), ("1/10080", 1.0 / 10080.0)] {
        let tail = |x: u32| -> f64 {
            let mut p = (-rate as f64).exp();
            let mut below = 0.0;
            for i in 0..x {
                below += p;
                p *= rate / (i + 1) as f64;
            }
            1.0 - below
        };
        let x = (1..).find(|&x| tail(x) <= 1e-4).unwrap();
        let theory = 1.0 / tail(x);
        let n = 20 * WEEK as u64;
        let mut rng = Rng::new(12);
        let alarms = count_alarms(Order::default(), n, |_| rng.poisson(rate));
        println!("| {label} | {theory:.0} (x = {x}) | {} | {} |", arl(n, alarms), per_week(n, alarms));
    }

    println!("\nDetection delay: a rare count (1/720 a minute) rises after two days; 200 replicates, a day to detect.\n");
    println!("| new rate | within an hour | in a day | of | median delay within the hour |");
    println!("| --- | --- | --- | --- | --- |");
    for (label, rate) in [("x10 (1/72)", 1.0 / 72.0), ("x100 (1/7.2)", 1.0 / 7.2), ("x720 (1)", 1.0)] {
        let (d, used) = delays(200, 2 * 1440, 1440, &Order::default(), 22, |rng, _, changed| {
            rng.poisson(if changed { rate } else { 1.0 / 720.0 })
        });
        println!("| {label} | {} |", detection(&d, used));
    }

    println!("\n## Seasonal: robust Holt-Winters, band of 2 seasonal deviations, 7 of 9, floor 0\n");
    println!("Healthy series: the nightly job (20 minutes at 02:00, 40 against 2), noise sd 1, 20 weeks after phase I.");
    println!("Approximate theory: a violation is |Z| > 1.6 (2 x 0.8 sd), p = 0.11; P(7 or more of 9) per sample.\n");
    let seasonal = |floor: f64| Order::default().seasonal(NAME, floor, Season { period_s: DAY, slot_s: 5 * MIN });
    let nightly = |t: u64| ((t - START) % DAY / MIN >= 120 && (t - START) % DAY / MIN < 140) as u8 as f64 * 38.0 + 2.0;
    let p = normal_two_sided(1.6);
    let binom = |n: u64, j: u64| (0..j).fold(1.0, |a, i| a * (n - i) as f64 / (i + 1) as f64);
    let tail: f64 = (7..=9).map(|j| binom(9, j) * p.powi(j as i32) * (1.0 - p).powi(9 - j as i32)).sum();
    let n = 21 * WEEK as u64;
    let mut rng = Rng::new(13);
    let alarms = count_alarms(seasonal(0.0), n, |t| nightly(t) + rng.normal(0.0, 1.0));
    println!("| theory ARL₀ (approx.) | measured ARL₀ | false alarms per counter per week |");
    println!("| --- | --- | --- |");
    println!("| {:.0} | {} | {} |", 1.0 / tail, arl(n, alarms), per_week(n, alarms));

    println!("\nDetection delay: a step of delta sd at a random time on day 3; 200 replicates, a day to detect.\n");
    println!("| step (sd) | within an hour | in a day | of | median delay within the hour |");
    println!("| --- | --- | --- | --- | --- |");
    for delta in [1.0, 2.0, 3.0, 4.0, 6.0] {
        let mut start_rng = Rng::new(31);
        let (mut all, mut used_all) = (Vec::new(), 0);
        for r in 0..200 {
            let before = 2 * 1440 + start_rng.next() % 1440;
            let (d, used) = delays(1, before, 1440, &seasonal(0.0), 1000 + r, |rng, t, changed| {
                nightly(t) + rng.normal(if changed { delta } else { 0.0 }, 1.0)
            });
            all.extend(d);
            used_all += used;
        }
        println!("| {delta} | {} |", detection(&all, used_all));
    }
}
