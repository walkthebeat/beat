//! Runs every simulated series and prints a table: what should fire, what did, what fired without cause.
//! `cargo run --example score` (add `-- -v` for every signal).

#[path = "../tests/common/sim.rs"]
mod sim;

fn main() {
    let verbose = std::env::args().any(|a| a == "-v");
    println!("{:<14} {:>8} {:>4} {:>7} {:>6} {:>7}  about", "series", "expected", "hit", "missed", "false", "models");
    for series in sim::all() {
        let s = sim::run(&series);
        let models = if s.wrong_models.is_empty() { "ok".to_string() } else { format!("{}", s.wrong_models.len()) };
        println!(
            "{:<14} {:>8} {:>4} {:>7} {:>6} {:>7}  {}",
            series.name,
            series.expect.len(),
            s.hits,
            s.missed.len(),
            s.false_.len(),
            models,
            series.about
        );
        if verbose {
            for sig in &s.signals {
                let t = sig.t - sim::START;
                println!("    day {} {:02}:{:02}  {}  {:?}", t / sim::DAY, t % sim::DAY / 3600, t % 3600 / 60, sig.what, sig.change);
            }
        }
    }
}
