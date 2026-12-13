//! Runs an order over observations and prints the hits, one JSON line each.
//!
//! `cargo run --release --example run -- order.json observations.jsonl > hits.jsonl`
//!
//! observations.jsonl: one observation a line, in time order:
//! `{"t": 1796875018, "source": "app-log", "fields": {"level": "INFO", "template": "..."}}`.
//! Intervals close on multiples of the order's interval, including intervals without observations.

use std::io::{BufRead, Write};

use norm::bounds::{Bounds, Quota};
use norm::{Engine, Observation, Order};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [order, observations] = &args[..] else {
        eprintln!("usage: run order.json observations.jsonl");
        std::process::exit(2);
    };
    let order: Order = serde_json::from_str(&std::fs::read_to_string(order).expect("order")).expect("an order");
    let step = order.settings.interval_s;
    let version = order.version;
    let mut engine = Engine::new(order);
    let mut quota = Quota::new(Bounds::SENSOR.hits_per_hour); // as the sensor's watcher has it
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    let mut emit = |hits: Vec<norm::Hit>| {
        for r in hits {
            writeln!(out, "{}", serde_json::to_string(&r).expect("a hit")).expect("stdout");
        }
    };
    let mut close: Option<u64> = None;
    let file = std::io::BufReader::new(std::fs::File::open(observations).expect("observations"));
    for line in file.lines() {
        let line = line.expect("a line");
        if line.trim().is_empty() {
            continue;
        }
        let obs: Observation = serde_json::from_str(&line).expect("an observation");
        let next = close.get_or_insert((obs.t / step + 1) * step);
        while obs.t >= *next {
            emit(quota.pass(engine.interval(*next)));
            emit(quota.interval(version, *next));
            *next += step;
        }
        emit(quota.pass(engine.observe(&obs)));
    }
    if let Some(next) = close {
        emit(quota.pass(engine.interval(next)));
    }
}
