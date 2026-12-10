//! Replays a recording of a sensor's minutes through norm and prints what it signals.
//!
//! `cargo run --example replay -- minutes.jsonl [order.json]`
//!
//! minutes.jsonl: one line a minute, `{"t": <unix seconds>, "values": {"<counter>": <number>, ...}}`. A counter
//! missing from a minute after it first appeared counts as 0 (recordings leave out counters with nothing to count).
//! order.json (optional): `k`, `alpha`, `warmup_samples`, `adopt_min`, and `floors` keyed by counter-name prefix,
//! with `default`.

use std::collections::BTreeSet;

use norm::{Change, Norm, Order};
use serde_json::{Map, Value};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(path) = args.first() else {
        eprintln!("usage: replay minutes.jsonl [order.json]");
        std::process::exit(2);
    };
    let minutes: Vec<(u64, Map<String, Value>)> = std::fs::read_to_string(path)
        .expect("minutes")
        .lines()
        .map(|l| {
            let rec: Value = serde_json::from_str(l).expect("a JSON line");
            (rec["t"].as_u64().expect("t"), rec["values"].as_object().cloned().unwrap_or_default())
        })
        .collect();
    let spec: Value = args.get(1).map_or(Value::Null, |p| {
        serde_json::from_str(&std::fs::read_to_string(p).expect("order")).expect("order is JSON")
    });

    let mut order = Order::default();
    let num = |k: &str| spec.get(k).and_then(Value::as_f64);
    let s = &mut order.settings;
    s.k = num("k").unwrap_or(s.k);
    s.alpha = num("alpha").unwrap_or(s.alpha);
    s.warmup = num("warmup_samples").map_or(s.warmup, |n| n as u32);
    s.adopt_after_s = num("adopt_min").map_or(s.adopt_after_s, |m| m as u64 * 60);
    let floors = spec.get("floors").and_then(Value::as_object).cloned().unwrap_or_default();
    s.floor = floors.get("default").and_then(Value::as_f64).unwrap_or(s.floor);
    let names: BTreeSet<String> = minutes.iter().flat_map(|(_, v)| v.keys().cloned()).collect();
    for name in &names {
        let floor = floors.iter().find(|(k, _)| *k != "default" && name.starts_with(k.as_str()));
        if let Some(f) = floor.and_then(|(_, f)| f.as_f64()) {
            order = order.counter(name, f, true);
        }
    }

    let mut norm = Norm::new(order);
    let mut born = BTreeSet::new();
    for (t, values) in &minutes {
        born.extend(values.keys().cloned());
        for name in &born {
            let x = values.get(name).and_then(Value::as_f64).unwrap_or(0.0);
            if let Some(s) = norm.counter(*t, name, x) {
                if !matches!(s.change, Change::Model { .. }) || args.iter().any(|a| a == "-v") {
                    let (h, m) = (s.t % 86_400 / 3600, s.t % 3600 / 60);
                    println!("{h:02}:{m:02}Z  {:<36} {:?}", s.what, s.change);
                }
            }
        }
        norm.interval(*t);
    }
}
