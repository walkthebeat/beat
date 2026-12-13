//! What an order may ask for, checked before it runs, and the ceiling on what it may send (docs/security.md, "What a
//! watchpoint can do"). The bounds are the sensor's: an order cannot raise them, only ask for less.

use std::collections::{HashMap, HashSet};

use crate::order::{Hit, Measure, ModelSpec, Order};

/// A stream the sensor collects: its name, the fields a watchpoint may use, and whether its observations carry a
/// number (a counter, sampled each interval) or are events.
#[derive(Clone, Copy, Debug)]
pub struct Source {
    pub name: &'static str,
    pub fields: &'static [&'static str],
    pub numeric: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct Bounds {
    /// Watchpoints in an order, and log files it follows.
    pub watchpoints: usize,
    pub logs: usize,
    /// Keys one watchpoint may hold, and all of them together: what memory grows with.
    pub keys: usize,
    pub keys_total: usize,
    /// Fields in one key.
    pub key_fields: usize,
    /// Slots of a seasonal model, per key.
    pub slots: u64,
    /// The interval, shortest and longest, and the longest learning period, in seconds.
    pub interval_s: (u64, u64),
    pub learn_s: u64,
    /// How far ahead an order may expire, in seconds.
    pub life_s: u64,
    /// Hits one watchpoint may send in an hour.
    pub hits_per_hour: u32,
}

impl Bounds {
    /// The sensor's. Judgements: peaks in a two-hour lab run with six faults, sampled every 10 s, were 12 watchpoints
    /// and 221 hits an hour from one of them.
    pub const SENSOR: Bounds = Bounds {
        watchpoints: 32,
        logs: 8,
        keys: 1000,
        keys_total: 10_000,
        key_fields: 4,
        slots: 288,
        interval_s: (10, 3600),
        learn_s: 7 * 86_400,
        life_s: 30 * 86_400,
        hits_per_hour: 300,
    };
}

/// Whether the order stays inside the bounds and asks only for what `sources` offer; Err says what does not.
pub fn check(order: &Order, sources: &[Source], b: &Bounds, now: u64) -> Result<(), String> {
    let within = |what: &str, n: u64, lo: u64, hi: u64| {
        (lo..=hi).contains(&n).then_some(()).ok_or(format!("{what} is {n}: it must be between {lo} and {hi}"))
    };
    within("the owner's length", order.owner.len() as u64, 1, 128)?;
    if order.expires <= now {
        return Err("the order has expired, or says no `expires`".into());
    }
    if order.expires - now > b.life_s {
        return Err(format!("the order expires in {} days: at most {}", (order.expires - now) / 86_400, b.life_s / 86_400));
    }
    let s = &order.settings;
    within("interval_s", s.interval_s, b.interval_s.0, b.interval_s.1)?;
    within("learn_s", s.learn_s, s.interval_s, b.learn_s)?;
    within("max_keys", s.max_keys as u64, 1, b.keys as u64)?;
    within("the number of watchpoints", order.watchpoints.len() as u64, 1, b.watchpoints as u64)?;
    within("the number of log files", order.logs.len() as u64, 0, b.logs as u64)?;
    within("max_keys for all watchpoints together", (s.max_keys * order.watchpoints.len()) as u64, 1, b.keys_total as u64)?;
    let mut ids = HashSet::new();
    for wp in &order.watchpoints {
        let bad = |why: String| Err(format!("watchpoint {:?}: {why}", wp.id));
        if wp.id.is_empty() || wp.id.len() > 64 || !ids.insert(&wp.id) {
            return bad("its id must be unique, and 1 to 64 bytes long".into());
        }
        let Some(source) = sources.iter().find(|s| s.name == wp.source) else {
            return bad(format!("no source {:?}: the sensor has {}", wp.source,
                               sources.iter().map(|s| s.name).collect::<Vec<_>>().join(", ")));
        };
        let mut fields: Vec<&String> = wp.key.iter().collect();
        if let Measure::Ratio(m) = &wp.measure {
            if m.is_empty() {
                return bad("its ratio matches no field".into());
            }
            fields.extend(m.keys());
        }
        if let Some(f) = fields.iter().find(|f| !source.fields.contains(&f.as_str())) {
            return bad(format!("source {:?} has no field {f:?}: it has {:?}", wp.source, source.fields));
        }
        if wp.key.len() > b.key_fields {
            return bad(format!("{} key fields: at most {}", wp.key.len(), b.key_fields));
        }
        if source.numeric != (wp.measure == Measure::Value) {
            return bad(format!("source {:?} is measured by {}", wp.source,
                               if source.numeric { "`value` only" } else { "anything but `value`" }));
        }
        let t = &wp.trigger;
        let modelled = t.departure.is_some() || t.above.is_some() || t.below.is_some();
        let fits = match wp.measure {
            Measure::FirstSeen => t.new && !t.always && !modelled,
            Measure::Each => t.always && !t.new && !modelled,
            _ => modelled && !t.new && !t.always,
        };
        if !fits {
            return bad("its trigger does not fit its measure: `new` goes with first_seen, `always` with each, and \
                        departure, above and below with count, value and ratio".into());
        }
        if t.departure.as_ref().is_some_and(|d| !(d.k > 0.0 && d.floor >= 0.0)) {
            return bad("its departure needs k above 0 and a floor of 0 or more".into());
        }
        if let ModelSpec::Seasonal(season) = &wp.model {
            if season.slot_s == 0 || season.period_s % season.slot_s != 0 {
                return bad("its season must be a whole number of slots".into());
            }
            within("the number of season slots", season.period_s / season.slot_s, 2, b.slots)?;
        }
    }
    Ok(())
}

/// The ceiling on hits: so many an hour from each watchpoint, so that a flood of one does not silence another. The
/// first hit over it goes out as a `quota` hit, and the rest are counted; when the hour ends, a second says how many.
pub struct Quota {
    per_hour: u32,
    hours: HashMap<String, Hour>,
}

struct Hour {
    start: u64,
    sent: u32,
    held: u64,
}

impl Quota {
    pub fn new(per_hour: u32) -> Self {
        Quota { per_hour, hours: HashMap::new() }
    }

    /// Those that may leave.
    pub fn pass(&mut self, hits: Vec<Hit>) -> Vec<Hit> {
        let mut out = Vec::new();
        for h in hits {
            let hour = self.hours.entry(h.watchpoint.clone()).or_insert(Hour { start: h.t, sent: 0, held: 0 });
            out.extend(hour.end(&h, h.t));
            if hour.sent < self.per_hour {
                hour.sent += 1;
                out.push(h);
            } else {
                hour.held += 1;
                if hour.held == 1 {
                    out.push(notice(&h, h.t, "reached", None));
                }
            }
        }
        out
    }

    /// Closes the hours that ended by `t`, so that a watchpoint gone quiet still says what was held back.
    pub fn interval(&mut self, order: u64, t: u64) -> Vec<Hit> {
        let mut out: Vec<Hit> = self.hours.iter_mut()
            .filter_map(|(id, hour)| hour.end(&Hit { order, watchpoint: id.clone(), ..Hit::default() }, t))
            .collect();
        out.sort_by(|a, b| a.watchpoint.cmp(&b.watchpoint));
        out
    }
}

impl Hour {
    fn end(&mut self, of: &Hit, t: u64) -> Option<Hit> {
        if t < self.start + 3600 {
            return None;
        }
        let held = std::mem::replace(self, Hour { start: t, sent: 0, held: 0 }).held;
        (held > 0).then(|| notice(of, t, "back", Some(held)))
    }
}

fn notice(of: &Hit, t: u64, change: &str, count: Option<u64>) -> Hit {
    Hit { order: of.order, watchpoint: of.watchpoint.clone(), t, trigger: "quota".into(), change: Some(change.into()),
          count, ..Hit::default() }
}
