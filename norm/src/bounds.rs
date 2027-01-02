//! What an order may ask for, checked before it runs, and the ceiling on what it may send (docs/security.md, "What a
//! watchpoint can do"). The bounds are the sensor's: an order cannot raise them, only ask for less.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::order::{address, Hit, Measure, ModelSpec, Order};

/// A stream the sensor collects: its name, the fields a watchpoint may use, and whether its observations carry a
/// number (a counter, sampled each interval) or are events.
#[derive(Clone, Copy, Debug)]
pub struct Source {
    pub name: &'static str,
    pub fields: &'static [&'static str],
    pub numeric: bool,
    /// For a source that says what is wrong with each of its keys: what can be. Its watchpoints are measured by `state`,
    /// and the order's `checks` name these.
    pub states: &'static [&'static str],
}

#[derive(Clone, Copy, Debug)]
pub struct Bounds {
    /// Watchpoints in an order, log files it follows, files it watches for changes, ports and connections.
    pub watchpoints: usize,
    pub logs: usize,
    pub files: usize,
    pub listeners: usize,
    pub connections: usize,
    /// How long a state may have to last before it is a hit, in seconds.
    pub hold_s: u64,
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
        files: 128,
        listeners: 64,
        connections: 64,
        hold_s: 86_400,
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
    within("the number of files", order.files.len() as u64, 0, b.files as u64)?;
    check_files(&order.files)?;
    let watched = order.watchpoints.iter().any(|w| w.source == "file");
    if watched == order.files.is_empty() {
        return Err(if watched { "a watchpoint on `file` needs `files`: the paths to watch" }
                   else { "`files` needs a watchpoint on `file`: nothing would be said about them" }.into());
    }
    within("the number of listeners", order.listeners.len() as u64, 0, b.listeners as u64)?;
    within("the number of connections", order.connections.len() as u64, 0, b.connections as u64)?;
    check_sockets(order, sources, b)?;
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
        fields.extend(wp.but.keys());
        if let Some(f) = fields.iter().find(|f| !source.fields.contains(&f.as_str())) {
            return bad(format!("source {:?} has no field {f:?}: it has {:?}", wp.source, source.fields));
        }
        if wp.but.values().any(|v| v.is_empty() || v.len() > 64 || v.iter().any(|v| v.is_empty() || v.len() > 256)) {
            return bad("`except` needs 1 to 64 values for each field, of 1 to 256 bytes".into());
        }
        if wp.measure == Measure::State && !wp.but.is_empty() {
            return bad("`except` is not for a state: leave the listener or the connection out of the order".into());
        }
        if wp.key.len() > b.key_fields {
            return bad(format!("{} key fields: at most {}", wp.key.len(), b.key_fields));
        }
        if source.numeric != (wp.measure == Measure::Value) {
            return bad(format!("source {:?} is measured by {}", wp.source,
                               if source.numeric { "`value` only" } else { "anything but `value`" }));
        }
        let t = &wp.trigger;
        if source.states.is_empty() == (wp.measure == Measure::State) {
            return bad(format!("source {:?} is measured by {}", wp.source,
                               if source.states.is_empty() { "anything but `state`" } else { "`state` only" }));
        }
        if !source.states.is_empty() && source.fields.iter().any(|f| !wp.key.iter().any(|k| k == f)) {
            return bad(format!("its key must be all of {:?}: a state is of one thing", source.fields));
        }
        let modelled = t.departure.is_some() || t.above.is_some() || t.below.is_some();
        let fits = match wp.measure {
            Measure::FirstSeen => t.new && !t.always && !modelled && !t.state,
            Measure::Each => t.always && !t.new && !modelled && !t.state,
            Measure::State => t.state && !t.new && !t.always && !modelled,
            _ => modelled && !t.new && !t.always && !t.state,
        };
        if !fits {
            return bad("its trigger does not fit its measure: `new` goes with first_seen, `always` with each, \
                        `state` with state, and departure, above and below with count, value and ratio".into());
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

/// Whether each path is one the sensor can look at and name in a hit.
fn check_files(files: &[String]) -> Result<(), String> {
    let mut seen = HashSet::new();
    for f in files {
        let bad = |why: &str| Err(format!("file {f:?}: {why}"));
        if !f.starts_with('/') || f.len() < 2 || f[1..].split('/').any(|p| matches!(p, "" | "." | "..")) {
            return bad("not a plain absolute path");
        }
        if f.len() > 256 {
            return bad("longer than 256 bytes");
        }
        if ["/proc", "/sys", "/dev"].iter().any(|d| Path::new(f).starts_with(d)) {
            return bad("the kernel's, not a file that changes");
        }
        if ["/tmp", "/var/tmp"].iter().any(|d| Path::new(f).starts_with(d)) {
            return bad("the sensor has a /tmp and a /var/tmp of its own, and does not see the host's");
        }
        if !seen.insert(f) {
            return bad("named twice");
        }
    }
    Ok(())
}

/// Whether each of these can be looked for, with a reason for each number.
fn check_sockets(order: &Order, sources: &[Source], b: &Bounds) -> Result<(), String> {
    let mut seen = HashSet::new();
    let listeners = order.listeners.iter().map(|l| ("listener", &l.unit, &l.at, std::slice::from_ref(&l.at), &l.checks));
    let connections = order.connections.iter().map(|c| ("connection", &c.unit, &c.to, &c.at[..], &c.checks));
    for (kind, unit, name, at, checks) in listeners.chain(connections) {
        let bad = |why: String| Err(format!("{kind} {name:?} of {unit:?}: {why}"));
        if unit.is_empty() || unit.len() > 256 || name.is_empty() || name.len() > 256 {
            return bad("its unit and its name must be 1 to 256 bytes long".into());
        }
        if at.is_empty() || at.len() > 16 {
            return bad("`at` needs 1 to 16 addresses".into());
        }
        if let Some(a) = at.iter().find(|a| a.len() > 64 || address(a).is_none()) {
            return bad(format!("{a:?} is not ADDRESS:PORT, [ADDRESS]:PORT or *:PORT, where * for the port is any"));
        }
        if at.iter().any(|a| address(a).is_some_and(|(_, port)| port == 0)) && (unit == "kernel" || unit.len() > 127 || unit.contains('=')) {
            return bad("any port is of a systemd unit, with a name of at most 127 bytes".into());
        }
        if !seen.insert((kind, unit, name)) {
            return bad("named twice".into());
        }
        let states = sources.iter().find(|s| s.name == kind).map_or(&[][..], |s| s.states);
        if checks.is_empty() {
            return bad(format!("`checks` names nothing: it can have {states:?}"));
        }
        for (state, c) in checks {
            let bad = |why: String| bad(format!("{state}: {why}"));
            if !states.contains(&state.as_str()) {
                return bad(format!("no such check: there are {states:?}"));
            }
            if c.hold_s > b.hold_s {
                return bad(format!("hold_s is {}: at most {}", c.hold_s, b.hold_s));
            }
            if c.why.trim().is_empty() || c.why.len() > 500 {
                return bad("`why` must say what its numbers were taken from, in 1 to 500 bytes".into());
            }
            if c.share.is_some() && state != "failing" || c.share.is_some_and(|s| !(s > 0.0 && s <= 1.0)) {
                return bad("`share` goes with failing, and is above 0 and at most 1".into());
            }
            if c.share.is_some() && c.hold_s < 2 {
                return bad("a share is of the attempts in half of hold_s: at least 2".into());
            }
            if c.least.is_some() != (state == "absent") || c.least == Some(0) {
                return bad("`least`, 1 or more, goes with absent and only with it".into());
            }
        }
    }
    for (kind, list, empty) in [("listener", "listeners", order.listeners.is_empty()), ("connection", "connections", order.connections.is_empty())] {
        let watched = order.watchpoints.iter().any(|w| w.source == kind);
        if watched == empty {
            return Err(if watched { format!("a watchpoint on `{kind}` needs `{list}`: what to watch") }
                       else { format!("`{list}` needs a watchpoint on `{kind}`: nothing would be said about them") });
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
