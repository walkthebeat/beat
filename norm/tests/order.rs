//! An order run over a few hand-made observations: each trigger hits what it should, and nothing else.

use norm::{Engine, Observation, Order, Hit};

const ORDER: &str = r#"{
  "version": 3,
  "settings": {"interval_s": 60, "learn_s": 1200},
  "watchpoints": [
    {"id": "templates", "source": "app-log", "key": ["template"], "measure": "first_seen", "trigger": {"new": true}},
    {"id": "config", "source": "etc", "key": ["path"], "measure": "each", "trigger": {"always": true}},
    {"id": "levels", "source": "app-log", "key": ["level"], "measure": "count",
     "trigger": {"departure": {"k": 4, "floor": 5}}},
    {"id": "errors", "source": "app-log", "measure": {"ratio": {"level": "ERROR"}}, "model": "level",
     "trigger": {"above": 0.2}},
    {"id": "fds", "source": "fds", "measure": "value", "trigger": {"above": 900}},
    {"id": "oom", "source": "kernel", "key": ["unit"], "measure": "count", "model": "sparse",
     "trigger": {"departure": {}}}
  ]
}"#;

fn obs(t: u64, source: &str, fields: &[(&str, &str)], value: Option<f64>) -> Observation {
    let fields = fields.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    Observation { t, source: source.into(), fields, value, ..Observation::default() }
}

fn run(feed: impl Fn(u64) -> Vec<Observation>, minutes: u64) -> Vec<Hit> {
    let order: Order = serde_json::from_str(ORDER).unwrap();
    let mut engine = Engine::new(order);
    let mut out = Vec::new();
    for m in 0..minutes {
        for o in feed(m * 60) {
            out.extend(engine.observe(&o));
        }
        out.extend(engine.interval(m * 60 + 59));
    }
    out
}

#[test]
fn each_trigger_hits_on_its_own_change() {
    let hits = run(
        |t| {
            let m = t / 60;
            let mut v = Vec::new();
            for _ in 0..10 {
                v.push(obs(t, "app-log", &[("level", "INFO"), ("template", "order # created")], None));
            }
            if m == 100 {
                v.push(obs(t, "app-log", &[("level", "ERROR"), ("template", "pool exhausted")], None));
                v.push(obs(t, "etc", &[("path", "/etc/app.ini"), ("who", "sam")], None));
            }
            if (110..113).contains(&m) {
                for _ in 0..30 {
                    v.push(obs(t, "app-log", &[("level", "ERROR"), ("template", "pool exhausted")], None));
                }
            }
            v.push(obs(t, "fds", &[], Some(if m >= 150 { 950.0 } else { 300.0 })));
            if m == 170 {
                v.push(obs(t, "kernel", &[("unit", "app.service")], None));
            }
            v
        },
        200,
    );
    let got: Vec<String> = hits
        .iter()
        .map(|r| format!("{} {} {} {}", r.t / 60, r.watchpoint, r.trigger, r.change.clone().unwrap_or_default()))
        .collect();
    let want = [
        "100 templates new ",   // a template never seen
        "100 config always ",   // every config change, with who
        "100 levels departure up",  // ERROR appears after learning: its first line is a change (sparse count)
        "101 levels departure back",
        "110 levels departure up",
        "110 errors above crossed",
        "113 levels departure back",
        "113 errors above back",
        "150 fds above crossed",
        "170 oom departure up", // the first kill, long after the order started
        "171 oom departure back",
    ];
    for w in want {
        assert!(got.iter().any(|g| g == w), "missing {w:?} in {got:#?}");
    }
    assert_eq!(got.len(), want.len(), "unexpected hits: {got:#?}");
    let config = hits.iter().find(|r| r.watchpoint == "config").unwrap();
    assert_eq!((config.who.as_deref(), config.count), (Some("sam"), Some(1)));
}

#[test]
fn each_interval_says_what_each_series_measured_and_what_was_expected() {
    let order: Order = serde_json::from_str(ORDER).unwrap();
    let mut engine = Engine::new(order);
    let mut at = |engine: &mut Engine, m: u64, errors: usize| {
        let t = m * 60;
        for _ in 0..10 {
            engine.observe(&obs(t, "app-log", &[("level", "INFO"), ("template", "order # created")], None));
        }
        for _ in 0..errors {
            engine.observe(&obs(t, "app-log", &[("level", "ERROR"), ("template", "pool exhausted")], None));
        }
        engine.interval(t + 59);
        engine.points().to_vec()
    };
    let first = at(&mut engine, 0, 0);
    let info = first.iter().find(|p| p.watchpoint == "levels" && p.key["level"] == "INFO").unwrap();
    assert_eq!((info.x, info.expected, info.since), (10.0, None, None), "nothing is expected while it learns");
    for m in 1..100 {
        at(&mut engine, m, 0);
    }
    let quiet = at(&mut engine, 100, 0);
    let info = quiet.iter().find(|p| p.watchpoint == "levels" && p.key["level"] == "INFO").unwrap();
    assert_eq!((info.x, info.expected, info.since), (10.0, Some(10.0), None));
    let burst = at(&mut engine, 101, 30);
    let error = burst.iter().find(|p| p.watchpoint == "levels" && p.key["level"] == "ERROR").unwrap();
    assert_eq!((error.x, error.since), (30.0, Some(101 * 60 + 59)), "a departure says since when");
    let share = burst.iter().find(|p| p.watchpoint == "errors").unwrap();
    assert_eq!(share.x, 0.75);
    let still = at(&mut engine, 102, 30);
    let error = still.iter().find(|p| p.watchpoint == "levels" && p.key["level"] == "ERROR").unwrap();
    assert_eq!(error.since, Some(101 * 60 + 59), "and keeps saying it while it lasts");
}

#[test]
fn a_state_hits_once_and_so_does_its_end() {
    let order: Order = serde_json::from_str(r#"{
      "version": 3, "settings": {"interval_s": 60, "learn_s": 1200},
      "connections": [{"unit": "api.service", "to": "db-1:5432", "at": ["10.0.0.1:5432"],
                       "checks": {"silent": {"hold_s": 3, "why": "queries take 1 s"}, "failing": {"hold_s": 9, "share": 0.1, "why": "one of 4"}}}],
      "watchpoints": [{"id": "db", "source": "connection", "key": ["unit", "to"], "measure": "state", "trigger": {"state": true}}]
    }"#).unwrap();
    let mut e = Engine::new(order);
    let api = |t, state, since| {
        let mut o = obs(t, "connection", &[("unit", "api.service"), ("to", "db-1:5432"), ("state", state), ("peers", "10.0.0.1")], None);
        (o.since, o.count) = (since, Some(2.0));
        o
    };
    assert_eq!(e.observe(&api(10, "fine", None)), []);
    // Learning does not hold it back.
    let hits = e.observe(&api(100, "silent", Some(96)));
    assert_eq!(hits.len(), 1);
    assert_eq!((hits[0].trigger.as_str(), hits[0].change.as_deref(), hits[0].by, hits[0].peers.as_deref(), hits[0].count),
               ("state", Some("silent"), Some(4.0), Some("10.0.0.1"), Some(2)));
    assert_eq!((e.observe(&api(101, "silent", Some(97))), e.interval(109)), (vec![], vec![]), "said once");
    let mut failing = api(105, "failing", Some(90));
    failing.value = Some(0.25);
    failing.fields.insert("outcome".into(), "refused".into());
    let also = &e.observe(&failing)[0];
    assert_eq!((also.change.as_deref(), also.outcome.as_deref(), also.share), (Some("failing"), Some("refused"), Some(0.25)), "another thing is wrong too");
    assert_eq!((e.observe(&api(110, "fine", None)), e.due(169)), (vec![], vec![]));
    assert_eq!(e.due_at(), Some(170), "over once a whole interval passed without it");
    let back = &e.due(170)[0];
    assert_eq!((back.change.as_deref(), back.by, back.peers.as_deref()), (Some("back"), Some(20.0), None));
    assert_eq!((e.due_at(), e.due(500)), (None, vec![]));
}

/// An hourly job that is always harmless is left out by name, and the rest of the source still counts.
#[test]
fn what_an_order_excepts_is_not_seen() {
    let order = |but: &str| -> Order {
        serde_json::from_str(&format!(r#"{{"version": 1, "owner": "x", "expires": 90000, "settings": {{"learn_s": 60}}, "watchpoints": [
            {{"id": "lines", "source": "log", "key": ["level"], "except": {but}, "measure": "each", "trigger": {{"always": true}}}}]}}"#)).unwrap()
    };
    let mut engine = Engine::new(order(r#"{"unit": ["cron.service"]}"#));
    for unit in ["cron.service", "cron.service", "api.service"] {
        engine.observe(&obs(10, "log", &[("unit", unit), ("level", "info")], None));
    }
    assert_eq!(engine.interval(60)[0].count, Some(1));
    let sources = [norm::bounds::Source { name: "log", fields: &["unit", "level"], numeric: false, states: &[] }];
    let check = |but: &str| norm::bounds::check(&order(but), &sources, &norm::bounds::Bounds::SENSOR, 0);
    assert_eq!(check(r#"{"unit": ["cron.service"]}"#), Ok(()));
    assert!(check(r#"{"host": ["a"]}"#).unwrap_err().contains("no field"));
    assert!(check(r#"{"unit": []}"#).unwrap_err().contains("except"));
}

#[test]
fn an_address_may_leave_its_port_open() {
    use norm::address;
    let ip = |s: &str| Some(s.parse().unwrap());
    assert_eq!(["*:*", "0.0.0.0:*", "[::]:*", "*:80", "[fd99::1]:80"].map(address),
               [Some((None, 0)), Some((ip("0.0.0.0"), 0)), Some((ip("::"), 0)), Some((None, 80)), Some((ip("fd99::1"), 80))]);
    assert_eq!(["*", "*:0", "10.0.0.1", "10.0.0.1:0", "web:80", "fd99::1:80", "10.0.0.1:**"].map(address), [None; 7]);
    let source = norm::bounds::Source { name: "connection", fields: &["unit", "to"], numeric: false, states: &["failing"] };
    let check = |unit: &str| {
        let order: Order = serde_json::from_str(&format!(r#"{{"version": 1, "owner": "x", "expires": 90000,
            "connections": [{{"unit": "{unit}", "to": "any", "at": ["*:*"], "checks": {{"failing": {{"hold_s": 9, "why": "x"}}}}}}],
            "watchpoints": [{{"id": "peers", "source": "connection", "key": ["unit", "to"], "measure": "state", "trigger": {{"state": true}}}}]}}"#)).unwrap();
        norm::bounds::check(&order, &[source], &norm::bounds::Bounds::SENSOR, 0)
    };
    assert_eq!(check("app.service"), Ok(()));
    assert!(check("kernel").unwrap_err().contains("systemd unit"));
}
