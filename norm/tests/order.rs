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
fn a_state_hits_once_it_has_lasted_and_says_when_it_ends() {
    let order: Order = serde_json::from_str(r#"{
      "version": 3, "settings": {"interval_s": 60, "learn_s": 1200},
      "listeners": [{"unit": "app.service", "at": "0.0.0.0:8000", "hold_s": 30, "why": "a restart takes 10 s"},
                    {"unit": "db.service", "at": "*:5432", "hold_s": 0, "why": "it is never restarted"}],
      "watchpoints": [{"id": "ports", "source": "listener", "key": ["unit", "at"], "measure": "state", "trigger": {"state": ["closed"]}}]
    }"#).unwrap();
    let mut e = Engine::new(order);
    let app = |t, state| obs(t, "listener", &[("unit", "app.service"), ("at", "0.0.0.0:8000"), ("state", state)], None);
    let db = |t, state| obs(t, "listener", &[("unit", "db.service"), ("at", "*:5432"), ("state", state)], None);
    let said = |hits: Vec<Hit>| hits.into_iter().map(|h| {
        assert_eq!((h.trigger.as_str(), h.watchpoint.as_str()), ("state", "ports"));
        (h.key["unit"].clone(), h.t, h.change.unwrap(), h.by.unwrap())
    }).collect::<Vec<_>>();
    let hit = |unit: &str, t, change: &str, by| (format!("{unit}.service"), t, change.to_string(), by);

    assert_eq!(said(e.observe(&app(0, "listening"))), []);
    assert_eq!(e.due_at(), None);
    // A restart: shorter than hold_s, so neither its start nor its end is said.
    assert_eq!(said(e.observe(&app(100, "closed"))), []);
    assert_eq!(e.due_at(), Some(130));
    assert_eq!(said(e.due(129)), []);
    assert_eq!(said(e.observe(&app(129, "listening"))), []);
    assert_eq!((e.due_at(), said(e.due(500))), (None, vec![]));
    // It stays closed. Learning does not hold it back, and an interval does not say it again.
    assert_eq!(said(e.observe(&app(600, "closed"))), []);
    assert_eq!(said(e.observe(&app(610, "closed"))), [], "the time counts from the first");
    assert_eq!(said(e.due(630)), [hit("app", 630, "closed", 30.0)]);
    assert_eq!((said(e.due(700)), said(e.interval(719)), e.due_at()), (vec![], vec![], None));
    // Each port has a time of its own. With hold_s 0 it is said at once.
    assert_eq!(said(e.observe(&db(720, "closed"))), [hit("db", 720, "closed", 0.0)]);
    assert_eq!(said(e.observe(&db(725, "listening"))), [hit("db", 725, "back", 5.0)]);
    assert_eq!(said(e.observe(&app(900, "listening"))), [hit("app", 900, "back", 300.0)]);
    // Nobody asked in time: the state had lasted, so both are said.
    assert_eq!(said(e.observe(&app(1000, "closed"))), []);
    assert_eq!(said(e.observe(&app(1045, "listening"))), [hit("app", 1045, "closed", 45.0), hit("app", 1045, "back", 45.0)]);
}

#[test]
fn a_state_of_connections_names_the_other_end() {
    let order: Order = serde_json::from_str(r#"{
      "version": 3, "settings": {"interval_s": 60, "learn_s": 1200},
      "connections": [{"unit": "api.service", "to": "db-1:5432", "at": ["10.0.0.1:5432"], "hold_s": 3, "why": "queries take 1 s"}],
      "watchpoints": [{"id": "db", "source": "connection", "key": ["unit", "to"], "measure": "state", "trigger": {"state": ["silent", "lost"]}}]
    }"#).unwrap();
    let mut e = Engine::new(order);
    let mut api = obs(100, "connection", &[("unit", "api.service"), ("to", "db-1:5432"), ("state", "silent"), ("peers", "10.0.0.1")], None);
    (api.since, api.count) = (Some(96), Some(2.0));
    let hits = e.observe(&api);
    assert_eq!(hits.len(), 1);
    assert_eq!((hits[0].change.as_deref(), hits[0].by, hits[0].peers.as_deref(), hits[0].count), (Some("silent"), Some(4.0), Some("10.0.0.1"), Some(2)));
    assert_eq!(e.observe(&obs(110, "connection", &[("unit", "api.service"), ("to", "db-1:5432"), ("state", "fine")], None)), []);
    assert_eq!(e.due_at(), Some(170), "over once a whole interval passed without it");
    let back = &e.due(170)[0];
    assert_eq!((back.change.as_deref(), back.by, back.peers.as_deref()), (Some("back"), Some(14.0), None));
}
