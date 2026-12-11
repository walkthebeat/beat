//! An order run over a few hand-made observations: each trigger reports what it should, and nothing else.

use norm::{Engine, Observation, Order, Report};

const ORDER: &str = r#"{
  "version": 3,
  "settings": {"interval_s": 60, "learn_s": 1200},
  "tripwires": [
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

fn run(feed: impl Fn(u64) -> Vec<Observation>, minutes: u64) -> Vec<Report> {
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
fn each_trigger_reports_its_own_change() {
    let reports = run(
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
    let got: Vec<String> = reports
        .iter()
        .map(|r| format!("{} {} {} {}", r.t / 60, r.tripwire, r.trigger, r.change.clone().unwrap_or_default()))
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
    assert_eq!(got.len(), want.len(), "unexpected reports: {got:#?}");
    let config = reports.iter().find(|r| r.tripwire == "config").unwrap();
    assert_eq!((config.who.as_deref(), config.count), (Some("sam"), Some(1)));
}
