//! An order outside the sensor's bounds is refused, and a flood of hits is cut off and counted.

use norm::bounds::{check, Bounds, Quota, Source};
use norm::{Hit, Order};

const NOW: u64 = 1_800_000_000;
const SOURCES: &[Source] = &[
    Source { name: "log", fields: &["unit", "level"], numeric: false, states: &[] },
    Source { name: "file", fields: &["path", "change"], numeric: false, states: &[] },
    Source { name: "cpu", fields: &[], numeric: true, states: &[] },
    Source { name: "listener", fields: &["unit", "at"], numeric: false, states: &["closed", "absent"] },
    Source { name: "connection", fields: &["unit", "to"], numeric: false, states: &["failing", "silent"] },
];

/// A good order as JSON, with one piece of its text replaced.
fn verdict(from: &str, to: &str) -> Result<(), String> {
    let good = format!(
        r#"{{"version": 1, "owner": "ops", "expires": {}, "logs": [], "settings": {{"interval_s": 60, "learn_s": 1200, "max_keys": 1000}},
            "watchpoints": [
              {{"id": "levels", "source": "log", "key": ["unit"], "measure": "count", "trigger": {{"departure": {{"k": 4}}}}}},
              {{"id": "cpu", "source": "cpu", "measure": "value", "trigger": {{"above": 90}}}}]}}"#, NOW + 86_400);
    assert!(good.contains(from), "{from} is in the order");
    let order: Order = serde_json::from_str(&good.replacen(from, to, 1)).map_err(|e| e.to_string())?;
    check(&order, SOURCES, &Bounds::SENSOR, NOW)
}

#[test]
fn an_order_stays_inside_the_bounds() {
    assert_eq!(verdict("ops", "ops"), Ok(()));
    let far = format!("{}", NOW + 31 * 86_400);
    let soon = format!("{}", NOW + 86_400);
    let key_twice = r#""log", "key": ["unit", "unit", "unit", "unit", "unit"]"#;
    for (from, to, why) in [
        (r#""owner": "ops""#, r#""owner": """#, "owner"),
        (r#""owner": "ops", "#, "", "owner"),
        (soon.as_str(), "1", "expired"),
        (soon.as_str(), far.as_str(), "31 days"),
        (r#""interval_s": 60"#, r#""interval_s": 1"#, "interval_s"),
        (r#""interval_s": 60"#, r#""interval_s": 0"#, "interval_s"),
        (r#""learn_s": 1200"#, r#""learn_s": 0"#, "learn_s"),
        (r#""max_keys": 1000"#, r#""max_keys": 1000000"#, "max_keys"),
        (r#""logs": []"#, r#""logs": ["1","2","3","4","5","6","7","8","9"]"#, "log files"),
        (r#""id": "cpu""#, r#""id": "levels""#, "unique"),
        (r#""source": "cpu""#, r#""source": "shell""#, "no source"),
        (r#""key": ["unit"]"#, r#""key": ["message"]"#, "no field"),
        (r#""log", "key": ["unit"]"#, key_twice, "key fields"),
        (r#""measure": "count""#, r#""measure": "value""#, "measured by"),
        (r#""measure": "count""#, r#""measure": "first_seen""#, "does not fit"),
        (r#""measure": "count""#, r#""measure": {"ratio": {"message": "x"}}"#, "no field"),
        (r#""k": 4"#, r#""k": 0"#, "k above 0"),
        (r#""measure": "count""#, r#""measure": "count", "model": {"seasonal": {"period_s": 604800, "slot_s": 60}}"#, "slots"),
        (r#""measure": "count""#, r#""measure": "count", "model": {"seasonal": {"period_s": 60, "slot_s": 0}}"#, "slots"),
        (r#""measure": "count""#, r#""measure": "count", "run": "rm -rf /""#, "unknown field"),
        (r#""version": 1"#, r#""version": 1, "command": "id""#, "unknown field"),
    ] {
        let e = verdict(from, to).expect_err(to);
        assert!(e.contains(why), "{to}: {e}");
    }
}

#[test]
fn files_are_plain_paths_that_something_watches() {
    let order = |files: &[&str], source: &str| -> Result<(), String> {
        let wp = serde_json::json!({"id": "w", "source": source, "measure": "each", "trigger": {"always": true}});
        let o = serde_json::json!({"version": 1, "owner": "ops", "expires": NOW + 60, "files": files, "watchpoints": [wp]});
        check(&serde_json::from_value(o).unwrap(), SOURCES, &Bounds::SENSOR, NOW)
    };
    assert_eq!(order(&["/etc/app.conf", "/srv/app/current", "/tmpfiles/x"], "file"), Ok(()));
    let long = format!("/{}", "x".repeat(256));
    for (files, source, why) in [
        (&[][..], "file", "needs `files`"),
        (&["/etc/app.conf"], "log", "needs a watchpoint"),
        (&["etc/app.conf"], "file", "plain"), (&["/etc/../root/x"], "file", "plain"), (&["/"], "file", "plain"),
        (&["/etc//x"], "file", "plain"), (&["/etc/x/"], "file", "plain"), (&[&long], "file", "256"),
        (&["/proc/1/environ"], "file", "kernel"), (&["/tmp/x"], "file", "of its own"), (&["/var/tmp/x"], "file", "of its own"),
        (&["/etc/a", "/etc/a"], "file", "twice"), (&["/x"; 129], "file", "number of files"),
    ] {
        let e = order(files, source).expect_err(why);
        assert!(e.contains(why), "{files:?}: {e}");
    }
}

#[test]
fn many_watchpoints_share_the_keys() {
    let wp = |i: usize| format!(r#"{{"id": "w{i}", "source": "log", "measure": "count", "trigger": {{"above": 1}}}}"#);
    let order = |n: usize, keys: usize| -> Order {
        serde_json::from_str(&format!(r#"{{"version": 1, "owner": "ops", "expires": {}, "settings": {{"max_keys": {keys}}}, "watchpoints": [{}]}}"#,
                                      NOW + 60, (0..n).map(wp).collect::<Vec<_>>().join(","))).unwrap()
    };
    let check = |o: &Order| check(o, SOURCES, &Bounds::SENSOR, NOW);
    assert!(check(&order(32, 300)).is_ok());
    assert!(check(&order(33, 1)).unwrap_err().contains("number of watchpoints"));
    assert!(check(&order(32, 1000)).unwrap_err().contains("together"));
}

#[test]
fn a_flood_of_one_watchpoint_is_cut_off_and_counted() {
    let hit = |wp: &str, t: u64| Hit { order: 7, watchpoint: wp.into(), t, trigger: "new".into(), ..Hit::default() };
    let mut q = Quota::new(3);
    let sent = q.pass((0..10).map(|i| hit("flood", i)).collect());
    let shape: Vec<_> = sent.iter().map(|h| (h.trigger.as_str(), h.change.as_deref())).collect();
    assert_eq!(shape, [("new", None), ("new", None), ("new", None), ("quota", Some("reached"))]);
    assert_eq!(q.pass(vec![hit("other", 11)]).len(), 1, "another watchpoint is not silenced");
    assert!(q.interval(7, 3599).is_empty());
    let end = q.interval(7, 3600);
    assert_eq!(end.len(), 1);
    assert_eq!((end[0].watchpoint.as_str(), end[0].change.as_deref(), end[0].count), ("flood", Some("back"), Some(7)));
    assert_eq!(q.pass(vec![hit("flood", 3601)]).len(), 1, "a new hour");
}

#[test]
fn listeners_are_ports_with_a_reason_for_their_time() {
    let good = r#"{"version": 1, "owner": "ops", "expires": EXPIRES,
        "listeners": [{"unit": "app.service", "at": "0.0.0.0:8000", "checks": {"closed": {"hold_s": 30, "why": "a restart takes 10 s"}}}],
        "watchpoints": [{"id": "ports", "source": "listener", "key": ["unit", "at"], "measure": "state", "trigger": {"state": true}}]}"#
        .replace("EXPIRES", &(NOW + 60).to_string());
    let verdict = |from: &str, to: &str| -> Result<(), String> {
        assert!(good.contains(from), "{from} is in the order");
        check(&serde_json::from_str(&good.replacen(from, to, 1)).map_err(|e| e.to_string())?, SOURCES, &Bounds::SENSOR, NOW)
    };
    for at in ["0.0.0.0:8000", "10.0.0.5:8000", "[::]:8000", "[::1]:8000", "*:8000"] {
        assert_eq!(verdict("0.0.0.0:8000", at), Ok(()), "{at}");
    }
    let one = &good[good.find("[{").unwrap() + 1..good.find("}}}],").unwrap() + 3];
    for (from, to, why) in [
        ("0.0.0.0:8000", "8000", "ADDRESS:PORT"),
        ("0.0.0.0:8000", "*:0", "ADDRESS:PORT"),
        ("0.0.0.0:8000", "db-1:5432", "ADDRESS:PORT"),
        (r#""hold_s": 30, "#, "", "hold_s"),
        (r#""hold_s": 30"#, r#""hold_s": 90000"#, "at most"),
        (r#", "why": "a restart takes 10 s""#, "", "why"),
        ("a restart takes 10 s", " ", "`why`"),
        ("app.service", "", "unit"),
        (one, &format!("{one}, {one}"), "twice"),
        (one, "", "needs `listeners`"),
        (r#""listeners": "#, r#""connections": [{"unit": "a", "to": "db:1", "at": ["*:1"], "checks": {"silent": {"hold_s": 1, "why": "x"}}}], "listeners": "#,
         "needs a watchpoint on `connection`"),
        (r#"["unit", "at"]"#, r#"["unit"]"#, "all of"),
        (r#""closed": {"#, r#""gone": {"#, "no such check"),
        (r#""closed": {"#, r#""closed": {"share": 0.5, "#, "`share` goes with failing"),
        (r#""closed": {"#, r#""closed": {"least": 1, "#, "`least`"),
        (r#""closed": {"#, r#""absent": {"#, "`least`"),
        (r#"{"state": true}"#, r#"{"always": true}"#, "does not fit"),
        (r#""measure": "state""#, r#""measure": "each""#, "`state` only"),
        (r#""source": "listener""#, r#""source": "file""#, "needs `files`"),
    ] {
        let e = verdict(from, to).expect_err(to);
        assert!(e.contains(why), "{to}: {e}");
    }
}

#[test]
fn connections_are_named_and_have_addresses() {
    let verdict = |c: serde_json::Value| {
        let mut all = serde_json::json!({"unit": "api.service", "to": "db-2:5432", "at": ["10.0.0.2:5432"], "checks": {"silent": {"hold_s": 5, "why": "queries end at 5 s"}}});
        all.as_object_mut().unwrap().extend(c.as_object().unwrap().clone());
        let o = serde_json::json!({"version": 1, "owner": "ops", "expires": NOW + 60, "connections": [all], "watchpoints": [
            {"id": "db", "source": "connection", "key": ["unit", "to"], "measure": "state", "trigger": {"state": true}}]});
        check(&serde_json::from_value(o).map_err(|e: serde_json::Error| e.to_string())?, SOURCES, &Bounds::SENSOR, NOW)
    };
    assert_eq!(verdict(serde_json::json!({})), Ok(()));
    assert_eq!(verdict(serde_json::json!({"unit": "kernel", "at": ["*:2049", "[fd00::1]:2049"]})), Ok(()));
    assert_eq!(verdict(serde_json::json!({"checks": {"failing": {"hold_s": 60, "share": 0.1, "why": "one of 4 is a quarter"}}})), Ok(()));
    for (c, why) in [(serde_json::json!({"at": []}), "1 to 16"), (serde_json::json!({"at": ["db-2:5432"]}), "ADDRESS:PORT"),
                     (serde_json::json!({"to": ""}), "name"), (serde_json::json!({"checks": {}}), "names nothing"),
                     (serde_json::json!({"checks": {"failing": {"hold_s": 60, "share": 1.5, "why": "x"}}}), "at most 1"),
                     (serde_json::json!({"checks": {"failing": {"hold_s": 1, "share": 0.1, "why": "x"}}}), "at least 2")] {
        let e = verdict(c.clone()).expect_err(why);
        assert!(e.contains(why), "{c}: {e}");
    }
}
