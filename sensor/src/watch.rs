//! The watcher: runs standing orders on the host's own sources with norm's engine and writes the hits.
//!
//!   beat-sensor watch-run --order FILE --journalctl PATH --tail PATH [--exec] [--files PIPE] [--sockets PIPE] [--observations FILE] [--series DIR]
//!
//! `beat-sensor watch` starts it in its sandbox (watch_unit.rs); it is not for running by hand. Hits go to stdout, one
//! JSON line each (norm's `Hit`). With `--exec`, execsnoop's lines come in on stdin, from a unit of its own. With
//! `--observations`, everything it saw is appended to FILE too, one JSON line each, so a real host can be replayed
//! through norm offline (`norm/examples/run.rs`). With `--series`, each interval's value of every series, and what its
//! model expected, goes to DIR for the last two hours (`Series`): what a question reads to say what a series did since
//! a hit (beat's series-since pack). The sensor starts it for the order it holds and sends the hits (orders.rs).
//!
//! Sources, each observation tagged with the source's name, which is what an order's watchpoints name:
//!   log          every journal entry: unit, level, template (each token holding a digit, and quoted text, masked)
//!                each log file the order names too, followed across rotation: unit is its path, level the first level named
//!   oom          the kernel killing a process for memory: process
//!   login        sshd accepting a login: user, method, from
//!   unit-exit    systemd's word on a unit's main process: unit, result
//!   exec         a program started (execsnoop): program, user (the login user, kept through sudo), unit (`user`
//!                for a user's own slice); never its arguments, which may hold secrets
//!   file         a file the order names changed (watch_files.rs, outside this sandbox): path, change; never its content
//!   listener     the state of a port the order names (sockwatch, through watch_sockets.rs): unit, at
//!   connection   the state of a service's connections to something the order names (the same): unit, to
//!   cpu, memory  each interval, the host's busy and used share, in percent
//!   unit-memory  each interval, each system service's memory, in MiB: unit
//!   io           each interval, each disk's reads and writes, in MiB a second: device
//! The fields carry names and templates, never a value read from a file; what leaves is the engine's hit, which says
//! where, when and by how much, with a template as its hash (`egress`). What the watcher's own children do,
//! and the sensor's units (`ours`: a question runs programs, and a check for secret files every few minutes is a new unit
//! each time), is marked `own` and dropped by the engine. So is what systemd and the kernel say of the image that they run
//! from, attached anew for each (`attached`).
//!
//! A source that ends, ends the watcher: one that went on without it would be quietly blind.
//!
//! Model state is not kept across a restart: a restarted watcher learns again for the order's `learn_s`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use norm::bounds::{Bounds, Quota, Source};
use norm::{Engine, Observation, Order};
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;

/// The sources' names and fields: what an order's watchpoints may use (norm::bounds).
pub const SOURCES: &[Source] = &[
    Source { name: "log", fields: &["unit", "level", "template"], numeric: false, states: &[] },
    Source { name: "oom", fields: &["process"], numeric: false, states: &[] },
    Source { name: "login", fields: &["user", "method", "from"], numeric: false, states: &[] },
    Source { name: "unit-exit", fields: &["unit", "result"], numeric: false, states: &[] },
    Source { name: "exec", fields: &["program", "user", "unit"], numeric: false, states: &[] },
    Source { name: "file", fields: &["path", "change"], numeric: false, states: &[] },
    Source { name: "listener", fields: &["unit", "at"], numeric: false, states: crate::watch_sockets::LISTENER },
    Source { name: "connection", fields: &["unit", "to"], numeric: false, states: crate::watch_sockets::CONNECTION },
    Source { name: "cpu", fields: &[], numeric: true, states: &[] },
    Source { name: "memory", fields: &[], numeric: true, states: &[] },
    Source { name: "unit-memory", fields: &["unit"], numeric: true, states: &[] },
    Source { name: "io", fields: &["device"], numeric: true, states: &[] },
];
/// A field longer than this is cut, so that a key costs a known amount of memory: whoever runs a program or writes a
/// log line chooses its length.
const FIELD_MAX: usize = 256;
/// A source's line longer than this is cut, for the same reason.
const LINE_MAX: usize = 64 << 10;

/// Where a question sees the watcher's series directory (main.rs binds it read-only into every question's unit).
pub const SERIES_SEEN: &str = "/run/beat-series";
/// How far back the series files reach at least: the hour before this one, whole (`Series`). The heartbeat says it.
pub const SERIES_KEPT_S: u64 = 3600;

/// How the line starts that says the watcher is up: the sensor waits for it (orders.rs).
pub const STARTED: &str = "watch: order";

/// The order in a file, when it is one this sensor runs.
pub fn read_order(path: &Path) -> anyhow::Result<Order> {
    let order: Order = serde_json::from_str(&std::fs::read_to_string(path)
        .with_context(|| format!("reading {}", path.display()))?)
        .with_context(|| format!("{} is not an order", path.display()))?;
    norm::bounds::check(&order, SOURCES, &Bounds::SENSOR, now()).map_err(|e| anyhow::anyhow!("order refused: {e}"))?;
    Ok(order)
}

pub async fn run(argv: &[String]) -> anyhow::Result<()> {
    let (mut order_path, mut journalctl, mut tail, mut keep, mut exec) = (None, None, None, None::<PathBuf>, false);
    let (mut series_dir, mut files, mut sockets) = (None::<PathBuf>, None::<PathBuf>, None::<PathBuf>);
    let mut it = argv.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().map(PathBuf::from).with_context(|| format!("{a} needs a value"));
        match a.as_str() {
            "--order" => order_path = Some(val()?),
            "--journalctl" => journalctl = Some(val()?),
            "--tail" => tail = Some(val()?),
            "--observations" => keep = Some(val()?),
            "--series" => series_dir = Some(val()?),
            "--files" => files = Some(val()?),
            "--sockets" => sockets = Some(val()?),
            "--exec" => exec = true,
            _ => anyhow::bail!("watch-run: unknown argument {a}: `beat-sensor watch` starts it"),
        }
    }
    let order = read_order(&order_path.context("--order is required")?)?; // again: this process trusts only itself
    let (version, expires, step) = (order.version, order.expires, order.settings.interval_s);
    let logs = order.logs.clone();
    eprintln!("{STARTED} {version} of {} with {} watchpoints, interval {step} s, until {expires}", order.owner, order.watchpoints.len());
    let mut engine = Engine::new(order);
    let mut quota = Quota::new(Bounds::SENSOR.hits_per_hour);

    let (tx, mut rx) = mpsc::channel::<Observation>(4096);
    let (end, mut ended) = mpsc::channel::<String>(1);
    let mut own: HashSet<u32> = [std::process::id()].into();
    let mut children = Vec::new();

    let mut journal = Command::new(journalctl.context("--journalctl is required")?);
    journal.args(["--follow", "--output", "json", "--lines", "0"]);
    let child = spawn_lines(journal, tx.clone(), end.clone(), journal_entry).context("starting journalctl")?;
    own.extend(child.id());
    children.push(child);

    let tail = tail.context("--tail is required")?;
    for path in logs {
        let mut c = Command::new(&tail);
        c.args(["-n", "0", "-F", "--", &path]);
        let child = spawn_lines(c, tx.clone(), end.clone(), move |line, t| vec![log_line(&path, line, t)])
            .context("starting tail")?;
        own.extend(child.id());
        children.push(child);
    }
    if exec {
        // Not tokio's stdin: its blocked read would keep the process from ending with its order.
        let pipe = tokio::net::unix::pipe::Receiver::from_owned_fd(std::io::stdin().as_fd().try_clone_to_owned()?)?;
        tokio::spawn(lines(pipe, "execsnoop".into(), tx.clone(), end.clone(), exec_line));
    }

    for (p, name, parse) in [(files, "file", file_line as fn(&str, u64) -> Vec<Observation>), (sockets, "sockets", socket_line)] {
        let Some(p) = p else { continue };
        // `beat-sensor watch` has it open for writing already, so its end is the end of the looking.
        let pipe = tokio::net::unix::pipe::OpenOptions::new().open_receiver(&p).with_context(|| p.display().to_string())?;
        tokio::spawn(lines(pipe, name.into(), tx.clone(), end.clone(), parse));
    }

    let mut keep = match keep {
        Some(p) => Some(std::io::BufWriter::new(std::fs::OpenOptions::new().create(true).append(true).open(&p)
            .with_context(|| format!("opening {}", p.display()))?)),
        None => None,
    };
    let mut series = series_dir.map(|d| Series { dir: d, hour: None, file: None });
    let mut out = std::io::stdout();
    let mut sampler = Sampler::default();
    sampler.sample(now()); // the first deltas start here
    let mut close = (now() / step + 1) * step;
    loop {
        if now() >= expires {
            eprintln!("watch: the order {version} has expired");
            return Ok(());
        }
        let next = close.min(expires).min(engine.due_at().unwrap_or(u64::MAX));
        let wait = Duration::from_secs(next.saturating_sub(now()));
        tokio::select! {
            got = rx.recv() => {
                let Some(mut obs) = got else { continue };
                obs.own = obs.own || obs.fields.get("pid").and_then(|p| p.parse().ok())
                    .is_some_and(|p: u32| own.contains(&p))
                    || obs.fields.get("ppid").and_then(|p| p.parse().ok()).is_some_and(|p: u32| own.contains(&p));
                obs.fields.remove("pid");
                obs.fields.remove("ppid");
                record(&mut keep, &obs)?;
                emit(&mut out, quota.pass(engine.observe(&obs)))?;
            }
            Some(source) = ended.recv() => anyhow::bail!("the source {source} ended"),
            _ = tokio::time::sleep(wait) => {
                emit(&mut out, quota.pass(engine.due(now())))?;
                if now() < close {
                    continue; // a state's time, or the order's end, comes before the interval's
                }
                for obs in sampler.sample(close - 1) {
                    record(&mut keep, &obs)?;
                    emit(&mut out, quota.pass(engine.observe(&obs)))?;
                }
                emit(&mut out, quota.pass(engine.interval(close)))?;
                if let Some(s) = series.as_mut() {
                    s.write(close, engine.points())?;
                }
                emit(&mut out, quota.interval(version, close))?;
                if let Some(k) = keep.as_mut() {
                    k.flush()?;
                }
                close += step;
            }
        }
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn emit(out: &mut std::io::Stdout, hits: Vec<norm::Hit>) -> anyhow::Result<()> {
    for mut h in hits {
        egress(&mut h);
        writeln!(out, "{}", serde_json::to_string(&h)?)?;
    }
    out.flush()?;
    Ok(())
}

/// A template is free text from a log line, and a line may carry what it should not (sudo logs whole command
/// lines): it leaves the host as a hash (`norm::template::hash`), which an investigation traces back to the lines
/// with a probe (drain's `--hash`). The observations file, on the host, keeps the text.
fn egress(hit: &mut norm::Hit) {
    if let Some(t) = hit.key.get_mut("template") {
        *t = norm::template::hash(t);
    }
}

/// The last two hours of every series: one line per interval, `{"t", "points": [norm::Point...]}`, in two files of an
/// hour each (`a.jsonl` for even hours, `b.jsonl` for odd), the older one emptied when its hour comes again. So the
/// files never hold more than two hours, and their size is bounded by the order's keys.
struct Series {
    dir: PathBuf,
    hour: Option<u64>,
    file: Option<std::io::BufWriter<std::fs::File>>,
}

impl Series {
    fn write(&mut self, t: u64, points: &[norm::Point]) -> anyhow::Result<()> {
        let hour = t / 3600;
        if self.hour != Some(hour) || self.file.is_none() {
            let path = self.dir.join(if hour % 2 == 0 { "a.jsonl" } else { "b.jsonl" });
            let f = std::fs::OpenOptions::new().create(true).write(true).truncate(true).open(&path)
                .with_context(|| format!("opening {}", path.display()))?;
            (self.hour, self.file) = (Some(hour), Some(std::io::BufWriter::new(f)));
        }
        let mut points = points.to_vec();
        for p in &mut points {
            if let Some(t) = p.key.get_mut("template") {
                *t = norm::template::hash(t); // as in a hit: a question that needs the text finds it by the hash
            }
        }
        let f = self.file.as_mut().expect("opened above");
        writeln!(f, "{}", serde_json::json!({"t": t, "points": points}))?;
        f.flush()?;
        Ok(())
    }
}

fn record(keep: &mut Option<std::io::BufWriter<std::fs::File>>, obs: &Observation) -> anyhow::Result<()> {
    if let Some(k) = keep.as_mut() {
        writeln!(k, "{}", serde_json::to_string(obs)?)?;
    }
    Ok(())
}

/// Runs a source's program and turns each line of its output into observations, until it ends.
fn spawn_lines(mut cmd: Command, tx: mpsc::Sender<Observation>, end: mpsc::Sender<String>,
    parse: impl Fn(&str, u64) -> Vec<Observation> + Send + 'static) -> std::io::Result<tokio::process::Child> {
    cmd.stdout(std::process::Stdio::piped()).stdin(std::process::Stdio::null()).kill_on_drop(true);
    let name = format!("{:?}", cmd.as_std().get_program());
    let mut child = cmd.spawn()?;
    tokio::spawn(lines(child.stdout.take().expect("piped"), name, tx, end, parse));
    Ok(child)
}

async fn lines(from: impl AsyncRead + Unpin, name: String, tx: mpsc::Sender<Observation>, end: mpsc::Sender<String>,
    parse: impl Fn(&str, u64) -> Vec<Observation>) {
    let mut from = BufReader::new(from);
    while let Some(line) = next_line(&mut from).await {
        for obs in parse(&line, now()) {
            if tx.send(obs).await.is_err() {
                return;
            }
        }
    }
    let _ = end.send(name).await;
}

/// The next line, its first LINE_MAX bytes; None at the end.
pub async fn next_line(from: &mut (impl AsyncBufRead + Unpin)) -> Option<String> {
    let mut line = Vec::new();
    let mut any = false;
    loop {
        let buf = from.fill_buf().await.ok()?;
        if buf.is_empty() {
            return any.then(|| String::from_utf8_lossy(&line).into_owned());
        }
        any = true;
        let stop = buf.iter().position(|b| *b == b'\n');
        let part = &buf[..stop.unwrap_or(buf.len())];
        line.extend_from_slice(&part[..part.len().min(LINE_MAX - line.len())]);
        let used = stop.map_or(buf.len(), |n| n + 1);
        from.consume(used);
        if stop.is_some() {
            return Some(String::from_utf8_lossy(&line).into_owned());
        }
    }
}

fn obs(t: u64, source: &str, fields: &[(&str, String)]) -> Observation {
    Observation {
        t,
        source: source.into(),
        fields: fields.iter().map(|(k, v)| (k.to_string(), v[..v.floor_char_boundary(FIELD_MAX)].to_string())).collect(),
        ..Default::default()
    }
}

/// Whether a system unit is the sensor's: itself, or one it starts under a name of its own (runner.rs, capture.rs,
/// watch_unit.rs). For names that systemd vouches for, of system units only: root alone can make one, and whoever is
/// root can stop the sensor. Any user can give a unit of their own such a name, or write one into a log entry.
fn ours(unit: &str) -> bool {
    let Some(name) = unit.strip_suffix(".service") else { return false };
    ["beat-sensor", "beat-watch", "beat-watch-exec"].contains(&name)
        || ["beat-question-", "beat-secret-walk-", "beat-capture-"].iter().any(|p| name.strip_prefix(p)
            .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit() || b == b'-')))
}

/// Whether an entry says that a disk image was attached. Where the sensor is installed from an image, each question is a unit
/// with that image (MountImages=): systemd first makes sure of three kernel modules, a unit each, and the kernel names the
/// loop device. That is ten lines a question, none of which names the question. Another program's image says the same and is
/// left out with them; what it runs is still seen.
fn attached(kernel: bool, pid: &str, about: Option<&str>, message: &str) -> bool {
    if kernel {
        return message.strip_prefix("loop").and_then(|m| m.split_once(": detected capacity change from 0 to "))
            .is_some_and(|(n, _)| n.bytes().all(|b| b.is_ascii_digit()));
    }
    pid == "1" && matches!(about, Some("modprobe@loop.service" | "modprobe@dm_mod.service" | "modprobe@dm_verity.service"))
}

/// A login session's unit has a number for a name, so each would be a new one.
fn unit_name(unit: String) -> String {
    let number = unit.strip_prefix("session-").and_then(|u| u.strip_suffix(".scope"));
    if number.is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric())) { "session-<*>.scope".into() } else { unit }
}

const LEVELS: [&str; 8] = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"];

/// One journal entry (`journalctl -o json`): a `log` observation, and an `oom`, `login` or `unit-exit` one when the
/// entry says so.
fn journal_entry(line: &str, received: u64) -> Vec<Observation> {
    let Ok(e) = serde_json::from_str::<Value>(line) else { return Vec::new() };
    let field = |k: &str| -> Option<String> {
        match e.get(k)? {
            Value::String(s) => Some(s.clone()),
            // binary fields come as arrays of bytes
            Value::Array(b) => Some(String::from_utf8_lossy(
                &b.iter().filter_map(|x| x.as_u64().map(|x| x as u8)).collect::<Vec<u8>>()).into_owned()),
            _ => None,
        }
    };
    let t = field("__REALTIME_TIMESTAMP").and_then(|us| us.parse::<u64>().ok()).map_or(received, |us| us / 1_000_000);
    let message = field("MESSAGE").unwrap_or_default();
    let kernel = field("_TRANSPORT").as_deref() == Some("kernel");
    let unit = unit_name(field("_SYSTEMD_UNIT").or_else(|| field("SYSLOG_IDENTIFIER"))
        .unwrap_or_else(|| if kernel { "kernel".into() } else { "-".into() }));
    let level = field("PRIORITY").and_then(|p| p.parse::<usize>().ok()).and_then(|p| LEVELS.get(p).copied())
        .unwrap_or("info");
    let pid = field("_PID").unwrap_or_default();
    // Written by one of the sensor's units, or by systemd (always process 1) about one.
    let own = field("_SYSTEMD_UNIT").is_some_and(|u| ours(&u)) || (pid == "1" && field("UNIT").is_some_and(|u| ours(&u)))
        || attached(kernel, &pid, field("UNIT").as_deref(), &message);
    let mut out = vec![obs(t, "log", &[("unit", unit.clone()), ("level", level.into()),
                                       ("template", template(&message)), ("pid", pid)])];
    if kernel {
        // "Out of memory: Killed process 1234 (java) total-vm:..."
        if let Some(rest) = message.split("Killed process ").nth(1) {
            if let Some(name) = rest.split_once('(').and_then(|(_, r)| r.split_once(')')).map(|(n, _)| n) {
                out.push(obs(t, "oom", &[("process", name.into())]));
            }
        }
    }
    if unit.starts_with("sshd") || field("SYSLOG_IDENTIFIER").is_some_and(|s| s.starts_with("sshd")) {
        // "Accepted publickey for deploy from 203.0.113.50 port 51234 ssh2: ED25519 SHA256:..."
        let w: Vec<&str> = message.split_whitespace().collect();
        if let ["Accepted", method, "for", user, "from", from, ..] = w[..] {
            out.push(obs(t, "login", &[("user", user.into()), ("method", method.into()), ("from", from.into()),
                                       ("who", user.into())]));
        }
    }
    if let Some(subject) = field("UNIT").or_else(|| field("USER_UNIT")) {
        let result = if let Some(r) = message.split("Main process exited, ").nth(1) {
            // "code=exited, status=1/FAILURE"
            Some(r.replace("code=", "").replace(" status=", "").replace(',', "/"))
        } else if let Some(r) = message.split("Failed with result '").nth(1) {
            Some(format!("failed:{}", r.trim_end_matches(['\'', '.'])))
        } else if message.ends_with("Deactivated successfully.") {
            Some("deactivated".into())
        } else {
            None
        };
        if let Some(result) = result {
            out.push(obs(t, "unit-exit", &[("unit", unit_name(subject)), ("result", result)]));
        }
    }
    out.iter_mut().for_each(|o| o.own = own);
    out
}

/// A line of a followed log file. Its level is the first word of its first eight that names one; `info` without any.
fn log_line(path: &str, line: &str, t: u64) -> Observation {
    let level = line.split_whitespace().take(8).find_map(|w| {
        match w.trim_matches(|c: char| !c.is_ascii_alphabetic()).to_ascii_uppercase().as_str() {
            "EMERG" | "FATAL" | "PANIC" => Some("emerg"),
            "CRITICAL" | "CRIT" => Some("crit"),
            "ERROR" | "ERR" => Some("err"),
            "WARNING" | "WARN" => Some("warning"),
            "NOTICE" => Some("notice"),
            "INFO" => Some("info"),
            "DEBUG" => Some("debug"),
            _ => None,
        }
    }).unwrap_or("info");
    obs(t, "log", &[("unit", path.into()), ("level", level.into()), ("template", template(line))])
}

use norm::template::template;

/// One line of `execsnoop -U --max-args 1`: "UID PCOMM PID PPID RET ARGS", ARGS being the program's path and "...".
fn exec_line(line: &str, t: u64) -> Vec<Observation> {
    let w: Vec<&str> = line.split_whitespace().collect();
    let (Some(uid), Some(pid), Some(ppid), Some(ret)) = (
        w.first().and_then(|s| s.parse::<u32>().ok()),
        w.get(2).and_then(|s| s.parse::<u32>().ok()),
        w.get(3).and_then(|s| s.parse::<u32>().ok()),
        w.get(4).and_then(|s| s.parse::<i32>().ok()),
    ) else {
        return Vec::new(); // the header, "lost N events"
    };
    if ret != 0 {
        return Vec::new();
    }
    let program = program_name(w.get(5).copied().unwrap_or("-"));
    // The login user (kept through sudo) when the process still exists; its own user otherwise.
    let login = std::fs::read_to_string(format!("/proc/{pid}/loginuid")).ok()
        .and_then(|s| s.trim().parse::<u32>().ok()).filter(|&u| u != u32::MAX);
    let user = user_name(login.unwrap_or(uid));
    let cgroup = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
    let unit = if cgroup.is_empty() { "-".into() } else { unit_of(&cgroup) };
    let own = in_ours(&cgroup);
    vec![Observation { own, ..obs(t, "exec", &[("program", program), ("user", user.clone()), ("unit", unit), ("who", user),
                          ("pid", pid.to_string()), ("ppid", ppid.to_string())]) }]
}

/// One change of a watched file, as watch_files.rs writes it.
fn file_line(line: &str, t: u64) -> Vec<Observation> {
    let Ok(e) = serde_json::from_str::<Value>(line) else { return Vec::new() };
    let field = |k: &str| e[k].as_str().unwrap_or("-").to_string();
    vec![obs(t, "file", &[("path", field("path")), ("change", field("change"))])]
}

/// What is wrong with a port or with a service's connections, as watch_sockets.rs writes it.
fn socket_line(line: &str, t: u64) -> Vec<Observation> {
    let Ok(e) = serde_json::from_str::<Value>(line) else { return Vec::new() };
    let field = |k: &str| e[k].as_str().filter(|v| !v.is_empty()).map(String::from);
    let (source, name) = if e["source"] == "listener" { ("listener", "at") } else { ("connection", "to") };
    let mut o = obs(t, source, &[]);
    for (to, from) in [("unit", "unit"), (name, "name"), ("state", "state"), ("peers", "peers"), ("outcome", "outcome"), ("processes", "processes")] {
        o.fields.extend(field(from).map(|v| (to.to_string(), v)));
    }
    (o.since, o.count, o.value) = (e["since"].as_u64(), e["count"].as_f64(), e["share"].as_f64());
    vec![o]
}

/// Whether a process is in one of the sensor's units, from /proc/PID/cgroup.
fn in_ours(cgroup: &str) -> bool {
    cgroup.lines().find_map(|l| l.strip_prefix("0::/system.slice/")).and_then(|p| p.split('/').next()).is_some_and(ours)
}

/// A program's path, with a Nix store hash masked: an upgrade is not a new program.
fn program_name(path: &str) -> String {
    match path.strip_prefix("/nix/store/") {
        Some(rest) if rest.len() > 33 && rest.as_bytes()[32] == b'-' => format!("/nix/store/*{}", &rest[32..]),
        _ => path.into(),
    }
}

/// The unit a process runs under, from /proc/PID/cgroup: a system service by name; whatever runs in a user's slice
/// (login sessions, their terminals and user services) as `user`, the field `user` saying whose.
fn unit_of(cgroup: &str) -> String {
    let path = cgroup.lines().find_map(|l| l.strip_prefix("0::")).unwrap_or("");
    if path.starts_with("/user.slice") {
        return "user".into();
    }
    path.split('/').rev().find(|c| c.ends_with(".service")).or_else(|| path.split('/').rev().find(|c| !c.is_empty()))
        .map_or("-".into(), template)
}

fn user_name(uid: u32) -> String {
    std::fs::read_to_string("/etc/passwd").ok().and_then(|p| p.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.get(2) == Some(&uid.to_string().as_str())).then(|| f[0].to_string())
    })).unwrap_or_else(|| uid.to_string())
}

/// The interval's counters from /proc and the cgroup tree, as deltas since the last sample where they are totals.
#[derive(Default)]
struct Sampler {
    cpu: Option<(u64, u64)>,
    disks: HashMap<String, u64>,
    at: Option<std::time::Instant>,
}

impl Sampler {
    fn sample(&mut self, t: u64) -> Vec<Observation> {
        let mut out = Vec::new();
        let elapsed = self.at.replace(std::time::Instant::now()).map_or(1.0, |at| at.elapsed().as_secs_f64().max(0.001));
        let value = |source: &str, fields: &[(&str, String)], v: f64| Observation { value: Some(v), ..obs(t, source, fields) };
        if let Some((busy, total)) = std::fs::read_to_string("/proc/stat").ok().and_then(|s| cpu_times(&s)) {
            if let Some((b0, t0)) = self.cpu.replace((busy, total)) {
                if total > t0 {
                    out.push(value("cpu", &[], 100.0 * (busy - b0.min(busy)) as f64 / (total - t0) as f64));
                }
            }
        }
        if let Some(used) = std::fs::read_to_string("/proc/meminfo").ok().and_then(|s| memory_used(&s)) {
            out.push(value("memory", &[], used));
        }
        if let Ok(dir) = std::fs::read_dir("/sys/fs/cgroup/system.slice") {
            for e in dir.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if !name.ends_with(".service") {
                    continue;
                }
                if let Some(bytes) = read_u64(&e.path().join("memory.current")) {
                    out.push(value("unit-memory", &[("unit", name)], bytes as f64 / 1048576.0));
                }
            }
        }
        if let Ok(stats) = std::fs::read_to_string("/proc/diskstats") {
            for (device, sectors) in disk_sectors(&stats, |d| Path::new("/sys/block").join(d).exists()) {
                if let Some(before) = self.disks.insert(device.clone(), sectors) {
                    // a rate, so that its mean over a longer interval is that interval's rate (replay)
                    let mib = sectors.saturating_sub(before) as f64 * 512.0 / 1048576.0;
                    out.push(value("io", &[("device", device)], mib / elapsed));
                }
            }
        }
        out
    }
}

fn read_u64(p: &Path) -> Option<u64> {
    std::fs::read_to_string(p).ok()?.trim().parse().ok()
}

/// (busy, total) jiffies from /proc/stat's first line; idle and iowait are not busy.
fn cpu_times(stat: &str) -> Option<(u64, u64)> {
    let v: Vec<u64> = stat.lines().next()?.split_whitespace().skip(1).filter_map(|x| x.parse().ok()).collect();
    let total: u64 = v.iter().take(8).sum();
    let idle = v.get(3)? + v.get(4).unwrap_or(&0);
    Some((total - idle, total))
}

/// The share of memory in use, in percent: what is not available.
fn memory_used(meminfo: &str) -> Option<f64> {
    let kb = |name: &str| meminfo.lines().find_map(|l| l.strip_prefix(name)?.split_whitespace().next()?.parse::<f64>().ok());
    let (total, available) = (kb("MemTotal:")?, kb("MemAvailable:")?);
    Some(100.0 * (total - available) / total)
}

/// Sectors read and written so far, per whole disk (loop and ram devices left out).
fn disk_sectors(stats: &str, whole: impl Fn(&str) -> bool) -> BTreeMap<String, u64> {
    stats.lines().filter_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let name = *f.get(2)?;
        if name.starts_with("loop") || name.starts_with("ram") || !whole(name) {
            return None;
        }
        Some((name.to_string(), f.get(5)?.parse::<u64>().ok()? + f.get(9)?.parse::<u64>().ok()?))
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn long_lines_and_fields_are_cut() {
        let text = format!("{}\nshort\nlast", "x".repeat(LINE_MAX * 2));
        let mut from = BufReader::new(text.as_bytes());
        assert_eq!(next_line(&mut from).await.unwrap().len(), LINE_MAX);
        assert_eq!(next_line(&mut from).await.as_deref(), Some("short"));
        assert_eq!(next_line(&mut from).await.as_deref(), Some("last"));
        assert_eq!(next_line(&mut from).await, None);
        assert_eq!(obs(0, "exec", &[("program", "é".repeat(500))]).fields["program"].len(), FIELD_MAX);
    }

    #[test]
    fn journal_entries_become_observations() {
        let oom = r#"{"__REALTIME_TIMESTAMP":"1796600000000000","_TRANSPORT":"kernel","PRIORITY":"3",
            "MESSAGE":"Out of memory: Killed process 4242 (java) total-vm:1234kB"}"#;
        let got = journal_entry(&oom.replace('\n', ""), 0);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].t, 1796600000);
        assert_eq!(got[0].fields["unit"], "kernel");
        assert_eq!(got[0].fields["level"], "err");
        assert_eq!(got[1].source, "oom");
        assert_eq!(got[1].fields["process"], "java");

        let ssh = r#"{"_SYSTEMD_UNIT":"ssh.service","SYSLOG_IDENTIFIER":"sshd-session","PRIORITY":"6",
            "MESSAGE":"Accepted publickey for deploy from 203.0.113.50 port 51234 ssh2: ED25519 SHA256:abc"}"#;
        let got = journal_entry(&ssh.replace('\n', ""), 7);
        assert_eq!(got[1].source, "login");
        assert_eq!(got[1].fields["user"], "deploy");
        assert_eq!(got[1].fields["from"], "203.0.113.50");

        let exit = r#"{"_SYSTEMD_UNIT":"init.scope","UNIT":"orders-api.service","PRIORITY":"5",
            "MESSAGE":"orders-api.service: Main process exited, code=exited, status=1/FAILURE"}"#;
        let got = journal_entry(&exit.replace('\n', ""), 7);
        assert_eq!(got[1].source, "unit-exit");
        assert_eq!(got[1].fields["unit"], "orders-api.service");
        assert_eq!(got[1].fields["result"], "exited/1/FAILURE");

        let failed = r#"{"UNIT":"x.service","MESSAGE":"x.service: Failed with result 'exit-code'."}"#;
        assert_eq!(journal_entry(failed, 7)[1].fields["result"], "failed:exit-code");
        let session = r#"{"_PID":"1","_SYSTEMD_UNIT":"session-21.scope","UNIT":"session-c3.scope","MESSAGE":"session-c3.scope: Deactivated successfully."}"#;
        assert_eq!(journal_entry(session, 7).iter().map(|o| &o.fields["unit"][..]).collect::<Vec<_>>(), ["session-<*>.scope"; 2]);
        let binary = r#"{"MESSAGE":[104,105,32,49]}"#;
        assert_eq!(journal_entry(binary, 7)[0].fields["template"], "hi <*>");
    }

    #[test]
    fn exec_lines_keep_the_program_only() {
        assert!(exec_line("UID    PCOMM            PID    PPID   RET ARGS", 1).is_empty());
        let got = exec_line("0     kworkerd         4242   1      0 /tmp/.x/kworkerd  ...", 1);
        assert_eq!(got[0].fields["program"], "/tmp/.x/kworkerd");
        assert_eq!(got[0].fields["ppid"], "1");
        assert!(exec_line("0     x                4243   1      -2 /nope  ...", 1).is_empty());
        assert_eq!(program_name("/nix/store/0123456789abcdefghijklmnopqrstuv-coreutils-9.5/bin/ls"),
                   "/nix/store/*-coreutils-9.5/bin/ls");
    }

    #[test]
    fn what_the_sensor_does_is_its_own() {
        for unit in ["beat-sensor.service", "beat-watch.service", "beat-question-2621-31.service", "beat-secret-walk-2621-19.service"] {
            assert!(ours(unit), "{unit}");
        }
        for unit in ["beat-sensor-x.service", "beat-question-.service", "beat-question-miner.service", "beat-question-1.scope", "sshd.service"] {
            assert!(!ours(unit), "{unit}");
        }
        let own = |e: Value| journal_entry(&e.to_string(), 0).iter().map(|o| o.own).collect::<Vec<_>>();
        let walk = "beat-secret-walk-2621-19.service";
        let said = format!("{walk}: Deactivated successfully.");
        assert_eq!(own(json!({"_PID": "1", "_SYSTEMD_UNIT": "init.scope", "UNIT": walk, "MESSAGE": said})), [true, true]);
        assert_eq!(own(json!({"_PID": "70", "_SYSTEMD_UNIT": "beat-sensor.service", "MESSAGE": "secret walk"})), [true]);
        // A user's manager about a unit that a user named so, and a process that only says it is ours.
        assert_eq!(own(json!({"_PID": "900", "_SYSTEMD_UNIT": "user@1000.service", "USER_UNIT": walk, "MESSAGE": said})), [false, false]);
        assert_eq!(own(json!({"_PID": "901", "_SYSTEMD_UNIT": "cron.service", "UNIT": walk, "MESSAGE": said})), [false, false]);
        assert_eq!(own(json!({"_PID": "902", "SYSLOG_IDENTIFIER": "beat-sensor.service", "MESSAGE": "x"})), [false]);
        // The image that its units run from, as Ubuntu logs it.
        let module = json!({"_PID": "1", "_SYSTEMD_UNIT": "init.scope", "UNIT": "modprobe@dm_verity.service", "MESSAGE": "modprobe@dm_verity.service: Deactivated successfully."});
        assert_eq!(own(module), [true, true]);
        assert_eq!(own(json!({"_TRANSPORT": "kernel", "MESSAGE": "loop5: detected capacity change from 0 to 121024"})), [true]);
        assert_eq!(own(json!({"_TRANSPORT": "kernel", "MESSAGE": "loop5: detected capacity change from 121024 to 0"})), [false]);
        assert_eq!(own(json!({"_PID": "1", "UNIT": "modprobe@sd_mod.service", "MESSAGE": "x"})), [false]);
        assert_eq!(own(json!({"_PID": "905", "UNIT": "modprobe@loop.service", "MESSAGE": "x"})), [false]);
        assert!(in_ours("0::/system.slice/beat-question-2621-31.service\n"));
        assert!(!in_ours("0::/user.slice/user-1000.slice/user@1000.service/app.slice/beat-question-1-2.service\n"));
    }

    #[test]
    fn file_lines_have_a_level() {
        let o = log_line("/var/log/a.log", "2026-12-12 18:00:00,123 ERROR [42] orders: payment timeout for 17", 5);
        assert_eq!((o.source.as_str(), o.fields["unit"].as_str(), o.fields["level"].as_str()),
                   ("log", "/var/log/a.log", "err"));
        assert_eq!(o.fields["template"], "<*> <*> ERROR <*> orders: payment timeout for <*>");
        assert_eq!(log_line("x", "plain text", 5).fields["level"], "info");
    }

    #[test]
    fn series_keep_two_hours_in_two_files() {
        let dir = std::env::temp_dir().join(format!("beat-series-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut s = Series { dir: dir.clone(), hour: None, file: None };
        let point = |x: f64| norm::Point { watchpoint: "levels".into(), x, expected: Some(1.0), since: None,
            key: [("unit".to_string(), "app".to_string()), ("template".to_string(), "order <*> created".to_string())].into() };
        for (t, x) in [(7200, 1.0), (7260, 2.0), (10800, 3.0), (14400, 4.0)] {
            s.write(t, &[point(x)]).unwrap();
        }
        let a = std::fs::read_to_string(dir.join("a.jsonl")).unwrap();
        let b = std::fs::read_to_string(dir.join("b.jsonl")).unwrap();
        assert_eq!(a.lines().count(), 1, "hour 4 emptied hour 2's file: {a}");
        assert!(a.contains(r#""t":14400"#) && b.contains(r#""t":10800"#));
        assert!(!a.contains("created") && a.contains("sha256:"), "templates leave as hashes here too: {a}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn templates_leave_as_hashes() {
        let mut h: norm::Hit = serde_json::from_value(serde_json::json!({"order": 1, "watchpoint": "w",
            "key": {"unit": "sudo", "template": "andrei : COMMAND=/usr/bin/mysql -psecret"}, "t": 1,
            "trigger": "new", "change": null, "by": null, "score": null, "model": null, "who": null, "count": null}))
            .unwrap();
        egress(&mut h);
        assert_eq!(h.key["unit"], "sudo");
        assert!(h.key["template"].starts_with("sha256:") && h.key["template"].len() == 23);
    }

    #[test]
    fn units_from_cgroups() {
        assert_eq!(unit_of("0::/system.slice/orders-api.service\n"), "orders-api.service");
        assert_eq!(unit_of("0::/user.slice/user-1001.slice/session-3.scope\n"), "user");
        assert_eq!(unit_of("0::/user.slice/user-1001.slice/user@1001.service/tmux-spawn-29d3.scope\n"), "user");
        assert_eq!(unit_of("0::/system.slice/docker-4f2a.scope\n"), "<*>");
    }

    #[test]
    fn proc_counters() {
        assert_eq!(cpu_times("cpu  10 0 10 70 10 0 0 0 0 0\ncpu0 1 2"), Some((20, 100)));
        let mem = "MemTotal:       1000 kB\nMemFree:         100 kB\nMemAvailable:    250 kB\n";
        assert_eq!(memory_used(mem), Some(75.0));
        let disks = "   8       0 sda 10 0 100 0 20 0 300 0 0 0 0\n   8       1 sda1 1 0 50 0 2 0 60 0 0 0 0\n";
        assert_eq!(disk_sectors(disks, |d| d == "sda"), BTreeMap::from([("sda".to_string(), 400)]));
    }
}
