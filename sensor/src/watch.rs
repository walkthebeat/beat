//! The watcher: runs standing orders on the host's own sources with norm's engine and writes the hits.
//!
//!   beat-sensor watch --order FILE [--log FILE]... [--journalctl PATH] [--bpf-tools DIR]
//!                     [--observations FILE]
//!
//! Hits go to stdout, one JSON line each (norm's `Hit`). With `--observations`, everything it saw is appended to FILE
//! too, one JSON line each, so a real host can be replayed through norm offline (`norm/examples/run.rs`). Runs as
//! root: execsnoop needs CAP_BPF and CAP_PERFMON, and the journal its readers' group. Not started by the sensor yet,
//! and nothing goes on the bus: that is the next step.
//!
//! Sources, each observation tagged with the source's name, which is what an order's watchpoints name:
//!   log          every journal entry: unit, level, template (each token holding a digit, and quoted text, masked)
//!                each `--log FILE` too, followed across rotation: unit is its path, level the first level named
//!   oom          the kernel killing a process for memory: process
//!   login        sshd accepting a login: user, method, from
//!   unit-exit    systemd's word on a unit's main process: unit, result
//!   exec         a program started (execsnoop): program, user (the login user, kept through sudo), unit (`user`
//!                for a user's own slice); never its arguments, which may hold secrets
//!   cpu, memory  each interval, the host's busy and used share, in percent
//!   unit-memory  each interval, each system service's memory, in MiB: unit
//!   io           each interval, each disk's reads and writes, in MiB a second: device
//! The fields carry names and templates, never a value read from a file; what leaves is the engine's hit, which says
//! where, when and by how much, with a template as its hash (`egress`). What the watcher's own children do is marked `own` and dropped by the engine.
//!
//! Model state is not kept across a restart: a restarted watcher learns again for the order's `learn_s`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use norm::{Engine, Observation, Order};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;

pub async fn run(argv: &[String]) -> anyhow::Result<()> {
    let mut order_path = None;
    let mut journalctl = PathBuf::from("/usr/bin/journalctl");
    let mut bpf_tools: Option<PathBuf> = None;
    let mut keep: Option<PathBuf> = None;
    let mut logs: Vec<String> = Vec::new();
    let mut it = argv.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().with_context(|| format!("{a} needs a value"));
        match a.as_str() {
            "--order" => order_path = Some(PathBuf::from(val()?)),
            "--log" => logs.push(val()?),
            "--journalctl" => journalctl = PathBuf::from(val()?),
            "--bpf-tools" => bpf_tools = Some(PathBuf::from(val()?)),
            "--observations" => keep = Some(PathBuf::from(val()?)),
            _ => anyhow::bail!("usage: beat-sensor watch --order FILE [--log FILE]... [--journalctl PATH] \
                                [--bpf-tools DIR] [--observations FILE]"),
        }
    }
    let order_path = order_path.context("--order FILE is required")?;
    let order: Order = serde_json::from_str(&std::fs::read_to_string(&order_path)
        .with_context(|| format!("reading {}", order_path.display()))?)
        .with_context(|| format!("{} is not an order", order_path.display()))?;
    let step = order.settings.interval_s.max(1);
    eprintln!("watch: order {} with {} watchpoints, interval {step} s", order.version, order.watchpoints.len());
    let mut engine = Engine::new(order);

    let (tx, mut rx) = mpsc::channel::<Observation>(4096);
    let mut own: HashSet<u32> = [std::process::id()].into();
    let mut children = Vec::new();

    let mut journal = Command::new(&journalctl);
    journal.args(["--follow", "--output", "json", "--lines", "0"]);
    let child = spawn_lines(journal, tx.clone(), journal_entry).context("starting journalctl")?;
    own.extend(child.id());
    children.push(child);

    for path in logs {
        let mut tail = Command::new("tail");
        tail.args(["-n", "0", "-F", "--", &path]);
        let child = spawn_lines(tail, tx.clone(), move |line, t| vec![log_line(&path, line, t)])
            .context("starting tail")?;
        own.extend(child.id());
        children.push(child);
    }

    match bpf_tools.map(|d| d.join("execsnoop")) {
        Some(execsnoop) => {
            let mut c = Command::new(&execsnoop);
            c.args(["-U", "--max-args", "1"]);
            match spawn_lines(c, tx.clone(), exec_line) {
                Ok(child) => {
                    own.extend(child.id());
                    children.push(child);
                }
                Err(e) => eprintln!("watch: no exec source: {}: {e}", execsnoop.display()),
            }
        }
        None => eprintln!("watch: no exec source (no --bpf-tools)"),
    }
    drop(tx);

    let mut keep = match keep {
        Some(p) => Some(std::io::BufWriter::new(std::fs::OpenOptions::new().create(true).append(true).open(&p)
            .with_context(|| format!("opening {}", p.display()))?)),
        None => None,
    };
    let mut out = std::io::stdout();
    let mut sampler = Sampler::default();
    sampler.sample(now()); // the first deltas start here
    let mut close = (now() / step + 1) * step;
    loop {
        let wait = Duration::from_secs(close.saturating_sub(now()));
        tokio::select! {
            got = rx.recv() => {
                let Some(mut obs) = got else { anyhow::bail!("every source ended") };
                obs.own = obs.own || obs.fields.get("pid").and_then(|p| p.parse().ok())
                    .is_some_and(|p: u32| own.contains(&p))
                    || obs.fields.get("ppid").and_then(|p| p.parse().ok()).is_some_and(|p: u32| own.contains(&p));
                obs.fields.remove("pid");
                obs.fields.remove("ppid");
                record(&mut keep, &obs)?;
                emit(&mut out, engine.observe(&obs))?;
            }
            _ = tokio::time::sleep(wait) => {
                for obs in sampler.sample(close - 1) {
                    record(&mut keep, &obs)?;
                    emit(&mut out, engine.observe(&obs))?;
                }
                emit(&mut out, engine.interval(close))?;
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
/// lines): it leaves the host as a hash, which an investigation matches against the host's journal through a probe.
/// The observations file, on the host, keeps the text.
fn egress(hit: &mut norm::Hit) {
    use sha2::Digest;
    if let Some(t) = hit.key.get_mut("template") {
        let digest = sha2::Sha256::digest(t.as_bytes());
        *t = format!("sha256:{}", digest[..8].iter().map(|b| format!("{b:02x}")).collect::<String>());
    }
}

fn record(keep: &mut Option<std::io::BufWriter<std::fs::File>>, obs: &Observation) -> anyhow::Result<()> {
    if let Some(k) = keep.as_mut() {
        writeln!(k, "{}", serde_json::to_string(obs)?)?;
    }
    Ok(())
}

/// Runs a source's program and turns each line of its output into observations, until it ends.
fn spawn_lines(mut cmd: Command, tx: mpsc::Sender<Observation>,
    parse: impl Fn(&str, u64) -> Vec<Observation> + Send + 'static)
    -> std::io::Result<tokio::process::Child> {
    cmd.stdout(std::process::Stdio::piped()).stdin(std::process::Stdio::null()).kill_on_drop(true);
    let mut child = cmd.spawn()?;
    let stdout = child.stdout.take().expect("piped");
    tokio::spawn(async move {
        let mut lines = BufReader::new(stdout).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            for obs in parse(&line, now()) {
                if tx.send(obs).await.is_err() {
                    return;
                }
            }
        }
    });
    Ok(child)
}

fn obs(t: u64, source: &str, fields: &[(&str, String)]) -> Observation {
    Observation {
        t,
        source: source.into(),
        fields: fields.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
        ..Default::default()
    }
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
    let unit = field("_SYSTEMD_UNIT").or_else(|| field("SYSLOG_IDENTIFIER"))
        .unwrap_or_else(|| if kernel { "kernel".into() } else { "-".into() });
    let level = field("PRIORITY").and_then(|p| p.parse::<usize>().ok()).and_then(|p| LEVELS.get(p).copied())
        .unwrap_or("info");
    let pid = field("_PID").unwrap_or_default();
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
            out.push(obs(t, "unit-exit", &[("unit", subject), ("result", result)]));
        }
    }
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

/// A log line's shape: each token holding a digit becomes `<*>`, and quoted text `"<*>"` (as Drain does). Capped,
/// so a long line costs one key, not its length.
fn template(message: &str) -> String {
    let mut out = String::new();
    let mut open: Option<char> = None; // inside quoted text that spans tokens
    for tok in message.split_whitespace() {
        if let Some(q) = open {
            if tok.contains(q) {
                open = None;
            }
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        if let Some(q) = tok.chars().next().filter(|c| *c == '"' || *c == '\'') {
            out.push_str("\"<*>\"");
            if !tok[1..].contains(q) {
                open = Some(q);
            }
        } else if tok.bytes().any(|b| b.is_ascii_digit()) {
            out.push_str("<*>");
        } else {
            out.push_str(tok);
        }
        if out.len() > 200 {
            break;
        }
    }
    out
}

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
    let unit = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok().map_or("-".into(), |c| unit_of(&c));
    vec![obs(t, "exec", &[("program", program), ("user", user.clone()), ("unit", unit), ("who", user),
                          ("pid", pid.to_string()), ("ppid", ppid.to_string())])]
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

    #[test]
    fn templates_mask_numbers_and_quotes() {
        assert_eq!(template("GET /orders/1234 took 35ms"), "GET <*> took <*>");
        assert_eq!(template("user \"alice smith\" logged in"), "user \"<*>\" logged in");
        assert_eq!(template("key 'x' set"), "key \"<*>\" set");
        assert_eq!(template("slow query"), "slow query");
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
    fn file_lines_have_a_level() {
        let o = log_line("/var/log/a.log", "2026-12-12 18:00:00,123 ERROR [42] orders: payment timeout for 17", 5);
        assert_eq!((o.source.as_str(), o.fields["unit"].as_str(), o.fields["level"].as_str()),
                   ("log", "/var/log/a.log", "err"));
        assert_eq!(o.fields["template"], "<*> <*> ERROR <*> orders: payment timeout for <*>");
        assert_eq!(log_line("x", "plain text", 5).fields["level"], "info");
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
