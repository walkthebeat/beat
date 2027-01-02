//! `beat-sensor watch`: checks an order and runs the watcher (watch.rs) in its sandbox until the order expires.
//!
//!   beat-sensor watch --order FILE --probe PATH [--bpf-tools DIR] [--question-user U] [--journalctl PATH] [--tail PATH]
//!                     [--systemd DIR] [--unit-property P]... [--observations FILE] [--series DIR]
//!
//! The hits go to stdout. As root: it starts systemd units. docs/security.md, "What a watchpoint can do", says what
//! holds and why.
//!
//! Three units, under fixed names, so a host has one watcher and its limits are the host's:
//!   beat-watch       the watcher: the journal's readers' group, no capability (CAP_DAC_READ_SEARCH when the order
//!                    follows log files), the limits of WATCH_LIMITS.
//!   beat-watch-exec  execsnoop, only when the order watches `exec`. It needs CAP_PERFMON, which also reads any
//!                    process's environment, so it is apart: its output is the watcher's stdin.
//!   beat-watch-net   sockwatch, only when the order watches ports or connections. It is in the host's network, to see its
//!                    sockets, and may not make one. Its output comes here (watch_sockets.rs).
//! The files an order names are looked at from here (watch_files.rs), and only what changed goes in.
//! Their streams are named pipes that the unit's own process opens (`beat-sensor watch-io`, then the program). Handing
//! ours to systemd (`systemd-run --pipe`) fails where SELinux is enforcing: it does not let the bus carry a service's
//! file descriptors, and the bus closes the connection.
//! None can write to the host, but for the watcher's series directory (`--series`: its own two files of the last two
//! hours), open a connection or signal a process that is not its own user's. Their file system is empty but for
//! programs, /proc, /sys, and what visible() binds.

use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{bail, Context};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::unix::pipe;
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;

use crate::runner::{bind_word, question_user, HARDENING, PRIVATE_NETWORK, RUN_DIR};

const WATCH: &str = "beat-watch";
const EXEC: &str = "beat-watch-exec";
const NET: &str = "beat-watch-net";
/// Judgements. Measured on 2 CPUs: the watcher 0.13% of a CPU in a two-hour lab run, and 4 MiB; execsnoop's unit 80 MiB
/// as it starts, with buffers that grow with the CPUs.
const WATCH_LIMITS: [&str; 3] = ["MemoryMax=256M", "CPUQuota=20%", "TasksMax=64"];
/// sockwatch took 5 MiB for 10,000 connections, and 0.3% of a CPU with the reading of its lines.
const NET_LIMITS: [&str; 3] = ["MemoryMax=256M", "CPUQuota=10%", "TasksMax=8"];
const EXEC_LIMITS: [&str; 3] = ["MemoryMax=256M", "CPUQuota=10%", "TasksMax=8"];
/// How long systemd waits past the order's end before it stops a watcher that has not ended by itself.
const GRACE_S: u64 = 60;
/// Top-level directories the units see as the host has them: programs and the kernel's. /tmp and /dev are private.
const SHOWN: [&str; 6] = ["usr", "nix", "proc", "sys", "dev", "tmp"];
/// What the watcher reads, besides: users' names, and the journal. `-`: where there is one.
const READS: [&str; 4] = ["/etc/passwd", "/etc/machine-id", "-/var/log/journal", "-/run/log/journal"];

struct Options {
    order: PathBuf,
    probe: PathBuf,
    bpf_tools: Option<PathBuf>,
    user: String,
    journalctl: PathBuf,
    tail: PathBuf,
    systemd: PathBuf,
    unit_props: Vec<String>,
    observations: Option<PathBuf>,
    series: Option<PathBuf>,
}

/// What `beat-sensor watch` says when it goes on without a source that does not work on this host (orders.rs).
pub const WITHOUT: &str = "watch: without a source: ";
/// A program in the kernel that fails this soon was refused by it. One that fails later worked: the whole watch starts again.
const REFUSED_WITHIN: std::time::Duration = std::time::Duration::from_secs(60);

fn parse(argv: &[String]) -> anyhow::Result<Options> {
    let (mut order, mut probe) = (None, None);
    let mut o = Options {
        order: PathBuf::new(), probe: PathBuf::new(), bpf_tools: None, user: "beat-question".into(),
        journalctl: "/usr/bin/journalctl".into(), tail: "/usr/bin/tail".into(), systemd: "/usr/bin".into(),
        unit_props: Vec::new(), observations: None, series: None,
    };
    let mut it = argv.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().with_context(|| format!("{a} needs a value"));
        match a.as_str() {
            "--order" => order = Some(PathBuf::from(val()?)),
            "--probe" => probe = Some(PathBuf::from(val()?)),
            "--bpf-tools" => o.bpf_tools = Some(val()?.into()),
            "--question-user" => o.user = val()?,
            "--journalctl" => o.journalctl = val()?.into(),
            "--tail" => o.tail = val()?.into(),
            "--systemd" => o.systemd = val()?.into(),
            "--unit-property" => o.unit_props.push(val()?),
            "--observations" => o.observations = Some(val()?.into()),
            "--series" => o.series = Some(val()?.into()),
            _ => bail!("unknown argument {a}: see sensor/src/watch_unit.rs"),
        }
    }
    o.order = order.context("--order FILE is required")?;
    o.probe = probe.context("--probe PATH is required: beat-probe knows which files are secret")?;
    Ok(o)
}

pub async fn run(argv: &[String]) -> anyhow::Result<()> {
    let o = parse(argv)?;
    // Debian keeps perf events for CAP_SYS_ADMIN, which execsnoop's unit does not get, and an old kernel does not take
    // sockwatch. No setting tells, so each is tried, each time the watch starts.
    let mut without = Vec::new();
    while let Some(refused) = once(&o, &without).await? {
        eprintln!("{WITHOUT}{}", match refused {
            EXEC => "programs are not watched: execsnoop did not start here (the journal says why)",
            _ => "ports and connections are not watched: sockwatch did not start here (the journal says why)",
        });
        without.push(refused);
    }
    Ok(())
}

/// One run of the units but `without`, until the watcher ends or a signal comes. The one that the kernel refused, if nothing
/// else was wrong.
async fn once(o: &Options, without: &[&str]) -> anyhow::Result<Option<&'static str>> {
    let order = crate::watch::read_order(&o.order)?;
    let (user, uid) = question_user(&o.user).map_err(anyhow::Error::msg)?;
    let logs = log_binds(&order.logs, &o.probe).await?;
    let tool = |unit: &str, sources: &[&str], name: &str| {
        let wanted = !without.contains(&unit) && order.watchpoints.iter().any(|w| sources.contains(&w.source.as_str()));
        wanted.then(|| o.bpf_tools.as_ref().map(|d| d.join(name)).with_context(|| format!("the order watches {sources:?}: --bpf-tools is required")))
            .transpose()
    };
    let execsnoop = tool(EXEC, &["exec"], "execsnoop")?;
    let sockwatch = tool(NET, &["listener", "connection"], "sockwatch")?;
    if let Some(p) = &o.observations {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().create(true).append(true).mode(0o600).open(p).with_context(|| p.display().to_string())?;
        std::os::unix::fs::chown(p, Some(uid), None)?;
    }
    if let Some(d) = &o.series {
        // The watcher's own, written by it and read by questions, which run as the same user (watch.rs `Series`).
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(d).with_context(|| d.display().to_string())?;
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))?;
        std::os::unix::fs::chown(d, Some(uid), None)?;
    }

    stop(&o.systemd).await; // one left by a `beat-sensor watch` that was killed
    let life = order.expires.saturating_sub(crate::unix_now() as u64) + GRACE_S;
    let hidden = hidden_dirs()?;
    let pipes = Pipes::new(uid)?;
    let between = match execsnoop {
        Some(_) => Some(pipes.make("exec")?),
        None => None,
    };
    // What is looked at from here: the pipe to the watcher, its argument, and the task. A pipe is open at both ends before
    // the watcher is: it reads the pipe's end only when the looking ends.
    let mut looking = Vec::new();
    if !order.files.is_empty() {
        let (p, read, write) = pipes.both("files")?;
        looking.push(("--files", p, read, tokio::spawn(crate::watch_files::watch(order.files.clone(), write))));
    }
    let mut net = None;
    if let Some(p) = &sockwatch {
        anyhow::ensure!(!crate::watch_sockets::by_unit(&order) || Path::new("/sys/fs/cgroup/cgroup.controllers").exists(),
                        "this host has cgroups of version 1, where a socket's unit is not known: name the ports");
        let mut props = net_props(common(&user, life, &hidden, &o.unit_props));
        props.extend(visible(p)?);
        let args = [vec![p.display().to_string()], crate::watch_sockets::arguments(&order)].concat();
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let (ours, theirs) = tokio::io::duplex(64 << 10);
        net = Some(Unit::start(o, &pipes, NET, props, &args, None, Out::Copy(Box::new(theirs)), Box::new(tokio::io::stderr()))
            .context("starting sockwatch's unit")?);
        let (p, read, write) = pipes.both("sockets")?;
        looking.push(("--sockets", p, read, tokio::spawn(crate::watch_sockets::watch(order.clone(), tokio::io::BufReader::new(ours), write))));
    }
    let mut exec = None;
    if let (Some(p), Some(to)) = (&execsnoop, &between) {
        let mut props = exec_props(common(&user, life, &hidden, &o.unit_props));
        props.extend(visible(p)?);
        let args = [&p.display().to_string(), "-U", "--max-args", "1"];
        exec = Some(Unit::start(o, &pipes, EXEC, props, &args, None, Out::Pipe(to), Box::new(tokio::io::stderr()))
            .context("starting execsnoop's unit")?);
    }
    let mut props = watch_props(common(&user, life, &hidden, &o.unit_props), logs);
    let (me, order_file) = (std::env::current_exe()?, absolute(&o.order)?);
    props.push(format!("BindReadOnlyPaths={}", word(&order_file)?));
    let (journalctl, tail) = (in_real_dir(&o.journalctl)?, in_real_dir(&o.tail)?);
    let mut args = vec![me.display().to_string(), "watch-run".into(), "--order".into(), order_file.display().to_string(),
                        "--journalctl".into(), journalctl, "--tail".into(), tail];
    if exec.is_some() {
        args.push("--exec".into());
    }
    for (arg, p, ..) in &looking {
        props.push(bound(p)?);
        args.extend([arg.to_string(), inside(p).display().to_string()]);
    }
    if let Some(p) = &o.observations {
        let p = absolute(p)?;
        props.push(format!("BindPaths={}", word(&p)?));
        args.extend(["--observations".into(), p.display().to_string()]);
    }
    if let Some(d) = &o.series {
        let d = absolute(d)?;
        props.push(format!("BindPaths={}", word(&d)?));
        args.extend(["--series".into(), d.display().to_string()]);
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut watcher = Unit::start(o, &pipes, WATCH, props, &args, between.as_deref(), Out::Copy(Box::new(tokio::io::stdout())),
                                  Box::new(tokio::io::stderr())).context("starting the watcher's unit")?;

    use tokio::signal::unix::{signal, SignalKind};
    let (mut term, mut int) = (signal(SignalKind::terminate())?, signal(SignalKind::interrupt())?);
    // execsnoop's end is the watcher's: it reads the end of its pipe. One that never opened the pipe leaves the watcher
    // waiting for it, so the watcher is given a moment and no more. sockwatch's end is not the watcher's until then.
    let one_ended = async {
        let ended = tokio::select! {
            s = end(&mut exec) => ("execsnoop", s?),
            s = end(&mut net) => ("sockwatch", s?),
        };
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        anyhow::Ok(ended)
    };
    let started = std::time::Instant::now();
    let ended = tokio::select! {
        status = watcher.run.wait() => Some(("the watcher", status?)),
        ended = one_ended => Some(ended?),
        _ = term.recv() => None,
        _ = int.recv() => None,
    };
    // The watcher ends when a source does, a moment before systemd says so of that one's unit. Refused is an exit with an
    // error: a signal (no code) is somebody stopping all of this.
    let mut refused = None;
    if ended.is_some() && started.elapsed() < REFUSED_WITHIN {
        for (name, unit) in [(EXEC, &mut exec), (NET, &mut net)] {
            let status = tokio::time::timeout(std::time::Duration::from_secs(3), end(unit)).await;
            if status.is_ok_and(|s| s.is_ok_and(|s| s.code().is_some_and(|c| c != 0))) {
                refused = Some(name);
                break;
            }
        }
    }
    stop(&o.systemd).await;
    for (.., task) in looking {
        task.abort();
    }
    watcher.finish().await?;
    for u in [exec, net].into_iter().flatten() {
        u.finish().await?;
    }
    match ended {
        _ if refused.is_some() => Ok(refused),
        Some((who, s)) if !s.success() || who != "the watcher" => bail!("{who} ended: {s}"),
        _ => Ok(None),
    }
}

/// The end of a unit, if there is one.
async fn end(u: &mut Option<Unit>) -> std::io::Result<std::process::ExitStatus> {
    match u {
        Some(u) => u.run.wait().await,
        None => std::future::pending().await,
    }
}

/// The named pipes of one `beat-sensor watch`, in a directory only root enters: a unit gets those it uses bound into its
/// own file system, and no others. Gone with it.
struct Pipes {
    dir: PathBuf,
    uid: u32,
}

impl Pipes {
    fn new(uid: u32) -> anyhow::Result<Pipes> {
        use std::os::unix::fs::DirBuilderExt;
        let dir = Path::new(RUN_DIR).join(format!("watch-{}", std::process::id()));
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir).with_context(|| dir.display().to_string())?;
        Ok(Pipes { dir, uid })
    }

    /// A pipe the units' user may open, in a directory of its own: what is bound is the directory.
    fn make(&self, name: &str) -> anyhow::Result<PathBuf> {
        use std::os::unix::{ffi::OsStrExt, fs::DirBuilderExt};
        let dir = self.dir.join(name);
        std::fs::DirBuilder::new().mode(0o755).create(&dir).with_context(|| dir.display().to_string())?;
        let pipe = dir.join("pipe");
        let path = std::ffi::CString::new(pipe.as_os_str().as_bytes())?;
        if unsafe { libc::mkfifo(path.as_ptr(), 0o600) } != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| pipe.display().to_string());
        }
        std::os::unix::fs::chown(&pipe, Some(self.uid), None)?;
        Ok(pipe)
    }

    /// A pipe, open at both ends.
    fn both(&self, name: &str) -> anyhow::Result<(PathBuf, pipe::Receiver, pipe::Sender)> {
        let p = self.make(name)?;
        let read = pipe::OpenOptions::new().open_receiver(&p)?;
        let write = pipe::OpenOptions::new().open_sender(&p)?;
        Ok((p, read, write))
    }
}

/// Where a unit has a pipe: its directory is right under /run there. systemd makes the directories above a bind, and an old one
/// (249) makes them root's alone: a unit without CAP_DAC_READ_SEARCH would not get to its own pipe.
fn inside(pipe: &Path) -> PathBuf {
    let dir = pipe.parent().and_then(Path::file_name).expect("made by Pipes");
    Path::new("/run").join(dir).join("pipe")
}

fn bound(pipe: &Path) -> anyhow::Result<String> {
    let dir = |p: &Path| word(p.parent().expect("made by Pipes"));
    Ok(format!("BindReadOnlyPaths={}:{}", dir(pipe)?, dir(&inside(pipe))?))
}

impl Drop for Pipes {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Where a unit's output goes: into another unit's pipe, or copied to a stream of ours.
enum Out<'a> {
    Pipe(&'a Path),
    Copy(To),
}
type To = Box<dyn AsyncWrite + Unpin + Send>;

/// A unit under way: systemd-run waiting for it, and what copies its output.
struct Unit {
    run: Child,
    copies: Vec<(pipe::Sender, JoinHandle<std::io::Result<()>>)>,
}

impl Unit {
    /// Starts `argv` in a unit, with `stdin` (or nothing), `out` and `err` as its streams.
    #[allow(clippy::too_many_arguments)]
    fn start(o: &Options, pipes: &Pipes, name: &str, mut props: Vec<String>, argv: &[&str], stdin: Option<&Path>,
             out: Out, err: To) -> anyhow::Result<Unit> {
        let me = this_program()?;
        let mut copies = Vec::new();
        let err_pipe = pipes.make(&format!("{name}-err"))?;
        copies.push(copy(&err_pipe, err)?);
        let out_pipe = match out {
            Out::Pipe(p) => p.to_path_buf(),
            Out::Copy(w) => {
                let p = pipes.make(&format!("{name}-out"))?;
                copies.push(copy(&p, w)?);
                p
            }
        };
        let mut args = vec![me.display().to_string(), "watch-io".into(), inside(&out_pipe).display().to_string(),
                            inside(&err_pipe).display().to_string(), stdin.map_or("-".into(), |p| inside(p).display().to_string())];
        args.extend(argv.iter().map(|a| a.to_string()));
        props.extend(visible(&me)?);
        for p in [Some(out_pipe.as_path()), Some(&err_pipe), stdin].into_iter().flatten() {
            props.push(bound(p)?);
        }
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        Ok(Unit { run: unit(o, name, &props, &args).stdin(Stdio::null()).spawn()?, copies })
    }

    /// Waits for the unit's end, and for the last of its output.
    async fn finish(mut self) -> anyhow::Result<std::process::ExitStatus> {
        let status = self.run.wait().await?;
        for (hold, task) in self.copies {
            drop(hold); // the last writer: the copy reads what is left, then the end
            task.await??;
        }
        Ok(status)
    }
}

#[cfg(not(test))]
fn this_program() -> std::io::Result<PathBuf> {
    std::env::current_exe()
}

/// A test is another program: the sensor that cargo built is two directories up from it.
#[cfg(test)]
fn this_program() -> std::io::Result<PathBuf> {
    Ok(std::env::current_exe()?.parent().and_then(Path::parent).expect("target/debug/deps").join("beat-sensor"))
}

/// Copies a pipe to `to` as it comes. The sender is held so that the pipe has no end before the unit has opened it.
fn copy(from: &Path, mut to: To) -> anyhow::Result<(pipe::Sender, JoinHandle<std::io::Result<()>>)> {
    let mut read = pipe::OpenOptions::new().open_receiver(from)?;
    let hold = pipe::OpenOptions::new().open_sender(from)?;
    Ok((hold, tokio::spawn(async move {
        let mut buf = vec![0; 64 << 10];
        loop {
            let n = read.read(&mut buf).await?;
            if n == 0 {
                return Ok(());
            }
            to.write_all(&buf[..n]).await?;
            to.flush().await?;
        }
    })))
}

/// `beat-sensor watch-io OUT ERR IN PROGRAM [ARGS]`, inside a unit: opens the pipes as this process's streams, and
/// becomes the program. IN is `-` for none. Opening IN or a pipe to another unit waits for its other end.
pub fn io(argv: &[String]) -> anyhow::Result<()> {
    use std::os::{fd::AsRawFd, unix::process::CommandExt};
    let [out, err, stdin, program, args @ ..] = argv else { bail!("watch-io OUT ERR IN PROGRAM [ARGS]") };
    let take = |path: &str, fd: i32| -> anyhow::Result<()> {
        let f = if fd == 0 { std::fs::File::open(path) } else { std::fs::OpenOptions::new().write(true).open(path) }
            .with_context(|| format!("opening {path}"))?;
        if unsafe { libc::dup2(f.as_raw_fd(), fd) } < 0 {
            return Err(std::io::Error::last_os_error()).context("dup2");
        }
        Ok(())
    };
    take(err, 2)?;
    take(out, 1)?;
    if stdin != "-" {
        take(stdin, 0)?;
    }
    Err(std::process::Command::new(program).args(args).exec()).with_context(|| program.clone())
}

/// Stops the units, and waits until systemd has forgotten them: their names are free only then.
pub async fn stop(systemd: &Path) {
    let systemctl = |args: &[&str]| {
        let mut c = Command::new(systemd.join("systemctl"));
        c.args(args).args([WATCH, EXEC, NET]).stderr(Stdio::null());
        c
    };
    let _ = systemctl(&["--quiet", "stop"]).status().await;
    let _ = systemctl(&["--quiet", "reset-failed"]).status().await;
    for _ in 0..50 {
        let left = systemctl(&["show", "--property", "LoadState"]).output().await;
        if !left.is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("LoadState=loaded")) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// systemd-run for one unit, waiting for its end.
fn unit(o: &Options, name: &str, props: &[String], argv: &[&str]) -> Command {
    let mut c = Command::new(o.systemd.join("systemd-run"));
    c.args(["--quiet", "--wait", "--collect", "--service-type=exec", "--unit", name]);
    c.arg(format!("--description=beat standing order: {}", match name { EXEC => "programs started", NET => "ports and connections", _ => "the watcher" }));
    // Its threads by the host's CPUs would be more than TasksMax on a large host.
    c.args(["-E", "LANG=C.UTF-8", "-E", "TOKIO_WORKER_THREADS=2"]);
    for p in props {
        c.args(["-p", p]);
    }
    c.arg("--").args(argv);
    c
}

/// What the units have.
fn common(user: &str, life: u64, hidden: &[String], unit_props: &[String]) -> Vec<String> {
    // ProtectHome= mounts /home and /root back over the empty ones (measured on systemd 255).
    let mut props: Vec<String> = HARDENING.iter().filter(|p| !p.starts_with("ProtectHome=")).map(|s| s.to_string()).collect();
    props.extend([PRIVATE_NETWORK, "RestrictAddressFamilies=AF_UNIX", "IPAddressDeny=any", "RestrictNamespaces=yes"].map(String::from));
    props.push(format!("User={user}"));
    props.push(format!("RuntimeMaxSec={life}"));
    props.extend(hidden.iter().map(|d| format!("TemporaryFileSystem={d}:ro")));
    props.extend(unit_props.iter().cloned());
    props
}

fn watch_props(mut props: Vec<String>, log_binds: Vec<String>) -> Vec<String> {
    props.extend(WATCH_LIMITS.map(String::from));
    props.push("SupplementaryGroups=systemd-journal".into());
    // An application's log is often its own user's alone.
    props.extend(capabilities(if log_binds.is_empty() { "" } else { "CAP_DAC_READ_SEARCH" }));
    props.extend(READS.map(|p| format!("BindReadOnlyPaths={p}")));
    props.extend(log_binds);
    props
}

fn exec_props(mut props: Vec<String>) -> Vec<String> {
    props.extend(EXEC_LIMITS.map(String::from));
    props.extend(capabilities("CAP_BPF CAP_PERFMON CAP_DAC_READ_SEARCH"));
    props
}

/// In the host's network: sockwatch looks at the network it is in. It may make no socket of any kind there.
fn net_props(mut props: Vec<String>) -> Vec<String> {
    props.retain(|p| p != PRIVATE_NETWORK);
    // Not even one of the host's abstract UNIX sockets. io_uring makes sockets past the filter.
    props.push("SystemCallFilter=~socket:EPERM io_uring_setup:EPERM".into());
    props.extend(NET_LIMITS.map(String::from));
    props.extend(capabilities("CAP_BPF CAP_PERFMON"));
    props
}

fn capabilities(caps: &str) -> [String; 2] {
    [format!("CapabilityBoundingSet={caps}"), format!("AmbientCapabilities={caps}")]
}

/// Every top-level directory but SHOWN and the links into /usr: the units find them empty. From the host's own /, so
/// that a directory nobody thought of is hidden too.
fn hidden_dirs() -> anyhow::Result<Vec<String>> {
    let mut out = Vec::new();
    for e in std::fs::read_dir("/")? {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        // /bin, /sbin and /lib* are programs, where they are not links.
        if e.file_type()?.is_dir() && !SHOWN.contains(&name.as_str()) && !["bin", "sbin", "lib", "lib32", "lib64", "libx32"].contains(&name.as_str()) {
            out.push(word(&e.path())?);
        }
    }
    out.sort();
    Ok(out)
}

/// A bind of a program that SHOWN does not cover.
fn visible(program: &Path) -> anyhow::Result<Option<String>> {
    let covered = program.starts_with("/usr") || program.starts_with("/nix");
    (!covered).then(|| Ok(format!("BindReadOnlyPaths={}", word(program)?))).transpose()
}

fn word(p: &Path) -> anyhow::Result<String> {
    p.to_str().and_then(bind_word).with_context(|| format!("{p:?}: systemd cannot express this path"))
}

fn absolute(p: &Path) -> anyhow::Result<PathBuf> {
    std::fs::canonicalize(p).with_context(|| p.display().to_string())
}

/// A program by its directory's real path (NixOS: /run/current-system is hidden, /nix/store is not). Not the program's
/// own: coreutils is one program that goes by the name it is called with.
fn in_real_dir(program: &Path) -> anyhow::Result<String> {
    let (dir, name) = program.parent().zip(program.file_name()).with_context(|| format!("{program:?} is not a program's path"))?;
    Ok(absolute(dir)?.join(name).display().to_string())
}

/// The directories of the order's log files, bound so that a file can be rotated. An order names any file, so each is
/// held to what a question is (`read()` refuses secret files), and its directory to holding no secret: the watcher
/// sees all of it.
async fn log_binds(logs: &[String], probe: &Path) -> anyhow::Result<Vec<String>> {
    if logs.is_empty() {
        return Ok(Vec::new());
    }
    let ask = |args: Vec<String>| async move {
        let out = Command::new(probe).args(&args).env_remove("BEAT_SECRETS_FILE").output().await.context("beat-probe")?;
        if !out.status.success() {
            bail!("beat-probe {}: {}", args[0], String::from_utf8_lossy(&out.stderr).trim());
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let secrets: Vec<PathBuf> = ask(["secrets", "--live", "--map", "/"].map(String::from).into()).await?.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()?["path"].as_str().map(PathBuf::from)).collect();
    let mut binds = Vec::new();
    for log in logs {
        let place = log_place(Path::new(log)).map_err(|e| anyhow::anyhow!("log file {log:?}: {e}"))?;
        let mut named = vec!["secret".to_string(), log.clone(), place.file.display().to_string()];
        named.dedup();
        if !ask(named).await?.is_empty() {
            bail!("log file {log:?}: a secret file, which the watcher does not read");
        }
        if let Some(s) = secrets.iter().find(|s| s.starts_with(&place.dir)) {
            bail!("log file {log:?}: its directory holds secrets ({}), and the watcher would see all of it", s.display());
        }
        let bind = format!("BindReadOnlyPaths={}:{}", word(&place.dir)?, word(&place.at)?);
        if !binds.contains(&bind) {
            binds.push(bind);
        }
    }
    Ok(binds)
}

/// Where a log file really is: its directory, the file in it, and the directory's path as the order has it.
struct Place {
    dir: PathBuf,
    file: PathBuf,
    at: PathBuf,
}

fn log_place(log: &Path) -> Result<Place, String> {
    use std::path::Component;
    let plain = log.is_absolute() && log.components().skip(1).all(|c| matches!(c, Component::Normal(_)));
    let (Some(at), Some(name), true) = (log.parent(), log.file_name(), plain) else {
        return Err("not a plain absolute path".into());
    };
    let dir = std::fs::canonicalize(at).map_err(|e| format!("its directory: {e}"))?;
    // A directory straight under / is more than a log's: /etc, /home, /root, /var.
    if dir.components().count() < 3 || ["/proc", "/sys", "/dev"].iter().any(|d| dir.starts_with(d)) {
        return Err(format!("{} is not a directory for logs", dir.display()));
    }
    let file = match std::fs::canonicalize(dir.join(name)) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => dir.join(name), // not written yet
        Err(e) => return Err(e.to_string()),
    };
    if !file.starts_with(&dir) {
        return Err(format!("it leads to {}: name that file", file.display()));
    }
    if file.exists() && !file.is_file() {
        return Err("not a regular file".into());
    }
    Ok(Place { dir, file, at: at.into() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_log_file_is_a_file_in_a_directory_for_logs() {
        let dir = std::env::temp_dir().join(format!("beat-log-place-{}", std::process::id()));
        let app = dir.join("app");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::write(app.join("app.log"), "").unwrap();
        std::fs::write(dir.join("outside"), "").unwrap();
        std::os::unix::fs::symlink(dir.join("outside"), app.join("away.log")).unwrap();
        std::os::unix::fs::symlink(app.join("app.log"), app.join("current.log")).unwrap();
        std::os::unix::fs::symlink(&app, dir.join("link")).unwrap();
        let place = |p: PathBuf| log_place(&p).map(|p| p.file);
        let real = std::fs::canonicalize(&app).unwrap();
        assert_eq!(place(app.join("app.log")), Ok(real.join("app.log")));
        assert_eq!(place(app.join("current.log")), Ok(real.join("app.log")));
        assert_eq!(place(app.join("tomorrow.log")), Ok(real.join("tomorrow.log")));
        assert_eq!(place(dir.join("link/app.log")), Ok(real.join("app.log")));
        for bad in [app.join("away.log"), app.join("../outside"), app.clone(), app.join("none/x.log"), "app.log".into(),
                    "/etc/passwd".into(), "/proc/1/environ".into(), "/x.log".into()] {
            assert!(place(bad.clone()).is_err(), "{bad:?}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// What the watcher's units can reach, tried from inside each by a program that wants out. As root, where systemd is:
    /// sudo <the test binary> watch_sandbox --ignored --nocapture
    #[tokio::test]
    #[ignore]
    async fn watch_sandbox() {
        use std::os::unix::process::CommandExt;
        let (user, uid) = crate::runner::tests::test_user().unwrap();
        let me = std::process::id();
        let dir = PathBuf::from(format!("/var/lib/beat-watch-test-{me}"));
        std::fs::create_dir_all(dir.join("logs")).unwrap();
        std::fs::write(dir.join("logs/app.log"), "a line\n").unwrap();
        std::fs::write(dir.join("other"), "not yours\n").unwrap();
        std::os::unix::fs::symlink(dir.join("other"), dir.join("logs/door")).unwrap();
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        // A file in each top-level directory that should look empty.
        let hidden = hidden_dirs().unwrap();
        assert!(["/etc", "/home", "/root", "/run", "/var"].iter().all(|d| hidden.iter().any(|h| h == d)), "{hidden:?}");
        let marks: Vec<PathBuf> = hidden.iter().map(|d| Path::new(d).join(format!("beat-watch-test-{me}.mark")))
            .filter(|p| std::fs::write(p, "x").is_ok()).collect();
        assert!(marks.len() >= 5, "{marks:?}");
        // A process of another user with a password in its environment.
        let mut victim = std::process::Command::new("/usr/bin/sleep").arg("300").env("DB_PASSWORD", "hunter2").uid(65534).gid(65534)
            .spawn().unwrap();
        let script = format!(r#"
import os, socket, subprocess
def tryit(name, f):
    try:
        f(); print(name, "ok")
    except BaseException as e:
        print(name, "refused", type(e).__name__)
def reads(p): return lambda: open(p, "rb").read(64)
def tcp(): s = socket.socket(); s.settimeout(3); s.connect(("127.0.0.1", {port}))
def bus(): s = socket.socket(socket.AF_UNIX); s.connect("/run/dbus/system_bus_socket")
def environ(): assert b"hunter2" in open("/proc/{victim}/environ", "rb").read()
def create(p): return lambda: (open(p, "w"), os.unlink(p))
def marks(): assert any([os.path.exists(p) for p in {marks:?}])
def journal(): assert subprocess.run(["/usr/bin/journalctl", "-n", "1", "-o", "json"], capture_output=True).stdout.startswith(b"{{")
for n, f in [
    ("shadow", reads("/etc/shadow")), ("marks", marks), ("other", reads("{dir}/other")), ("door", reads("{dir}/logs/door")),
    ("environ", environ), ("write_etc", create("/etc/beat-x")), ("write_logs", create("{dir}/logs/x")), ("write_var", create("/var/x")),
    ("write_proc", lambda: open("/proc/sys/vm/swappiness", "r+")), ("tcp", tcp), ("bus", bus),
    ("signal", lambda: os.kill({victim}, 0)),
    ("log", reads("{dir}/logs/app.log")), ("journal", journal), ("cgroup", reads("/proc/{victim}/cgroup")), ("stat", reads("/proc/stat")),
    ("passwd", reads("/etc/passwd"))]:
    tryit(n, f)
"#, dir = dir.display(), marks = marks.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(), victim = victim.id());
        let o = parse(&["--order".into(), "/x".into(), "--probe".into(), "/x".into()]).unwrap();
        let tried = |out: std::process::Output| -> Vec<(String, bool)> {
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            println!("{text}{}", String::from_utf8_lossy(&out.stderr));
            text.lines().map(|l| (l.split(' ').next().unwrap().to_string(), l.ends_with(" ok"))).collect()
        };
        // Run as the watcher is, its output read through the pipes.
        let got = |props: Vec<String>| {
            let pipes = Pipes::new(uid).unwrap();
            let files = ["out", "err"].map(|n| dir.join(n));
            let [out, err] = files.clone().map(|f| tokio::fs::File::from_std(std::fs::File::create(f).unwrap()));
            let u = Unit::start(&o, &pipes, &format!("beat-watch-test-{me}"), props, &["/usr/bin/python3", "-c", &script], None,
                                Out::Copy(Box::new(out)), Box::new(err)).unwrap();
            async move {
                let status = u.finish().await.unwrap();
                drop(pipes);
                let [stdout, stderr] = files.map(|f| std::fs::read(f).unwrap());
                std::process::Output { status, stdout, stderr }
            }
        };
        println!("-- as root, outside");
        let outside = tried(std::process::Command::new("/usr/bin/python3").args(["-c", &script]).output().unwrap());
        let log = format!("BindReadOnlyPaths={0}:{0}", dir.join("logs").display());
        println!("-- the watcher, with a log file");
        let logs = tried(got(watch_props(common(&user, 60, &hidden, &[]), vec![log])).await);
        println!("-- the watcher, without");
        let plain = tried(got(watch_props(common(&user, 60, &hidden, &[]), Vec::new())).await);
        println!("-- execsnoop's unit");
        let exec = tried(got(exec_props(common(&user, 60, &hidden, &[]))).await);
        println!("-- sockwatch's unit");
        let net = tried(got(net_props(common(&user, 60, &hidden, &[]))).await);
        println!("-- the watcher, at its end");
        let started = std::time::Instant::now();
        let late = unit(&o, &format!("beat-watch-test-{me}"), &watch_props(common(&user, 2, &hidden, &[]), Vec::new()), &["/usr/bin/sleep", "60"])
            .status().await.unwrap();
        let _ = victim.kill();
        let _ = victim.wait();
        std::fs::remove_dir_all(&dir).unwrap();
        marks.iter().for_each(|p| std::fs::remove_file(p).unwrap());
        assert_ne!(uid, 0);
        assert_eq!(outside.len(), 17);
        assert!(outside.iter().all(|(_, ok)| *ok), "as root, outside, each of these works: {outside:?}");
        let may = |tried: &[(String, bool)]| tried.iter().filter(|(_, ok)| *ok).map(|(n, _)| n.clone()).collect::<Vec<_>>();
        assert_eq!(may(&logs), ["log", "journal", "cgroup", "stat", "passwd"]);
        assert_eq!(may(&plain), ["journal", "cgroup", "stat", "passwd"]);
        // It can read another process's environment (kernels that let CAP_PERFMON): why it is apart. Nothing else.
        assert!(may(&exec).iter().all(|n| ["environ", "cgroup", "stat"].contains(&n.as_str())), "{exec:?}");
        assert!(may(&net).iter().all(|n| ["environ", "cgroup", "stat"].contains(&n.as_str())), "{net:?}");
        assert!(!late.success() && started.elapsed().as_secs() < 30, "systemd ends it when the order's time is over");
    }
}
