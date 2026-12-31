---
name: discover
description: Discover a host, or a tier of similar hosts, in this estate repository and compile what you learn into probes (probes/*.star, Starlark) that re-collect it without you, plus hosts/<host>/model.md and questions.md. Use when the SRE asks to inspect, discover, understand or map hosts.
---

# Discover a host, and compile it into probes

Discovery is open-ended; its result must not be. You explore the host with the `run` tool (small Starlark probes
over the read-only beat builtins), and you leave behind **probes** that collect what you found, deterministically,
on this host and on similar ones, with no model in the loop. An SRE reads them like any other code.

Outputs:
- `probes/<name>.star`: one per piece of software or concern (`nginx.star`, `sched-agent.star`, `host-base.star`).
  Extend an existing probe rather than writing a near-duplicate. The default pack's are read-only: to change one,
  `@BEAT@ probes fork <name>` (it becomes the estate's), or write a probe for what the pack does not cover.
- `hosts/<host>/facts/<name>.jsonl`: written only by `@BEAT@ run <name> <hosts...>` (never by hand).
- `hosts/<host>/model.md`: what it all means, every observed statement citing probe records.
- `hosts/<host>/questions.md`: what could not be determined.
- `page.md`: what was discovered on the whole estate, for the people who operate it (the `page` skill).

## Steps

1. **Context, at once.** Run every probe there is, on every host, in one go: `@BEAT@ probes run <hosts...>` (no
   hosts: every trusted live sensor). That is the estate's `probes/` and beat's default pack (`@BEAT@ probes` lists
   them), all in flight together, in about a minute, and their facts committed. Compare the hosts with
   `analyze <survey id>` (it prints one per probe), not by reading `hosts/*/facts/*.jsonl` yourself: beat groups the hosts
   by answer and shows the odd ones out. **Tell the SRE what they show before exploring further**: what each host is, what runs, what stands out. Then read `annotations/`, the probes'
   headers (what each covers, where it applies, what it cannot see) and `hosts/<host>/`. A failed assertion is
   information: that probe's assumptions do not hold here, which is what discovery should fix. The default pack is
   a reference and a quick start, written for common hosts: expect some of it not to fit, and where it does not,
   fork it and adjust it, or discover more. It is never the end of discovery. Hosts that answer
   alike are one tier: discover the tier once, not each host.
2. **Follow the inputs.** What a service does is decided by what it reads, so know every input of every workload. The
   `inputs` probe walks from each unit to its command line, its configuration, the files that one names, and so on.
   Its records (`process:<unit>/<program> input <path>`; SOURCE is what named it) are where you start, not the answer:
   it finds text that looks like a path or an address and does not know what any setting means. You do. Go on from it:
   - **What each setting means.** Read the configuration as someone who runs that product. A connection string, a
     `StorageHost`, a `backend`, a broker list is a dependency: say what it is (a database, a queue, a licence server),
     which host has it, and what this program uses it for. Then look at the other end: on that host, what listens on
     that port, which unit it is, and is this program connected to it now? Record it as a relation
     (`unit:slurmdbd.service -> host n7 unit:mariadb.service (database)`). If the other end has no sensor, say so.
   - **Work that no unit names:** a scheduler's jobs, cron, timers, what a person started. They have inputs too: read the
     job script or the crontab, and follow what it runs, loads and links to.
   - **What the walk did not follow** (`not_followed`): look whether any of it matters.
   - **A program with a unit file and no configuration:** where does it get its settings? If you know the product, look in
     its usual place and at its built-in defaults. Pass what you find as the parameter `known`, or fork the probe.
   - **Settings that name something without a path or a port:** a host name, a user, a service. They are inputs too.
   - **A script or an in-house program:** read it for what it opens and calls. For a compiled one, its text:
     `pipe(["cat", path], ["strings", "-n", "6"])`.
   - **A path on a network mount** (`file:<path> mount`): the file is on another host. Say which.
   - **Environment variables:** say how many there are, and name only those the product is known to read, that hold a
     path or an address, or that differ between hosts that should be alike.
   - **Mounts, as the host has them:** `read("/proc/1/mounts")`. osquery's `mounts` and `/proc/self/mounts` show the
     probe's own sandbox, where everything is read-only.
   - **A file newer than the process that reads it** (`mtime` and `started`) may not be in force yet.
3. **Explore.** Delegate to the `beat-investigator` subagent, one per host or tier: the hosts, the applicable
   annotations verbatim, what the
   existing probes already cover (so it does not redo it), and what to find out: what each workload is, how it
   starts, its configuration and what the settings mean, what it depends on (files, certificates, credentials, databases
   and other services, on this host or another), what normal looks
   like in its logs, and risks. Ask it to return, with each finding, the probe code that established it.
4. **Write the probes.** Rules, in order of importance:
   - **Find, do not hardcode.** Locate configuration from what runs: the unit's ExecStart, a `-c` flag in a
     command line, an `include`; fall back to the package default and say so in a comment.
   - **Check assumptions.** `one(osq(...), "expected one nginx master")`; `expect(s != None and s.readable, "no "
     + conf)`. On a host that differs, the probe must fail loudly at the assumption, never emit nothing. Where one
     bad item must not hide the others (each certificate, each unit file), loop with `each(items, fn)`: a failure
     then ends that item only.
   - **Emit observations, not verdicts.** Emit both sides and let the comparison happen centrally: a config value
     and the file's mtime *and* the process start time, never "pending"; a certificate's not-after date, never
     "expires soon"; a live sysctl *and* the value the files set.
   - **Records:** `emit(subject, key, value, source, kind = ...)`, values as strings; declare `kind` ("semantic" for
     settings, "metric" for counts and sizes, "time" for times, "identity" for names and addresses). SUBJECT is `kind:stable-id`
     (`unit:nginx.service`, `file:/etc/nginx/nginx.conf`, `cert:/etc/x.crt`, `endpoint:sched01:7520`), never a PID
     or the run's time. KEY says what (`listen`, `ssl_protocols`, `mtime`, `user`). SOURCE is `file:line`, an
     osquery table or `journal`. Relations are records too:
     `emit("unit:nginx.service", "loads", "file:/etc/nginx/nginx.conf", source)`.
   - **Readable.** A docstring header: what it covers, where it applies, its assumptions, what it cannot see, who
     wrote it and when. Code in `main()` and small named functions, one per concern, with a comment each; constants
     at the top. No cleverness an SRE has to decode.
   - **Logs through the log builtins.** `log_summary` + `emit_log_summary` for what normal looks like in a log
     (curate the templates with `logs` and pass them back as `log_summary(templates = [...])`); not regexes and
     counters over lines. A structured log you need numbers from (an access log's status codes, response times)
     may be aggregated with the `awk` tool.
   - **Builtins only, no secrets.** The `run` tool's description lists them. Certificate and key metadata through
     `osq` (osquery `certificates`) and `secrets()`, never their contents; passwords in config files as
     `password=<set>`, never the value.
5. **Run and check.** `@BEAT@ run <name> <hosts...>` for each probe, on every host it applies to (one survey; it
   prints the survey id), then `survey` or `analyze <id>` to see how the hosts compare. Exit 0, no failed assertions, and every observed
   statement you intend to make is supported by a record. Fix and re-run until it is. Read the records back from
   `hosts/<host>/facts/<name>.jsonl`. Before saving a probe, run its exact text with the `run` tool: the sensor
   checks names, types and structure before anything runs, and reports problems with file:line.
6. **Write `model.md`**: one paragraph on what the host is for (inferred, say from what); workloads, each with its inputs
   and what named them; listeners;
   relations (`A -> B (kind)`); expectations (what normal progress looks like); risks with dates. Tag every line
   observed (cite `probe:<name> <subject> <key>`) / stated (annotation) / inferred.
7. **Write `questions.md`**: what no probe could determine, why, and what would answer it; one sentence each.
8. **Propose what to watch.** The inputs that matter belong in a standing order's `files` (`@BEAT@ order guide`,
   "Watching what a program reads"): configuration, links to releases, programs, certificates and keys. Go through every
   input in the models, those of jobs, cron and people too: each is either watched, on the host that has the file, or
   left out with a reason. Leave out logs, state and what a package upgrade alone changes.
   The ports a service listens on and what it connects to belong in `listeners` and `connections` (the same guide,
   "Watching the network"). Say which pattern each is, from what you know of the product, and take every number from its
   configuration or its history: `why` names the setting. Set the order only when the SRE agrees.
   Keep notes beside each order (`orders/<name>.md`; the guide says what goes in): what is expected at each watchpoint, and what
   back to normal looks like. They are a first guess, and each investigation corrects them. Where the dispatcher runs
   (`@BEAT@ dispatch status`), write `brief.md` for it too: what the system is for, what it cannot run without, what it can lose,
   what is normal.
9. **Write the page.** Use the `page` skill: it makes `page.md`, or updates it with what this discovery found. Do it now, while
   you have the discovery in mind.
10. **Show and ask.** The probes are the main artifact: show them first, then a few lines on the host (purpose, top
   risks, open questions) and `git status`. Commit probes, model, questions and page only when the SRE agrees.
