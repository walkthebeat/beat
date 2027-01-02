# The sensor's security model

For someone deciding whether to run `beat-sensor` on their hosts. Each statement here names the code that enforces
it. Decisions keep their ids (H16, C14, …), which the code's comments cite. What is not built yet says so.

## In one paragraph

The sensor runs as root and listens on no port. It connects out to a message bus (NATS) and runs only questions
that carry two signatures: one by a member of your org, whose credential your org root signed (the root's public key
is pinned on the host when you configure it), and a countersignature by your beat service. Each question is a
Starlark program run in its own short-lived systemd unit: read-only file system, no network, no devices, limits on
memory, tasks and time, secret files replaced by placeholders. Its answer is masked for known secrets, sealed to a
key only the service holds for that survey, and signed by the sensor. Neither the service nor its operator can make
a sensor run anything on their own.

## The parts

```
 your machine                         beat service                          your host
 ────────────                         ────────────                          ─────────
 beat / beat-mcp                      collector, store, API                 beat-sensor (root, systemd service)
   org root (a key file)                                                       pins: your org root(s), the
   member key + credential              countersigns questions                 service's collector key(s)
   (short-lived, signed by the root)    from members of orgs whose             │
 signs each question ──── HTTPS ────►   live sensors pin that root ── NATS ──►  admits (H16, C14), runs beat-probe
                                        opens answers in memory,               in a transient unit, masks (gate 1),
                                        checks again (gate 2), stores  ◄─────  seals to the survey key, signs (C16)
```

## Whom the sensor obeys

- **H16. Sensors pin the org root; members sign with short-lived keys the root certified.**
  - The root is an Ed25519 key pair of your org. Its private half lives on a machine of yours (`beat keys`); it signs
    members' credentials and nothing else. Its public half reaches each host once, on the configure line
    (`beat-sensor configure --org-root NAME=KEY`), and is written to `/etc/beat-sensor/roots/NAME.pub`. It is never
    re-read from anywhere: a change to whatever carried it cannot re-root the fleet later.
  - A member's credential is signed JSON, `{kind: "member", name, key, not_before, not_after, issuer}`, valid for 30
    to 90 days. The member makes their own key pair; the root signs only the public half.
  - Per question, offline, the sensor checks (`sensor/src/main.rs` `admit`, `sensor/src/seal.rs`
    `check_credential`): the credential in `Beat-Cred` is signed by a pinned root, of kind `member`, valid now (5
    minutes of clock skew allowed); its member is not on the deny list; the question is signed by the credential's
    key (`Beat-Signature`); a collector key countersigned the same bytes (`Beat-Countersignature`).
  - **The deny list** ends a member's credentials before they expire (a stolen laptop, someone who left). The root
    signs it, with a sequence number. The service relays it over the bus; the sensor takes a list only when a pinned
    root signed it and its sequence is higher than the one it holds, and keeps it in
    `/var/lib/beat-sensor/state/deny.json`, so a restart cannot roll it back. A compromised service can withhold a new
    list (until the denied credentials expire) but cannot forge, shorten or roll one back.
  - **Where the root lives** (2026-11-01, with the user, after managing one org from two laptops: the second laptop
    silently made a second root, and the host enrolled from the first refused its questions). The root is made only
    on purpose, `beat org init`, once per org: it refuses when the org's sensors already pin a root (their
    heartbeats say which) and sends you to `beat creds init`; shows the root once, as one line
    (`beat-org-root:NAME:KEY`, NAME the date and the key's fingerprint, so two roots never share a name), to keep
    in a password manager; asks for it to be pasted back; certifies the laptop; and does not keep it (`--keep` does,
    the user's choice, at their own risk: a root on disk is as safe as that disk). Every laptop, the first included
    once its credential runs out, gets a credential with `beat creds init`, pasting the root (hidden) or reading
    it (`--root FILE`, `--root -` from a password manager's command line); `beat keys deny` takes it the same way.
    `beat sensors add` needs only the credential: the root's public half is kept next to it. A stolen laptop then
    exposes a credential that ends within 30 days and can be denied at once; a root on it would let the thief
    certify anyone, and the only remedy would be configuring every host again.
    - *Rejected: one password manager's integration* (1Password's `op`, Bitwarden's `bw`, `pass`): there is no
      common interface, Google Password Manager has no command line at all, and naming one imposes it. Copy and
      paste is the interface every manager has; `--root -` lets a command line feed it.
    - *Rejected: the OS keychain* (macOS Keychain, libsecret): the root stays on each laptop, so a second laptop is
      as hard as before and a stolen one as bad.
    - *Later: certify without the root reaching the laptop*, as a certificate request: the new laptop prints its
      public key, the root's holder signs it, the laptop takes the credential. Then the root can sit in a vault
      that signs without exporting it (Vault's transit engine does Ed25519): the enterprise form.
- **H15. Never a vendor CA, never the OS trust store.** Whoever runs a CA the sensors trust could issue a credential
  for anyone. The root is yours. Corporate PKI (an X.509 CA you pin, with the subjects it may certify) is planned as
  a second kind of root; the OS trust store is never one, since it holds every public CA.
- **C14. Authority is in the message, not the connection.** A question carries everything needed to judge it. Access
  to the bus lets you deliver a question, not have it run.
- **Replay.** A question carries its survey id, when it was issued, its deadline and its time limit, all covered by
  both signatures. The sensor refuses one issued before it started (5 s skew), one whose deadline is past or further
  than its time limit allows (at most 300 s, plus 60 s), and a survey id it has already seen (`admit`). `Beat-Targets`
  names the hosts a question is for; others drop it.

## What a question can do

A question is a Starlark program (`docs/probes.md`) run by `beat-probe` in a transient systemd unit
(`sensor/src/runner.rs`):

| Property | Value |
| --- | --- |
| File system | `ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp=yes`: everything read-only |
| Network | The host's network namespace, to read, not use: netlink and unix sockets only (`RestrictAddressFamilies`), `IPAddressDeny=any`, no `CAP_NET_ADMIN`. A question that calls `capture()` keeps `PrivateNetwork=yes` and gets a reduction of the host's traffic from the sensor (below) |
| Devices, kernel | `PrivateDevices`, `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectControlGroups` |
| User | `beat-question`, a system user (`--question-user`; the sensor's unit makes it with `systemd-sysusers` before the sensor starts, the NixOS module declares it), not root: its capabilities below are ambient. A sensor without it runs questions as root and says so in its heartbeat (`question_user`) |
| Privileges | `NoNewPrivileges`, `RestrictSUIDSGID`, `LockPersonality`; capabilities limited to `CAP_DAC_READ_SEARCH` (read any file) and `CAP_SYS_PTRACE` (read other processes' `/proc`), plus `CAP_BPF` and `CAP_PERFMON` only for a question that uses a `trace()` entry of the built-in eBPF catalog |
| Limits | `MemoryMax=1G`, `TasksMax=64`, `CPUQuota=100%`, `RuntimeMaxSec` = the question's time limit |
| The sensor's key | `InaccessiblePaths`: no question sees it in any form |
| Secret files | replaced by placeholders (below) |

- Starlark has no I/O of its own. Everything a question reads goes through beat's built-ins: files, osquery
  (`osqueryi`), the journal, and WASM tools (coreutils, jq, awk, the log miner) run under wasmtime with only the
  directories they are given. `beat-probe check` refuses a program that is not shaped as a probe before it runs.
- `capture()`: the sensor runs tcpdump for the question in a unit of its own: a dynamic user with `CAP_NET_RAW`
  only, packet and unix sockets only, the send system calls refused, read-only, `MemoryMax=256M`, stopped after the
  capture's seconds. The question names a view, an interface, an address, a port and a protocol, each checked by the
  sensor, which writes the filter; it never passes tcpdump an expression or option of its own. The stream goes to the
  question over a socket only that question is given, and is reduced there to counts, groups and a few examples: no
  packet, payload or file leaves the host or stays on it. Headers, DNS questions and the plaintext TLS handshake
  (names, versions, ciphers, alerts) are what a question learns. One capture at a time per host.
- One question per unit; at most two run at once by default. A question past its limits is killed by systemd, not
  by the sensor's goodwill.
- **The host's network, read-only (2026-11-12).** Until sensor 0.2.2 a question had a network namespace of its own,
  which made every network view answer for an empty sandbox, silently: osquery's `routes`, `interface_*` and
  `iptables`, `/proc/net`, `/proc/sys/net` (an agent found the host's state only through `/proc/1/net`, docs/spikes.md,
  scenario 3). A question now runs in the host's namespace and cannot use it: no IP or packet sockets, `IPAddressDeny`
  on top, and netlink dumps only (every netlink change needs `CAP_NET_ADMIN`, which the unit has not). Unix sockets
  stay allowed: osquery reads systemd over D-Bus (`systemd_units`), and glibc names interfaces through one; banning
  them answered both wrong. In the host's namespace they reach abstract sockets too, which a private namespace hid;
  as `beat-question` (below), what those admit is what any unprivileged user may.
  A question that calls `capture()` still has a network of its own. What it reads at `/proc/net` is process 1's, the host's; for
  `/proc/sys/net` and osquery's network tables it gets the sandbox's, and a note says so for the first.
  The root-test `question_network` (`sensor/src/runner.rs`) tries each kind of socket from a question's real unit.
  Reading the host's firewall rules needs `CAP_NET_ADMIN`: to come through the sensor, as capture does.
- **Questions run as `beat-question`, not root (2026-11-12).** As root with its capabilities bounded, a question was
  still admitted by every unix socket owned by root, which checks the uid, not capabilities: systemd's
  `/run/systemd/private` and the system bus took its commands (measured on systemd 255: from a question's unit,
  `StopUnit` stopped a host unit). Starlark opens no sockets; this was about the native code under it (beat-probe,
  osqueryi). The private network namespace never covered it: path sockets ignore network namespaces. As a system user
  with `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE` ambient, a question reads what it read before (the debugging
  regression: every read, osquery, the journal, the tools, the pack), and D-Bus answers it as an unprivileged caller:
  unit state yes, `StopUnit` "Interactive authentication required"; systemd's private socket refuses it. eBPF tools
  under `trace()` load with `CAP_BPF` and `CAP_PERFMON` ambient. A fixed user, not `DynamicUser=`: the system bus
  dropped a dynamic user's connection, and osquery's `systemd_units` came back empty. The capture broker's socket
  belongs to that user, mode 0600. The root-test `question_network` runs as both: as root it stops a unit, as
  `beat-question` it cannot.

## What a watchpoint can do

A question runs once and answers. A **standing order** stays on a host and answers later, when something happens. It is
a list of **watchpoints**. A watchpoint is a standing, read-only question about one stream of observations, which
answers (a **hit**) only when its condition comes true. An order holds nothing else: it is data, with no code and no
command, and a field the sensor does not know refuses the whole order.

An order is signed as a question is, by a member and by the service, and the sensor checks both. It lives for weeks, so
three more things are checked (`sensor/src/orders.rs`; the rules are in `docs/protocol.md`, "Standing orders"):

- **An old order cannot be sent again.** Only a newer one replaces the one held, also across a restart.
- **An order ends with its owner.** It cannot outlive its owner's credential, and it stops within 20 seconds or so of its
  owner going on the deny list.
- **The service cannot end one.** That takes a member's signature. The service can only fail to pass one on.

A sensor installed anew holds nothing, so it takes any order for its host that is still in force, an older one too.

`beat-sensor watch` runs one order from a file, which is how the sensor starts it and how one is tried by hand.
Members set orders with `beat order set` (`docs/guide/watching.md`).

Five things hold for every watchpoint, whatever its order says:

| It | Means | Held by |
| --- | --- | --- |
| **picks from closed sources** | log lines (the journal, and log files the order names), programs started, logins, services ending, out-of-memory kills, changes to the files the order names, the state of the ports and of the connections it names, CPU, memory, memory per service, disk traffic; and only the fields each source has | the sensor, before it runs (`norm/src/bounds.rs` `check`; `sensor/src/watch.rs` `SOURCES`) |
| **changes nothing** | it cannot write to the host (but for its own two series files, below), open a connection, or signal a process that is not its own user's | the kernel, through two systemd units (below) |
| **has a fixed cost** | memory, CPU, and hits an hour have ceilings | systemd for memory and CPU, the sensor for the rest (below) |
| **says little** | a hit says which watchpoint, when, which condition and by how much, and names the key: a program's path, a unit, a user, an address, a file. Never a program's arguments or a file's content. The shape of a log line leaves as a hash | the sensor (`egress`) |
| **ends** | an order names its owner and when it expires, at most 30 days ahead | the watcher, and systemd a minute later (`RuntimeMaxSec`) |

So the worst a bad watchpoint does is use a bounded amount of the host and send a bounded number of useless hits.
**Taking one away is not bounded by this:** it harms nothing on the host, but something is no longer watched.

**Ceilings.** They are the sensor's; an order can only ask for less. Judgements, above what a two-hour lab run with six
faults needed.

| What | At most |
| --- | --- |
| Watchpoints; log files; files watched for changes; ports; connections | 32; 8; 128; 64; 64 |
| Keys (distinct programs, templates, ...) | 1000 a watchpoint, 10 000 an order |
| A key's fields, and the length of each | 4, 256 bytes |
| Interval | 10 s to an hour |
| Hits | 300 an hour from each watchpoint. The rest are counted, and a `quota` hit says how many |
| The watcher | 256 MiB, 20% of one CPU |
| The tracing of programs started | 256 MiB, 10% of one CPU |
| The tracing of ports and connections | 256 MiB, 10% of one CPU, 65,536 connections |

The ceiling on hits is per watchpoint, so that flooding one does not silence another. Flooding does blind the one
flooded: past its keys, what is new is no longer told apart. It says so once, with an `overflow` hit.

**The units** (`sensor/src/watch_unit.rs`), all as `beat-question`, with the hardening a question has, a network
namespace of their own with no IP or packet sockets, and a file system that is empty but for programs, `/proc` and
`/sys`:

| Unit | Sees besides | Capabilities |
| --- | --- | --- |
| `beat-watch`: the models and the hits | `/etc/passwd`, the journal, the directories of the order's log files | none; `CAP_DAC_READ_SEARCH` if the order names log files |
| `beat-watch-exec`: execsnoop, only if the order watches programs | nothing | `CAP_BPF`, `CAP_PERFMON`, `CAP_DAC_READ_SEARCH` |
| `beat-watch-net`: sockwatch, only if the order watches ports or connections | the host's network, but it can make no socket | `CAP_BPF`, `CAP_PERFMON` |

- **Why apart.** On recent kernels `CAP_PERFMON` lets a process read any other's environment, where passwords are. The
  units that hold it run one fixed program each, and read nothing an outsider wrote but programs' names.
- **Log files.** One that the secret patterns name is refused (the rule `read()` has), and so is one whose directory
  holds a secret the live check finds, or is as wide as `/etc`, or which is a link out of its directory.
- **Files watched for changes** (`sensor/src/watch_files.rs`). `beat-sensor watch` looks at them, as root and outside the
  units, because the watcher would have to see their directories. It resolves the path and asks for its metadata every 10
  seconds. It never opens a file, so an order may name a secret one: a hit says that a key was replaced, and nothing about
  the key. The watcher is told the path the order named and one word. A user who can change a link on that path can make
  it lead to any file. That tells them nothing, as hits go to the order's owner.
- **Ports and connections** (`sensor/bpf`, `sensor/src/watch_sockets.rs`). sockwatch is a set of programs in the kernel, on the
  sending, the arrival and the retransmission of a segment, and on a socket's changes of state. They keep, for the ports
  the order names, who is at the other end, since when something waits, and how attempts to connect ended. They read a segment's header, never what it
  carries, and change nothing. The unit is in the host's network, because sockwatch sees the network it is in, and it may
  not make a socket there. Its lines go to `beat-sensor watch`, which tells the watcher the service and the name that the
  order gave, a state from a closed list, how many connections are in it, and the first five addresses at the other end.
- **Series files.** The watcher writes each interval's value of every series, and what its model expected, to
  `/var/lib/beat-sensor/state/series/` (`a.jsonl`, `b.jsonl`: an hour each, so two hours at most), bound read-only into
  each question as `/run/beat-series`. It is the one
  directory it may write, bound into its unit, `0700` and owned by `beat-question`, so questions (the same user) read it
  and nobody else does. It holds what a hit names (units, levels, devices, programs' paths) and numbers; a template
  as its hash. It leaves the host only in a question's answer (the `series-since` pack), past the secret check like
  any answer. Its size is bounded by the order's keys: about 24 MB at 10 000 series.
- **A source that ends, ends the watcher.** One that went on without it would be blind and not say so.
- **One watcher a host:** the units' names are fixed, so a second start replaces the first. The units outlive a
  `beat-sensor watch` that is killed outright, until the next start or the order's end.
- The root-test `watch_sandbox` tries each way out from inside each unit, after showing that each works outside them.
  CI runs it.

## A sensor in a Kubernetes pod

On Kubernetes the sensor is a DaemonSet (`packaging/kubernetes`, `docs/guide/kubernetes.md`), and the host's systemd
is not its to command. So the sensor makes each question's sandbox itself (`sensor/src/bwrap.rs`, `--bwrap`), with
the same properties as the unit above:

| Unit (above) | In the pod |
| --- | --- |
| The host's file system, read-only | bubblewrap: each top-level entry of the host's `/` (a read-only hostPath) bound read-only into a new root, which is then made read-only; the sensor's own `/nix` added for its programs |
| `PrivateTmp`, `PrivateDevices`, `ProtectKernelTunables` | a private `/tmp`, a minimal `/dev`, `/proc/sys` read-only |
| Netlink and unix sockets only | a seccomp filter: `socket()` and `socketpair()` with any other family fail. A question that calls `capture()` gets no network at all |
| `beat-question` with two capabilities ambient | `setpriv`: an unprivileged uid (`--question-uid`), no groups, `no_new_privs`, the same capabilities as ambient, inheritable and bounding set, `CAP_BPF` and `CAP_PERFMON` added only for a `trace()` entry |
| `MemoryMax`, `TasksMax`, `CPUQuota`, `RuntimeMaxSec` | a cgroup per question under the pod's own: `memory.max` (no swap), `pids.max`, `cpu.max`, killed whole at the time limit. Questions count against the pod's limits |
| `InaccessiblePaths` (the sensor's key) | an empty file or directory bound over it |
| Placeholders over secret files | the same placeholders, bound over each (not over a symbolic link: the file it leads to is covered on its own) |
| `capture()`'s tcpdump unit | tcpdump in a sandbox of its own: the next uid, `CAP_NET_RAW` only, packet and unix sockets only, the send calls refused |

What the pod is given, and why: the host's PID and network namespaces and its `/` read-only, so questions see the
host as they do without Kubernetes; `privileged`, to make mount namespaces and cgroups for each question. That is root
on the node, as the host install is, and needs a namespace that allows privileged pods. It needs no API access
(`automountServiceAccountToken: false`): its only token is the projected one it enrols with (audience
`beat-enroll`, an hour). Its key and state are in `/var/lib/beat-sensor` on the node, so a restarted pod is the same
sensor. The regression test (`debugging_regression_bwrap`) runs the same reads, refusals and probes under this sandbox
as under units.

### The cluster sensor

What only the cluster's API knows (a Pending pod, Events, rollouts, quotas) is answered by one more sensor per cluster
(`packaging/kubernetes/beat-cluster.yaml`), an ordinary pod: not privileged, not root, every capability dropped, the
runtime's seccomp and AppArmor profiles, read-only root (Pod Security "restricted"). It has no host to read, and
bubblewrap cannot work there (it needs those profiles off), so each question is sandboxed without privilege
(`sensor/src/landlock.rs`, `--landlock`):

| Unit (above) | In the cluster sensor |
| --- | --- |
| The host's file system, read-only | Landlock: read and execute under `/nix` (its programs) and the tools and their cache; nothing else opens, nothing is written |
| Netlink and unix sockets only | seccomp: `socket()` and `socketpair()` fail for every family. No network |
| `beat-question` | the sensor's own uid with `no_new_privs`; on Landlock ABI 6 and later (Linux 6.12), signals and abstract sockets scoped to the question. Before that a question could signal the sensor |
| `MemoryMax`, `RuntimeMaxSec` | no cgroup per question: beat-probe's own limits, the container's memory limit, the sensor's deadline kill. `RLIMIT_FSIZE` 0, `RLIMIT_CORE` 0 |
| `InaccessiblePaths` (the sensor's key) | outside Landlock's paths, as is the API token |

A kernel without Landlock (before 5.13, or with it disabled) refuses to start the sensor.

It reads the API with a ClusterRole of `get`, `list` and `watch` on the kinds it keeps (`sensor/src/kube.rs`): no
verb that writes, no Secrets, no ConfigMaps. Pod specs carry env values in plain text, so `k8s()` gives a question
each container env value as `environ()` gives a process's: names known to be safe shown, the others a token that
becomes a keyed hash at the collector. Command lines and annotations are passed as the API has them. The question
gets the snapshot as files the sensor opened for it, so it needs neither the token nor network.

## Secrets

- **Placeholders.** The unit binds a placeholder over each secret file (keys, keytabs, credential caches,
  `/etc/shadow`, …). A question sees that a file is a secret, and its metadata through `secrets()`, never its bytes.
  Placeholders need concrete paths before the unit starts, so the patterns are enumerated in two ways:
  - **Fixed paths and single-level globs** (`/etc/shadow`, `/etc/ssh/ssh_host_*_key`, `/home/*/.ssh`, …): checked live
    before each question (`beat-probe secrets --live`). They are never stale.
  - **Recursive patterns** (`/etc/**/*.key`, `/opt/**/*.key`, `/opt/**/*.keytab`, `/srv/**/*.key`,
    `/var/lib/**/*.keytab`): walked in the background at the sensor's start and five minutes after each walk ends, in a
    unit of its own (read-only, no network, a quarter of a CPU, 256 MiB, idle I/O priority), and questions use the latest
    result, with each path checked against the disk first. **So a new file under one of these patterns has no
    placeholder until the next walk ends:** `read()` refuses it at once, as beat-probe checks the patterns itself on
    every read, but a tool or `osqueryi` in a question could read it in that window.
  - A question never runs without this. Until the first walk ends (it waits up to half of its time limit), when the
    latest walk is over an hour old, or when the live check takes over 10 s, it is refused with an error of kind
    `secrets`.
  - **What the walk does not enter:** container storage, where it is configured (Docker's data root, containerd,
    Podman, kubelet's pods), and network, FUSE and layered mounts. A budget (300 s, 5 million entries) stops it on
    anything else that is large. The live check does not touch network mounts either, so `.ssh` in NFS homes has no
    placeholder. Files in those places stay readable to a tool or `osqueryi` in a question, and `read()` refuses only
    what the patterns name. The heartbeat (`secret_walk`) and the note of any run that calls `secrets()` say what was
    left out.
  - **Paths systemd cannot express** (a quote or a control character in the name) get no placeholder, and are reported
    the same way.
  - **Kubernetes credentials** are secret wherever the sensor runs: every pod's mounted Secrets and projected volumes
    (service-account tokens) under `/var/lib/kubelet/pods`, `/var/run/secrets` and `/run/secrets` (as a container sees
    them, through `/proc/<pid>/root`), the kubelet's and control plane's keys and kubeconfigs, etcd's data, and k3s's
    (`/etc/rancher/k3s/k3s.yaml`, its server token, TLS and database). Their placeholders come from the live check.
  - `/proc/*/environ` is not enumerated: `read()` refuses it, and so does each other way there (below).
- **Processes' environments.** A question gets them through `environ(pid)`: every variable's name; the value of a short
  list of names known not to be secrets (`PATH`, `PYTHONPATH`, `CLASSPATH`, `LD_LIBRARY_PATH`, `JAVA_HOME`, `LANG`,
  `LC_*`, `TZ`, `HOME`, `USER`, `PWD`, `SHELL`, and the JVM option variables `JAVA_OPTS`, `JAVA_TOOL_OPTIONS`,
  `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`, `CATALINA_OPTS`); and for any other value, a token the question cannot read.
  - **Allowed values are masked first:** a URL's password or token in any of them, and in the JVM variables, the value of
    any option named like password, passwd, pwd, secret, token, credential or key. Gate 1 then scans what is emitted.
  - **Other values leave the host as an unkeyed SHA-256, sealed to the collector, which replaces it with an HMAC under
    the org's estate key before anything stores it.** A sensor has no key an org's hosts share, and a plain hash of a
    short value can be guessed, so the hash is keyed at the collector. So hosts compare equal when values are, the
    collector process briefly holds the digest, and running `beat-probe run` on its own (no collector) shows the digest.
    A service whose rules predate `beat-env-value` keeps the digest in the answer: the service's rules must be updated
    before a sensor with `environ()`.
  - `osq()` refuses `process_envs`, `docker_container_envs`, `process_events` and `docker_containers.env_variables`
    (name that table's columns: no `*`), reading the query as SQLite's tokenizer does, so case, quotes, comments,
    aliases and subqueries do not help, and refuses osqueryi's dot commands. A string equal to one of these table names
    is refused too, as SQLite takes a string as a table name in `FROM`.
  - `read()` and `sample()` refuse `/proc/<pid>/environ` and `mem`, in `task/<tid>/` too.
  - **Tools have no `/proc/<pid>`:** nothing under it is mapped into them, as a mapping cannot leave one file out and a
    tool can build any path. A pipe that names `/proc` gets a copy of its own small files (`meminfo`, `stat`, ...) and its
    directories (`/proc/sys`). For the rest, `stdin = read(path)`, which a tool's failure says.
- **`/proc` is how a question debugs, so a path through it is judged by what it leads to.** With `CAP_SYS_PTRACE`,
  `/proc/1/root/etc/shadow` is the real file, past every placeholder, and `/proc/1/root/tmp/x` is how a question reaches
  a file in the host's `/tmp`, its own being private.
  - `read()` and `sample()` resolve `/proc/<pid>/root/...` and `cwd/...` inside that process's root (symlinks followed
    there, `..` stopping at it) and apply the patterns to the result. So a container's `/etc/shadow` is refused and its
    other files are as readable as the host's. The check and the read are two steps: a process that swaps a symlink
    between them could win that race.
  - `/proc/<pid>/fd/N` and `map_files` are judged by the file the link names, a deleted one by its old name. A socket,
    pipe or memfd names no file and is refused; `readlink` and `list_dir` work on all of them.
  - A symlink on the host is judged by where it leads. The sensor's keys are refused by path, as `/proc/<pid>/root`
    would otherwise reach them past the mount that hides them.
  - **The patterns are what is refused, not secrets in general:** a key at a path no pattern names, or a hard link to one,
    is readable through these doors as it is directly.
  - **`osq()`, best effort:** for `hash`, `file`, `yara` and `augeas`, literal paths through a process's root, cwd or fd
    are refused, as written or as a pattern, and so is any query that builds strings (`||`, `printf()`, `replace()`...).
    This is not a boundary: a path taken from another table's column is not seen. `osqueryi` holds `CAP_SYS_PTRACE`.
  - On RHEL-family hosts SELinux may forbid systemd to mount over some of them. The sensor then runs questions
    without the placeholders and says so in its heartbeat (`sandbox: no-secret-mounts`). `beat-probe` still refuses
    to read those files, but a program it starts (`osqueryi`) could.
- **C23. Files of known meaning are read for what they mean** (`probe/src/transform.rs`): a keytab as `klist -k`
  would show it, a certificate as its subject, issuer and validity, a private key as its type and public
  fingerprint, `/etc/shadow` as each user's status and ages. Never the secret itself.
- **Gate 1** (`probe/src/secrets.rs`): everything a question emits is scanned before it leaves the host.
  - Tokens of known shape (the Betterleaks rule set, `probe/rules/`) are masked with a marker
    `«secret:<kind>:sha256:<prefix>»`, so equal values still compare across hosts. A mask on the sensor is final.
  - Suspicious values (high entropy, secret-like keys) are flagged, not masked: hashes and UUIDs score high too.
  - It runs in the runtime, on what the program emits; a program cannot turn it off.
- **Gate 2** runs at the service, on every answer, by a different method, before anything is stored. It is the
  service's, not the sensor's, and outside this repo.

## What leaves the host

- **Answers only, sealed and signed (C16).** Each answer is sealed to the survey's public key with HPKE (RFC 9180,
  base mode: X25519, HKDF-SHA256, ChaCha20-Poly1305), with the survey and the host bound into it, and signed with the
  sensor's own key. Only the service holds the survey's private key; whoever runs or breaks into the bus reads
  nothing.
- **Heartbeats**, every 10 s, signed: the sensor's name, version, labels and start time; the roots it pins (names
  and public keys) and its collector keys' names; the deny list's sequence; whether its sandbox is complete.
- **C21. Logs are not collected.** Questions can summarise logs on the host (templates, counts) and return extracts
  someone asked for; nothing is shipped continuously.
- Nothing else: the sensor opens no port and connects only to the bus; to the service's API for its bus login
  (every half hour) and when you run `configure` or `enroll`; and, with `--attest aws`, to the instance metadata service and AWS STS for its identity
  token (`sensor/src/aws.rs`).

## Enrolment: admitting a sensor to the service

Enrolment decides which sensors the service believes and lets on the bus. It does not decide whom a sensor obeys:
that is the root (H16).

- **H9. Install is separate from configuration.** Installing changes nothing about whom the sensor obeys and
  starts nothing: the unit runs only once `/etc/beat-sensor.env` exists. `beat-sensor configure` writes it later, with
  the root from your machine and the bus and collector keys from the service (`sensor/src/configure.rs`).
- **H4. Enrolment is an exchange:** the sensor's public key and one proof, signed by the sensor's key
  (`sensor/src/enroll.rs`). Three kinds of proof:
  - **H14. Approval:** the host prints a code and its key's fingerprint; a member compares them and approves
    (`beat sensors approve`). No secret on the host.
  - **H5. A rollout token:** made by a member for N hosts and a time, given to the host in a root-only file and read
    once. It is bound to the key it enrols.
  - **H13. Attestation:** an identity the host already has (an OIDC token from Kubernetes or a cloud, or AWS STS's
    signed identity token), checked against a trust policy your org sets: the issuer, the audience, the claims that
    must match, and which claim names the sensor.
- **What a stolen proof gets:** a fake sensor enrolled under that name. Its answers pollute your store; it commands
  nothing, and it sees only the questions it is asked.

## The bus: every sensor logs in with its own key (H17)

NATS runs in operator mode: nobody connects without a login, and each login allows only its own subjects. The code:
`sensor/src/bus.rs`; the subjects: `docs/protocol.md`, "Logins".

- **A sensor's login is a JWT for its own enrolled key,** minted by the service for a request signed with that key
  (`POST /v2/bus-credential`, kind `bus`) and valid an hour. The sensor renews it at half life and hands the newest
  to the NATS client at every connection; the server drops a connection whose login expired. No secret is stored
  for it: the key is the one the sensor already has, and the JWT names only its public half.
- **What it allows:** receiving questions sent to every sensor and to this one by name, sending its own acks,
  answers and heartbeat, its builtins guide, asking for the deny list; replies on an inbox of its own. Not: another
  sensor's questions or heartbeat, sending questions; the bus keeps nothing (no JetStream, 0.3).
  Signatures still decide what is believed; the login decides who is on the bus and what it can see.
- **A removed sensor** (`beat sensors remove`) gets no new login: it is off the bus within the hour.
- **The nonce is signed only if it looks like one.** NATS's server sends a nonce for the client to sign, with the
  same key that signs answers and heartbeats. Every beat signature covers canonical JSON (`{"v":1,"kind":...`), and
  the sensor signs a nonce only if it is 8-64 characters of `[A-Za-z0-9_-]`, which nats-server's nonces are and a
  JSON object never is: a bus (or something impersonating it) cannot get a beat message signed by sending it as a
  nonce.
- **TLS to the bus:** a `wss://` bus address (NATS over WebSocket on 443, as the hosted service gives) or a `tls://`
  one uses TLS, checked against the system's roots. A `ws://` or `nats://` address does not, so keep that to a
  network you trust; answers are sealed and signed either way, but who talks to whom is visible.
- **Not built yet:** an attested sensor attesting again for each login (today it renews with its key, as the others
  do).

## The binary you run

- **M16. One image, checked block by block.** The sensor ships as a squashfs image of its Nix closure with a
  dm-verity hash tree (`packaging/sensor/`). systemd mounts it at `/nix/store` in the sensor's unit and in each
  question's unit only; the kernel checks every block as it is read, so a modified image fails on read. The
  installer checks every file against SHA-256 hashes built into it.
- **Not yet reproducible bit for bit.** `nix build .#beat-sensor-image` at a release's tag is meant to give the
  release's `beat-sensor.roothash`, but a rebuild can differ in the type order of a few eBPF tools, so today equal
  hashes prove the image and different ones prove nothing: `docs/reproducibility.md`. Public releases carry a build
  attestation (`gh attestation verify FILE -R walkthebeat/beat`), which says which workflow built a file.
- On a host with Nix, the sensor can also run as a Nix closure (`packaging/nix/`).

## What a compromised beat service can do

| It can | It cannot |
| --- | --- |
| read the answers it opens (gate 2 masks known secrets before storing) | make a sensor run a question no member of your org signed |
| refuse to relay questions, or withhold a new deny list | forge a member credential, add or remove a deny-list entry, roll a sensor's deny list back |
| enrol fake sensors (they command nothing) | read a secret file's bytes, which no question can read |
| keep a removed sensor's login alive, or mint any login it likes | get a sensor to sign anything but a nonce-shaped string with its key |

## Reporting a vulnerability

`SECURITY.md`.
