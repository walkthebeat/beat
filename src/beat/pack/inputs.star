"""inputs: what affects each running service. For each program in a service: who started it, as whom, its memory and
CPU, and its inputs: the files, directories, addresses and environment variables it was given.

The walk: from the unit file, its drop-ins and the command line, each path named there is an input. It is read, if it is
text and not a secret, and each path named in it is an input too, until nothing new is named. SOURCE says what named it
(`/etc/slurm/slurm.conf:22`). Where nothing names a program's configuration, the usual place is tried (KNOWN), and
SOURCE says `known`. More of these: the parameter `known`, {"program": ["/path", "/pattern/*.conf"]}.

It finds what is written as a path or an address, and does not know what a setting means: that `StorageHost=n7` is a
database on another host is for the reader of these records to find.

Records: `process:<unit>/<program>` with one `input` or `address` per value, and `env:<NAME>`
  (`not_followed`: an input past the limit, named and not read); `file:<path>` with its kind,
  time, where a link leads, and the network mount it is on (watch such a file on the host that serves it).
Applies to: any systemd host with a beat sensor.
Assumes: a service's processes sit in cgroup /system.slice/<unit>.
Cannot see: a path built at run time or compiled into a program; a file read at the start that nothing names; services
  in containers and of users; what a scheduler, cron or a person started; the value of an environment variable not known to be safe (a token stands for it).
beat's default pack (written by Claude, 2026-12-26).
"""

KNOWN = {
    "chronyd": ["/etc/chrony/chrony.conf", "/etc/chrony.conf"],
    "dockerd": ["/etc/docker/daemon.json"],
    "haproxy": ["/etc/haproxy/haproxy.cfg"],
    "munged": ["/etc/munge/munge.key"],
    "mysqld": ["/etc/mysql/my.cnf", "/etc/my.cnf"],
    "nginx": ["/etc/nginx/nginx.conf"],
    "nfs-server.service": ["/etc/exports", "/etc/exports.d/*.exports"],
    "rsyslogd": ["/etc/rsyslog.conf"],
    "slurmctld": ["/etc/slurm/slurm.conf"],
    "slurmd": ["/etc/slurm/slurm.conf", "/etc/slurm/cgroup.conf", "/etc/slurm/gres.conf"],
    "slurmdbd": ["/etc/slurm/slurmdbd.conf"],
    "sshd": ["/etc/ssh/sshd_config"],
}
INPUTS_MAX = 100            # for one program, against a runaway walk; the next ones are `not_followed`
READ_MAX = 128 * 1024       # a configuration file is smaller
LEFTOVER = r"(/README|~|\.(bak|old|orig|save|swp|disabled|dpkg-\w+|rpm\w+|ucf-\w+))$"     # in an included directory, no program reads it
UNIT_DIRS = ["/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system"]
PROGRAMS = r"^/(usr/)?(s?bin|lib(64|exec)?)/"
KERNEL = r"^/(dev|proc|sys)(/|$)"
OUTPUT = r"^/var/(log|spool)/|\.(log|pid|sock|socket)$"      # an input to name, never one to read
PATH = r"""(?:^|[\s=:,;"'(\[{|>@-])(/[A-Za-z0-9_.@+~/-]*[A-Za-z0-9_])"""
URL = r"[A-Za-z][A-Za-z0-9+.]*://(?:[^/\s@]*@)?([A-Za-z0-9.-]+(?::[0-9]+)?)?[^\s\"']*"
ADDRESS = r"(?:^|[\s=,\"'(])((?:[A-Za-z][A-Za-z0-9-]*(?:\.[A-Za-z0-9-]+)*|[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+):[0-9]{2,5})(?:$|[\s,;\"')/])"
INCLUDE = r"(?i)^\s*[$@!]?(?:include(?:_?dir|_if_exists|config)?|confdir|sourcedir)[\s=]+[\"']?([^\"';\s]+)"
# systemd's own, and what every login has: no input of the program
ENV_PLAIN = r"^(INVOCATION_ID|JOURNAL_STREAM|NOTIFY_SOCKET|SYSTEMD_.*|MEMORY_PRESSURE_.*|LISTEN_.*|WATCHDOG_.*|MAINPID|PIDFILE|LANG|LC_.*|PATH|HOME|USER|LOGNAME|SHELL|PWD|OLDPWD|SHLVL|TERM|TZ|_|XDG_.*|(RUNTIME|STATE|CACHE|LOGS|CONFIGURATION|CREDENTIALS)_DIRECTORY)$"
NETWORK_FS = "('nfs', 'nfs4', 'cifs', 'smb3', 'ceph', 'glusterfs', 'lustre', 'fuse.sshfs')"

PROCESSES = """select p.pid, p.parent, p.name, p.path, p.cmdline, p.cwd, p.cgroup_path, p.start_time, p.resident_size,
                      p.user_time + p.system_time as cpu_ms, coalesce(u.username, p.uid) as user, pp.name as parent_name
               from processes p left join users u on u.uid = p.uid left join processes pp on pp.pid = p.parent
               where p.cgroup_path like '/system.slice/%.service%' and p.cgroup_path not like '/system.slice/beat-%'
               order by p.start_time, p.pid"""

# the paths a line names; an include's glob as the files it matches, its directory as the files in it
def paths_in(line, here):
    out = re_find_all(PATH, re_sub(URL, " ", line))
    inc = re_match(INCLUDE, line)
    if inc:
        pattern = inc[1] if inc[1].startswith("/") else path_join(path_dirname(here), inc[1])
        st = stat(pattern)
        if st != None and st.kind == "dir":             # include_dir 'conf.d'
            pattern = pattern.rstrip("/")
            out += [pattern] + [f for f in glob(pattern + "/*") if not re_match(r".*" + LEFTOVER, f)]
        else:
            out += glob(pattern)
        if "*" in pattern and "*" not in path_dirname(pattern):
            out.append(path_dirname(pattern))           # a file added there is an input too
    return out

def addresses_in(line):
    return [a for a in re_find_all(URL, line) + re_find_all(ADDRESS, re_sub(URL, " ", line)) if a]

# whether a path is worth naming: it is there, or its directory is (a file that should be there)
def is_input(path, st):
    if re_match(KERNEL, path) or len(path) < 3 or "//" in path:
        return False
    parent = path_dirname(path)
    return st != None or (parent != "/" and stat(parent) != None)

# why a file's text is not looked into; "" when it is
def why_not(path, st):
    if st == None or st.kind != "file" or re_match(OUTPUT, path):
        return "-"
    if st.secret:
        return "secret"
    if not st.readable:
        return "unreadable"
    return "large" if st.size > READ_MAX else ""

# what one file names: [(what, value, source)], read once however many programs use it
def named_by(path, cache):
    if path in cache:
        return cache[path]
    out = []
    why = why_not(path, stat(path))
    text = read(path) if why == "" else ""
    if text[:4] == "\x7fELF" or "\x00" in text[:1000]:
        why, text = "-", ""
    if why not in ("", "-"):
        emit("file:" + path, "not_read", why, "stat", kind = "semantic")
    script = text.startswith("#!")
    for n, line in enumerate(text.splitlines()):
        if re_match(r"^\s*(#|;|//|Documentation=)", line):
            continue
        if re_match(r"^Exec(Reload|Stop|StopPost)=", line):     # how it is signalled, not what it reads
            continue
        source = "%s:%d" % (path, n + 1)
        for p in paths_in(line, path):
            if not (script and re_match(PROGRAMS, p)):      # a script's commands are not its inputs
                out.append(("input", p, source))
        if not script:
            for a in addresses_in(line):
                out.append(("address", a, source))
    cache[path] = out
    return out

# the unit file, its drop-ins, and the drop-in directories, where a new file changes the unit
def unit_files(unit, fragment):
    out = [(fragment, "systemd")] if fragment else []
    template = re_sub(r"@.*\.service$", "@.service", unit)
    for d in UNIT_DIRS:
        for u in ([unit] if template == unit else [unit, template]):
            out += [(f, "drop-in") for f in glob("%s/%s.d/*.conf" % (d, u))]
    return out

# what the command line names, also relative to the directory the program runs in
def argument_paths(p):
    out = []
    words = [w for w in (p["cmdline"] or "").split(" ") if w]
    if words and words[0].startswith("/") and words[0] != p["path"]:
        out.append((words[0], "command line"))
    for w in words[1:]:
        out += [(x, "command line") for x in paths_in(w, "/")]
        if p["cwd"] and not re_match(r"^[-/]", w) and re_match(r"^[\w.-]+(/[\w.-]+)+$|^[\w-]+\.[a-z]{2,5}$", w):
            f = path_join(p["cwd"], w)
            if stat(f) != None:
                out.append((f, "command line, in " + p["cwd"]))
    return out

# from what is named at the start, nearest first, until nothing new is named: each path once, with what named it first
def walk(subject, start, cache, files):
    seen, addresses, level, left = {}, {}, start, {}
    for _ in range(INPUTS_MAX + 1):         # each round reads a new file or is the last
        below = []
        for path, source in level:
            if path in seen or path in left or not is_input(path, stat(path)):
                continue
            if len(seen) >= INPUTS_MAX:
                left[path] = source
                continue
            seen[path] = 1
            files[path] = 1
            emit(subject, "input", path, source, kind = "semantic")
            for what, value, src in named_by(path, cache):
                if what == "input":
                    below.append((value, src))
                elif value not in addresses:
                    addresses[value] = 1
                    emit(subject, "address", value, src, kind = "semantic")
        level = below
        if not level:
            break
    for path, source in list(left.items())[:INPUTS_MAX]:
        emit(subject, "not_followed", path, source, kind = "semantic")
    if left:
        emit(subject, "not_followed_count", str(len(left)), "INPUTS_MAX", kind = "metric")

def environment(subject, pid):
    if stat("/proc/%s/environ" % pid) == None:
        return                              # it ended since the processes were listed
    names = 0
    for v in environ(pid):
        if re_match(ENV_PLAIN, v.name):
            continue
        names += 1
        emit(subject, "env:" + v.name, v.value if v.value != None else v.hash, "environ", kind = "semantic")
    emit(subject, "env_count", str(names), "environ", kind = "metric")

# one program of a service: its processes together
def program(subject, unit, fragment, procs, known, cache, files):
    first = procs[0]
    emit(subject, "started_by", "systemd" if first["parent"] == 1 else (first["parent_name"] or "-"), "osq.processes", kind = "semantic")
    for u in sorted({p["user"]: 1 for p in procs}):
        emit(subject, "run_user", str(u), "osq.processes", kind = "semantic")
    emit(subject, "program", first["path"] or "-", "osq.processes", kind = "semantic")
    emit(subject, "started", iso_utc(int(first["start_time"])), "osq.processes", kind = "time")
    emit(subject, "processes_count", str(len(procs)), "osq.processes", kind = "metric")
    emit(subject, "memory_mib", str(sum_of(procs, "resident_size") // 1048576), "osq.processes", kind = "metric")
    emit(subject, "cpu_s", str(sum_of(procs, "cpu_ms") // 1000), "osq.processes", kind = "metric")
    start = unit_files(unit, fragment) if first["parent"] == 1 else []
    for p in procs[:20]:
        start += argument_paths(p)
    walk(subject, start + usual([first["name"], unit], known), cache, files)
    environment(subject, first["pid"])

def sum_of(rows, key):
    n = 0
    for r in rows:
        n += int(r[key] or 0)
    return n

def usual(names, known):
    return [(f, "known") for n in names for pattern in known.get(n, []) for f in glob(pattern)]

# what is there about each input itself
def describe(paths):
    mounts = osq("select path, device from mounts where type in " + NETWORK_FS)
    for path in sorted(paths):
        s, st = "file:" + path, stat(path)
        emit(s, "kind", "missing" if st == None else "secret" if st.secret else st.kind, "stat", kind = "semantic")
        if st != None:
            emit(s, "mtime", iso_utc(int(st.mtime)), "stat", kind = "time")
        at = ""
        for part in path[1:].split("/"):
            at += "/" + part
            to = readlink(at) if not re_match(r"^/(bin|sbin|lib|lib64|var/run|var/lock)$", at) else None
            if to != None:
                emit(s, "link", "%s -> %s" % (at, to), "readlink", kind = "semantic")
        for m in mounts:
            if path == m["path"] or path.startswith(m["path"] + "/"):
                emit(s, "mount", m["device"], "osq.mounts", kind = "semantic")

def main():
    known = dict(KNOWN)
    known.update(params().get("known", {}))
    units = {r["id"]: r["fragment_path"] for r in osq("select id, fragment_path from systemd_units where id like '%.service' and active_state = 'active'")}
    groups = {}
    for p in osq(PROCESSES):
        unit = re_match(r"^/system\.slice/(?:.*/)?([^/]+\.service)", p["cgroup_path"])[1]
        groups.setdefault((unit, p["name"]), []).append(p)
    expect(len(groups) > 0, "no processes in services (cgroup layout differs?)")
    cache, files = {}, {}
    each(list(groups.items()), lambda g: program("process:%s/%s" % g[0], g[0][0], units.get(g[0][0], ""), g[1], known, cache, files))
    # a service that is the kernel's work, with no process of its own
    running = {unit: 1 for unit, _ in groups}
    each([u for u in units if u in known and u not in running],
         lambda u: walk("unit:" + u, unit_files(u, units[u]) + usual([u], known), cache, files))
    describe(files)
