"""Listening sockets with their owning process and unit, and TCP connections with who is at the other end, coarsened
to (process, remote port) for outbound ones and (process, local port) for inbound ones.

`inbound:` and `outbound:` are established now. `closed-inbound:` and `closed-outbound:` ended in the last minute or so:
the side that closes first keeps the address for 60 s (TIME_WAIT). So a look a minute misses few connections, however
short, if both ends are looked at. Which process had a closed one is known only for a port that is still listened on.
A socket that no process holds is the kernel's, and its process is `kernel`: NFS, both ends.

Applies to: any Linux host with a beat sensor.
Assumes: osquery listening_ports / process_open_sockets see the host's sockets (they read per process, so they do
  even on a sensor whose questions run in a network namespace of their own, before 0.2.3).
Cannot see: UDP "connections" (connectionless), connections that ended over a minute ago (use trace("tcpconnect")),
  hostnames of remote IPs (no reverse lookup). More than PEERS addresses at one port are counted, not listed.
  Remote IPs of cloud endpoints (SSM) rotate: expect drift there.
beat's default pack (first written by Claude in a discovery, 2026-10-31; reviewed).
"""

LISTEN_SQL = """select distinct p.name, l.address, l.port, l.protocol, p.cgroup_path
                from listening_ports l join processes p using (pid)
                where l.port != 0 and l.protocol in (6, 17) and p.cgroup_path not like '%beat-question-%'"""
ESTAB_SQL = """select p.name, s.local_port, s.remote_address, s.remote_port, p.cgroup_path
               from process_open_sockets s join processes p using (pid)
               where s.state = 'ESTABLISHED' and s.family in (2, 10) and p.cgroup_path not like '%beat-question-%'"""
PROTO = {6: "tcp", 17: "udp"}
PEERS = 100  # addresses listed for one (process, port): a public port has any number of clients

def unit_of(cg):
    # /system.slice/ssh.service -> ssh.service; session scopes generalised
    parts = [x for x in (cg or "").split("/") if x]
    if not parts:
        return "-"
    return re_sub(r"session-[0-9]+\.scope", "session-N.scope", parts[-1])

def plain(a):
    return a[7:] if a.startswith("::ffff:") else a

def address(h):
    """/proc/net/tcp's hex, in 32-bit words of the host's byte order (little-endian here), as osquery writes it."""
    b = [h[i + j:i + j + 2] for i in range(0, len(h), 8) for j in (6, 4, 2, 0)]
    v4 = ".".join([str(int(x, 16)) for x in b[-4:]])
    if len(b) == 4 or "".join(b[:12]) == "00000000000000000000FFFF":
        return v4
    words = ["%x" % int(b[i] + b[i + 1], 16) for i in range(0, 16, 2)]
    # the longest run of zero words is written "::"
    best = (0, 0)
    for i in range(8):
        n = 0
        for w in words[i:]:
            if w != "0":
                break
            n += 1
        if n > best[1]:
            best = (i, n)
    if best[1] < 2:
        return ":".join(words)
    return ":".join(words[:best[0]]) + "::" + ":".join(words[best[0] + best[1]:])

def sockets():
    """(state, local address, local port, remote address, remote port, inode) of each TCP socket of the host."""
    out = []
    for f in ("/proc/1/net/tcp", "/proc/1/net/tcp6"):
        if stat(f) == None:
            continue  # no IPv6
        for l in read(f).splitlines()[1:]:
            c = l.split()
            (la, lp), (ra, rp) = [x.split(":") for x in c[1:3]]
            out.append((c[3], address(la), int(lp, 16), address(ra), int(rp, 16), c[9]))
    return out

def peers(prefix, seen, kind):
    for k, addrs in seen.items():
        for a in sorted(addrs.keys())[:PEERS]:
            emit(prefix + k, "remote_address", a, "osq.process_open_sockets" if kind == "semantic" else "/proc/1/net/tcp", kind = kind)
        if len(addrs) > PEERS:
            emit(prefix + k, "remote_address_not_listed_count", str(len(addrs) - PEERS), "osq.process_open_sockets", kind = "metric")

def main():
    before = {x: 1 for x in sockets()}
    # listeners: one record set per protocol/address/port
    ls = osq(LISTEN_SQL)
    expect(len(ls) > 0, "no listening sockets visible (namespace?)")
    estab = osq(ESTAB_SQL)
    tcp = sockets()
    # There before osquery looked and after, so a process that held it was seen. One that was there only once may have
    # had a process, and is left out. Inode 0: no process has accepted it yet.
    lasting = [x for x in tcp if x in before and x[5] != "0"]
    listen_ports = {}
    for r in ls:
        proto = PROTO[r["protocol"]]
        listen_ports[(proto, r["port"])] = 1
        s = "listen:%s/%s/%d" % (proto, r["address"], r["port"])
        emit(s, "process", r["name"], "osq.listening_ports", kind = "semantic")
        emit(s, "unit", unit_of(r["cgroup_path"]), "osq.processes.cgroup_path", kind = "semantic")
    held = {(plain(l["address"]), l["port"]): 1 for l in ls if l["protocol"] == 6}
    for state, la, lp, _, _, _ in lasting:
        if state == "0A" and (la, lp) not in held:
            listen_ports[("tcp", lp)] = 1
            emit("listen:tcp/%s/%d" % (la, lp), "process", "kernel", "/proc/1/net/tcp", kind = "semantic")
    owner = {("tcp", r["port"]): r["name"] for r in ls if r["protocol"] == 6}
    # established: inbound if the local port is one we listen on, else outbound
    rows = [(r["name"], r["local_port"], plain(r["remote_address"]), r["remote_port"]) for r in estab]
    ours = {(lp, ra, rp): 1 for _, lp, ra, rp in rows}
    rows += [("kernel", lp, ra, rp) for state, _, lp, ra, rp, _ in lasting if state == "01" and (lp, ra, rp) not in ours]
    count, seen = {"inbound:": {}, "outbound:": {}}, {"inbound:": {}, "outbound:": {}}
    for name, lp, ra, rp in rows:
        way, port = ("inbound:", lp) if ("tcp", lp) in listen_ports else ("outbound:", rp)
        k = "%s:%d" % (name, port)
        count[way][k] = count[way].get(k, 0) + 1
        seen[way].setdefault(k, {})[ra] = 1
    for way in ("inbound:", "outbound:"):
        emit("tcp", way[:-1] + "_established_count", str(sum(count[way].values())), "osq.process_open_sockets", kind = "metric")
        for k, n in count[way].items():
            emit(way + k, "established_count", str(n), "osq.process_open_sockets", kind = "metric")
        peers(way, seen[way], "semantic")
    closed = {"closed-inbound:": {}, "closed-outbound:": {}}
    for state, _, lp, ra, rp, _ in tcp:
        if state == "06":
            if ("tcp", lp) in listen_ports:
                closed["closed-inbound:"].setdefault("%s:%d" % (owner.get(("tcp", lp), "kernel"), lp), {})[ra] = 1
            else:
                closed["closed-outbound:"].setdefault("-:%d" % rp, {})[ra] = 1
    for way, k in closed.items():
        peers(way, k, "metric")
