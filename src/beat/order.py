"""Standing orders from the client (docs/protocol.md, "Standing orders"): a list of watchpoints set on hosts, how each
host took it, and the hits that came back. `beat order`, `beat hits` and the MCP tools call this; docs/guide/watching.md
says what to watch and why.

As for a question, the service prepares what it decides (the version, the key hits are sealed to) and the member signs
the whole: the order, its hosts and that key. What the service returns is checked before it is signed."""
from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path

from . import ask, estate, seal, wire

BODY = {"connections", "files", "listeners", "logs", "settings", "watchpoints"}        # what a person or an agent writes
SIGNED = {"version", "owner", "expires", "order"}  # what setting it fills in: dropped from an order shown and edited
LIFE_DAYS = 30                                    # the sensor's limit
LEARN_S = 20 * 60                                 # the sensor's default settings.learn_s
SETTLE_S = 30                                     # the service calls an up host silent after 10 s; a watcher starts in seconds
UNSETTLED = ("pending", "starting")
FINE = ("watching", "ended", "replaced", "down")  # down: not here yet, and not a fault of the order
HITS_MAX = 1000                                   # the service's


def guide() -> str:
    """docs/guide/watching.md: in the wheel beside this file, in a checkout where it is written."""
    for p in (Path(__file__).parent / "watching.md", Path(__file__).parents[2] / "docs" / "guide" / "watching.md"):
        if p.exists():
            return p.read_text()
    raise RuntimeError("the guide to watching is missing from this installation")


def body(order: object) -> dict:
    """The part of an order its author writes; RuntimeError for what is not one. The limits are the sensor's to check."""
    if not isinstance(order, dict) or not isinstance(order.get("watchpoints"), list):
        raise RuntimeError("not an order: a JSON object with `watchpoints` (a list), and optionally `settings`, `logs`, `files`, `listeners` and `connections`")
    if unknown := set(order) - BODY - SIGNED:
        raise RuntimeError(f"an order has no {', '.join(sorted(unknown))}: only {', '.join(sorted(BODY))}")
    return {k: v for k, v in order.items() if k in BODY}


async def hosts_that_can() -> tuple[list[str], list[str]]:
    """The live hosts whose sensors run standing orders, and those whose do not."""
    live = await ask.sensors()
    can = sorted(h for h, e in live.items() if isinstance(e.get("order"), dict))
    return can, sorted(set(live) - set(can))


async def set_order(order: dict, hosts: list[str], days: float | None = None, wait: float = SETTLE_S) -> dict:
    """Signs the order for `hosts`, sets it, and waits until each has said what it did with it. {version, expires,
    learns_until, replaces, hosts: [{host, state, why}], findings}. `days`: how long it stands; by default as long as it
    may, 30 days or until the member's credential expires. An order with no watchpoints ends what its hosts run."""
    want, hosts = body(order), sorted(set(hosts))
    if not hosts:
        raise RuntimeError("no hosts given")
    if days is not None and not 0 < days <= LIFE_DAYS:
        raise RuntimeError(f"an order stands for at most {LIFE_DAYS} days")
    estate.pin_on_first_use()
    try:
        key, cred = seal.member()
    except seal.Refused as e:
        raise RuntimeError(str(e)) from None
    member = seal.read_credential(cred)
    before = (await ask.api("order.list"))["orders"]
    p = await ask.api("order.prepare", {"targets": hosts}, 30)
    version, headers = p["version"], p["headers"]
    if set(headers) != {"Beat-Key", "Beat-Targets"} or headers["Beat-Targets"] != ",".join(hosts):
        raise RuntimeError(f"the service prepared {headers}, not an order for {', '.join(hosts)}: not signed")
    expires = version + int((LIFE_DAYS if days is None else days) * 86400)
    if want["watchpoints"]:
        if days is not None and expires > member["not_after"]:
            raise RuntimeError(f"your credential expires {wire.iso(member['not_after'])}, before the order would: "
                               "`beat creds init`, or fewer days")
        expires = min(expires, member["not_after"])
    text = wire.canonical({**want, "version": version, "owner": member["name"], "expires": expires})
    signed = seal.sign(key, "order", {**headers, "Beat-Cred": cred}, text)
    await ask.api("order.set", {"version": version, "order": text.decode(), "credential": cred,
                                "signature": signed["Beat-Signature"], "user": ask.asker("")["user"]}, 30)
    now = await settled(version, wait)
    took = [h["host"] for h in now["hosts"] if h["state"] not in ("refused", "cannot")]
    learn = (want.get("settings") or {}).get("learn_s", LEARN_S)
    return {"version": version, "expires": wire.iso(expires), "watchpoints": len(want["watchpoints"]),
            "learns_until": wire.iso(time.time() + learn) if want["watchpoints"] and took and isinstance(learn, int) else None,
            "replaces": replaced(before, took), "hosts": now["hosts"], "findings": findings(now["hosts"])}


async def settled(version: int, wait: float) -> dict:
    """The order once every host that is up has decided, or after `wait` seconds as it stands."""
    until = time.monotonic() + wait
    while True:
        now = await ask.api("order.get", {"version": version})
        if time.monotonic() >= until or not any(h["state"] in UNSETTLED for h in now["hosts"]):
            return now
        await asyncio.sleep(ask.POLL_S)


def replaced(before: list[dict], hosts: list[str]) -> list[dict]:
    """The orders these hosts had: a host holds one, so setting another takes the place of whoever's was there."""
    out = []
    for o in before:
        gone = [h["host"] for h in o["hosts"] if h["host"] in hosts and h["state"] not in ("replaced", "refused", "cannot")]
        if gone and o["watchpoints"]:
            out.append({"version": o["version"], "owner": o["owner"], "hosts": gone})
    return out


def findings(hosts: list[dict]) -> list[str]:
    """What needs looking into, in words: an up host that does not run what it was given."""
    out = []
    for state in sorted({h["state"] for h in hosts} - set(FINE) - set(UNSETTLED)):
        for why in sorted({h["why"] or "" for h in hosts if h["state"] == state}):
            named = [h["host"] for h in hosts if h["state"] == state and (h["why"] or "") == why]
            out.append(f"{len(named)} of {len(hosts)} {state} ({', '.join(named)}): {why}")
    slow = [h["host"] for h in hosts if h["state"] in UNSETTLED]
    if slow:
        out.append(f"{len(slow)} of {len(hosts)} not decided yet ({', '.join(slow)}): read the order again")
    return out


async def hits(host: str | None = None, version: int | None = None, since: str | None = None,
               limit: int = HITS_MAX) -> dict:
    """{hits, lost, cut}: newest first; `cut` when there were more than the service returns at once."""
    r = await ask.api("hits.list", {"host": host, "version": version, "since": since, "limit": limit}, 30)
    return {**r, "cut": len(r["hits"]) >= limit}


def ago(text: str) -> str:
    """A time for `since`: `90m`, `6h`, `2d` back from now, or an ISO one as it is."""
    units = {"m": 60, "h": 3600, "d": 86400}
    if text[-1:] in units and text[:-1].isdigit():
        return wire.iso(time.time() - int(text[:-1]) * units[text[-1]])
    try:
        ask.wire_time(text)
    except ValueError:
        raise RuntimeError(f"{text!r}: a time like 90m, 6h or 2d ago, or 2026-12-13T19:00:00Z") from None
    return text


# What a group shows of its latest hit: all that the hit says, but the order and the time.
LATEST = ("change", "by", "score", "count", "who", "model", "outcome", "share", "peers", "processes")


def grouped(found: list[dict]) -> list[dict]:
    """Hits that say the same (watchpoint, key, trigger) as one, with how often, when and on which hosts; the latest
    first. The same on many hosts at once is usually one cause: a release, a timer, the network."""
    groups: dict[str, dict] = {}
    for x in found:
        h = x["hit"]
        g = groups.setdefault(json.dumps([x["watchpoint"], h.get("key") or {}, h.get("trigger")], sort_keys=True), {
            "watchpoint": x["watchpoint"], "key": h.get("key") or {}, "trigger": h.get("trigger"), "hits": 0,
            "last": x["at"], "first": x["at"], "hosts": set(), "latest": {
                k: h[k] for k in LATEST if h.get(k) is not None}})
        g["hits"] += 1
        g["first"], g["last"] = min(g["first"], x["at"]), max(g["last"], x["at"])
        g["hosts"].add(x["host"])
    return [{**g, "hosts": sorted(g["hosts"])} for g in sorted(groups.values(), key=lambda g: g["last"], reverse=True)]


# --- the commands -------------------------------------------------------------------------------------------------
def arguments(sub) -> None:
    o = sub.add_parser("order", help="standing orders: what hosts watch for between your questions (`guide` says how "
                       "to write one)")
    os_ = o.add_subparsers(dest="order_cmd", required=True)
    os_.add_parser("guide", help="what a standing order is, how to pick watchpoints, and how to read hits")
    s = os_.add_parser("set", help="sign an order and set it on hosts, in place of the one each has; waits until every "
                       "host has said what it did with it. Exits 1 when an up host does not run it")
    s.add_argument("file", help="a JSON file: {watchpoints, settings?, logs?, files?} (- for stdin)")
    s.add_argument("--days", type=float, help="how long it stands (default: as long as it may, 30 days or until your "
                   "credential expires)")
    e = os_.add_parser("end", help="end the order hosts run")
    for x in (s, e):
        x.add_argument("hosts", nargs="*", help="sensors, by name")
        x.add_argument("--all", action="store_true", help="every live sensor that runs standing orders")
    ls = os_.add_parser("list", help="the orders in force, and how each host is doing")
    sh = os_.add_parser("show", help="one order: every host, and what it watches")
    sh.add_argument("version", type=int)
    sh.add_argument("--order", action="store_true", help="only the order, as `beat order set` takes it")
    h = sub.add_parser("hits", help="what the watchpoints sent: hits that say the same as one line, with their hosts")
    h.add_argument("--host")
    h.add_argument("--order", type=int, metavar="VERSION")
    h.add_argument("--since", default="24h", help="90m, 6h, 2d, or a UTC time (default 24h)")
    h.add_argument("--each", action="store_true", help="every hit on its own line")
    for x in (s, e, ls, sh, h):
        x.add_argument("--json", action="store_true", help="print the reply as JSON")


def _host_lines(hosts: list[dict]) -> None:
    by: dict[tuple, list] = {}
    for h in hosts:
        by.setdefault((h["state"], h.get("why"), h.get("holds")), []).append(h["host"])
    for (state, why, holds), names in sorted(by.items(), key=lambda kv: (kv[0][0] in FINE, -len(kv[1]))):
        print(f"  {len(names):4}  {state:9}  {', '.join(names)}" + (f"\n        {why}" if why else "")
              + (f"\n        it still runs order {holds}" if holds else ""))


def key_text(key: dict) -> str:
    return " ".join(f"{k}={v}" for k, v in sorted(key.items())) or "-"


def main(a) -> None:
    if a.cmd == "hits":
        return _hits(a)
    if a.order_cmd == "guide":
        return print(guide())
    if a.order_cmd in ("set", "end"):
        return _set(a)
    if a.order_cmd == "show":
        o = asyncio.run(ask.api("order.get", {"version": a.version}))
        if a.order:
            return print(json.dumps(body(o["order"]), indent=1, ensure_ascii=False))
        if a.json:
            return print(json.dumps(o, indent=1, ensure_ascii=False))
        print(f"order {o['version']} of {o['owner']}, until {o['expires']}")
        _host_lines(o["hosts"])
        for w in o["order"]["watchpoints"]:
            print(f"  {w.get('id')}: {w.get('source')} by {', '.join(w.get('key') or []) or 'host'}, "
                  f"{json.dumps(w.get('measure'))}, {json.dumps(w.get('trigger'))}")
        return
    r = asyncio.run(ask.api("order.list"))
    if a.json:
        return print(json.dumps(r, indent=1, ensure_ascii=False))
    for o in r["orders"]:
        print(f"order {o['version']} of {o['owner']}, until {o['expires']}: " +
              (f"{o['watchpoints']} watchpoint{'s' * (o['watchpoints'] != 1)}" if o["watchpoints"] else "ends the one before"))
        _host_lines(o["hosts"])


def _set(a) -> None:
    import sys
    if bool(a.hosts) == a.all:
        raise SystemExit("error: name the hosts, or --all")
    if a.order_cmd == "end":
        order, days = {"watchpoints": []}, None
    else:
        try:
            order, days = json.loads(sys.stdin.read() if a.file == "-" else Path(a.file).read_text()), a.days
        except (OSError, ValueError) as e:
            raise SystemExit(f"error: {a.file}: {e}")
        if not body(order)["watchpoints"]:
            raise SystemExit("error: no watchpoints: `beat order end` ends what hosts run")

    async def run():
        hosts, cannot = (await hosts_that_can()) if a.all else (a.hosts, [])
        return await set_order(order, hosts, days), cannot
    r, cannot = asyncio.run(run())
    if a.json:
        print(json.dumps({**r, "left_out": cannot}, indent=1, ensure_ascii=False))
    else:
        for o in r["replaces"]:
            print(f"in place of order {o['version']} of {o['owner']} on {', '.join(o['hosts'])}")
        print(f"order {r['version']}, until {r['expires']}" if r["watchpoints"] else f"order {r['version']} ends what they ran")
        _host_lines(r["hosts"])
        if cannot:
            print(f"left out, their sensors do not run standing orders: {', '.join(cannot)}")
        if r["learns_until"]:
            print(f"learning what is normal until {r['learns_until']}: nothing is new or departs before then")
    raise SystemExit(1 if r["findings"] else 0)


def _hits(a) -> None:
    r = asyncio.run(hits(a.host, a.order, ago(a.since)))
    if a.json:
        return print(json.dumps(r, indent=1, ensure_ascii=False))
    if a.each:
        for x in r["hits"]:
            h = x["hit"]
            rest = {k: v for k, v in h.items() if k not in ("order", "watchpoint", "key", "t") and v is not None}
            print(f"{x['at'][:19]}Z  {x['host']}  {x['watchpoint']}  {key_text(h.get('key') or {})}  " +
                  " ".join(f"{k}={v}" for k, v in rest.items()))
    else:
        for g in grouped(r["hits"]):
            detail = " ".join(f"{k}={v}" for k, v in g["latest"].items())
            print(f"{g['last'][:19]}Z  {g['hits']:4} x  {g['watchpoint']}  {key_text(g['key'])}  {g['trigger']}  {detail}\n"
                  f"        {len(g['hosts'])} host{'s' * (len(g['hosts']) != 1)}: {', '.join(g['hosts'])}")
    if not r["hits"]:
        print(f"no hits since {ago(a.since)}; `beat order list` says which hosts are watching")
    if r["cut"]:
        print(f"only the latest {HITS_MAX}: narrow it with --host, --order or --since")
    if r["lost"]:
        print(f"{r['lost']} more were not kept by their hosts, which could not send them in time")
