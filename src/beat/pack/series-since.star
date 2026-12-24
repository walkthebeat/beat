"""What a watched series did since a time: its value each interval, what its model expected, and whether it departs.

A hit says a series left its normal (`departure up`) or came back (`back`). Between the two, and after, the hit stream
says nothing. The watcher keeps every series' last two hours on the host (sensor `watch.rs`, `Series`): each
interval's value, what the model expected, and since when a departure lasts. This reads them, for the dispatcher or a
person asking "is it still on, and what did it do since?".

Params: `watchpoint` (the hit's watchpoint id) and `key` (the hit's key, a dict; a template as its hash, as in the
hit), `since` (seconds since the epoch; the series files' start if left out), and optionally `dir` (where the files
are). Without `watchpoint`: every series that departs now, from the latest interval.

Applies to: any host whose sensor runs a standing order.
Assumes: the watcher has run since `since` (a restarted watcher starts its files again, as it starts learning again).
Cannot see: anything older than two hours; a series the order does not model (`first_seen`, `each`): those have no
  expectation, and a `first_seen` kind no value (log-new-kind counts its lines).
beat's default pack (written by Claude for the dispatcher, 2026-12-24).
"""

DIR = "/run/beat-series"   # the watcher's series directory, as the sensor binds it into a question (main.rs)

def _lines(d: str) -> list[typing.Any]:
    out = []
    for f in ["a.jsonl", "b.jsonl"]:
        path = d + "/" + f
        if stat(path) == None:
            continue
        for line in read(path).splitlines():
            if line.strip() != "":
                out.append(json.decode(line))
    return sorted(out, key = lambda l: l["t"])

def _name(p: typing.Any) -> str:
    key = ",".join(["%s=%s" % (k, p["key"][k]) for k in sorted(p["key"].keys())])
    return "series:" + p["watchpoint"] + ("" if key == "" else " " + key)

def _point(subject: str, t: int, p: typing.Any) -> None:
    text = "%s x=%s" % (iso_utc(t), p["x"])
    if p.get("expected") != None:
        text += " expected=%s" % p["expected"]
    if p.get("since") != None:
        text += " departs since " + iso_utc(p["since"])
    emit(subject, "interval", text, "watch")

def _one(lines: list[typing.Any], wp: str, key: typing.Any, since: int) -> None:
    got = [(l["t"], p) for l in lines if l["t"] >= since for p in l["points"] if p["watchpoint"] == wp and p["key"] == key]
    subject = _name({"watchpoint": wp, "key": key})
    emit(subject, "intervals_count", str(len(got)), "watch", kind = "metric")
    if len(got) == 0:
        return
    for t, p in got:
        _point(subject, t, p)
    t, last = got[-1]
    emit(subject, "latest", iso_utc(t), "watch", kind = "time")
    emit(subject, "latest_value", str(last["x"]), "watch", kind = "metric")
    if last.get("expected") != None:
        emit(subject, "expected_now", str(last["expected"]), "watch", kind = "metric")
    emit(subject, "departs_now", "yes" if last.get("since") != None else "no", "watch")
    if last.get("since") != None:
        emit(subject, "departs_since", iso_utc(last["since"]), "watch", kind = "time")
    out = [p for _, p in got if p.get("since") != None]
    emit(subject, "departing_intervals_count", str(len(out)), "watch", kind = "metric")

def _departing(lines: list[typing.Any]) -> None:
    latest = lines[-1]
    on = [p for p in latest["points"] if p.get("since") != None]
    emit("series", "departing_now_count", str(len(on)), "watch", kind = "metric")
    for p in on:
        _point(_name(p), latest["t"], p)

def main() -> None:
    p = params()
    d = p.get("dir", DIR)
    lines = _lines(d)
    emit("series", "files_intervals_count", str(len(lines)), "watch", kind = "metric")
    if len(lines) == 0:
        return
    emit("series", "files_from", iso_utc(lines[0]["t"]), "watch", kind = "time")
    wp = p.get("watchpoint")
    if wp == None:
        _departing(lines)
        return
    _one(lines, wp, p.get("key", {}), int(p.get("since", lines[0]["t"])))
