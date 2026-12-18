"""A new kind of log line: the lines behind a watchpoint's hit, what surrounds them, and whether they came before.

A standing order's `app-log-new-kind` (or any log watchpoint) names a line only by the hash of its template, because
a line may carry a secret. This finds the lines with that hash in the file or the journal the hit names, with the
lines around each one, marked, and a summary of what else the file or journal said around it. Asked once per hit,
by the dispatcher or a person: the answer passes the secret check like any other, so text leaves the host only here.

Params: `hash` (`sha256:` and 16 hex digits, the hit's key.template), `unit` (the hit's key.unit: a file path for a
log file, anything else for the journal), `t` (the hit's time, seconds since the epoch), and optionally `context`
(lines either side of a match, 5) and `window_s` (journal seconds either side of t, 120).

Applies to: any host with a beat sensor and drain.wasm.
Assumes: the file is still there and still holds the line (TAIL lines from its end); the journal still holds the
  window. Without `hash`, it records that it was asked nothing (so `beat probes run` passes it).
Cannot see: lines rotated out of the file or beyond TAIL; a journal entry's unit as the watcher named it (journal()
  names systemd's messages by the unit they are about, the watcher by the sender: the hash, not the unit, matches).
beat's default pack (written by Claude for the dispatcher's quick look, 2026-12-18).
"""

TAIL = 50000
AROUND = 150             # lines either side of the latest match summarized as "what else was there"
HISTORY = "-24h"         # the journal looked back over for earlier lines of the kind
JOURNAL_LIMIT = 20000

def _line(offset: int, text: str) -> str:
    """A line of an excerpt, its place relative to the match: `+0` is the match."""
    return ("+" if offset >= 0 else "") + str(offset) + " " + text

def _excerpts(subject: str, excerpts: list[typing.Any]) -> None:
    for n, e in enumerate(excerpts):
        for i, text in enumerate(e["lines"]):
            near = min([i - m for m in e["match"]], key = abs)
            emit("%s#%d" % (subject, n + 1), "match" if near == 0 else "context", _line(near, text), "drain")

def _file(subject: str, path: str, h: str, context: int) -> None:
    # The latest matches, not the first: the watcher learns only from its own start, so the file may hold the kind
    # from days before the hit (db-2's "recovery has paused" from an earlier run, 2026-12-18).
    x = log_extract(path = path, tail = TAIL, hashes = [h], context = context, limit = 3)
    emit(subject, "source", "file", "drain")
    emit(subject, "matched_count", str(x["matched"]), "drain", kind = "metric")
    emit(subject, "lines_read_count", str(x["span"]["lines_read"]), "drain", kind = "metric")
    if x["span"]["first_time"]:
        emit(subject, "read_from", x["span"]["first_time"], "drain", kind = "time")
    if x["matched"] == 0:
        return
    _excerpts(subject, x["excerpts"])
    if x["matched"] > 3:
        earliest = log_extract(path = path, tail = TAIL, hashes = [h], first = True, limit = 1)
        emit(subject, "first_line", earliest["lines"][0], "drain")
    wide = log_extract(path = path, tail = TAIL, hashes = [h], context = AROUND, limit = 1)
    lines = wide["excerpts"][0]["lines"]
    emit_log_summary("around:" + h, log_summary(lines = lines, top = 15, examples = 1, minutes = 0))

def _journal(subject: str, h: str, t: int, context: int, window_s: int) -> None:
    emit(subject, "source", "journal", "drain")
    entries = [e for e in journal(since = "@%d" % (t - window_s), until = "@%d" % (t + window_s), limit = JOURNAL_LIMIT)
               if e["message"].strip() != ""]
    x = log_extract(lines = [e["message"] for e in entries], hashes = [h], first = True, limit = 3)
    emit(subject, "matched_count", str(x["matched"]), "drain", kind = "metric")
    emit(subject, "window_entries_count", str(len(entries)), "drain", kind = "metric")
    # each kept match back to its entry, then its neighbours in time from every unit: what else happened then
    used = []
    for n, m in enumerate(x["lines"]):
        i = [k for k, e in enumerate(entries) if e["message"] == m and k not in used][0]
        used.append(i)
        for k in range(max(0, i - context), min(len(entries), i + context + 1)):
            e = entries[k]
            emit("%s#%d" % (subject, n + 1), "match" if k == i else "context",
                 _line(k - i, "%s %s: %s" % (e["ts"], e["unit"] or "kernel", e["message"])), "journal")
    if x["matched"] > 0:
        around = ["%s: %s" % (e["unit"] or "kernel", e["message"]) for e in entries]
        emit_log_summary("around:" + h, log_summary(lines = around, top = 15, examples = 1, minutes = 0))
    before = journal(since = HISTORY, until = "@%d" % (t - window_s), limit = JOURNAL_LIMIT)
    b = log_extract(lines = [e["message"] for e in before if e["message"].strip() != ""], hashes = [h], first = True, limit = 1)
    emit(subject, "before_count", str(b["matched"]), "drain", kind = "metric")
    if b["matched"] > 0:
        first = [e for e in before if e["message"] == b["lines"][0]][0]
        emit(subject, "first_before", first["ts"], "journal", kind = "time")

def main() -> None:
    p = params()
    h = p.get("hash")
    if h == None:
        emit("log-new-kind", "asked", "no", "params")
        return
    expect(re_match(r"^sha256:[0-9a-f]{16}$", h) != None, "hash: expected sha256: and 16 hex digits, got " + str(h))
    unit = p.get("unit", "")
    t = int(p.get("t", 0))
    expect(t > 0, "t: the hit's time in seconds since the epoch")
    context = int(p.get("context", 5))
    subject = "new-kind:" + h
    if unit.startswith("/"):
        _file(subject, unit, h, context)
    else:
        _journal(subject, h, t, context, int(p.get("window_s", 120)))
