"""Log built-ins over the drain tool: a summary as records, an extract, and journal messages as input."""

LOG = "/var/log/auth.log"
SELF = ["legacy-web-1"]
INVALID = "<TIME> <SELF> sshd[<PID>]: Invalid user <*> from <IP>"

def main() -> None:
    s = log_summary(path = LOG, self_names = SELF, header = 3, examples = 1)
    emit_log_summary(LOG, s)
    x = log_extract(path = LOG, templates = [INVALID], self_names = SELF, header = 3, limit = 2)
    emit("extract:" + LOG, "matched_count", str(x["matched"]), "drain")
    for line in x["lines"]:
        emit("extract:" + LOG, "line", line, "drain")
    # the line a watcher's hit names by this hash: "... sshd[1230]: pam_unix(sshd:session): session closed for user ops"
    h = log_extract(path = LOG, hashes = ["sha256:392f6ab9d3ec570e"], context = 1)
    emit("hash:" + LOG, "matched_count", str(h["matched"]), "drain")
    for e in h["excerpts"]:
        emit("hash:" + LOG, "excerpt_lines_count", str(len(e["lines"])), "drain")
        for i in e["match"]:
            emit("hash:" + LOG, "line", e["lines"][i], "drain")
    c = log_summary(path = LOG, templates = [INVALID], self_names = SELF, header = 3)
    for t in c["templates"]:
        emit("curated:" + t["template"], "new", "yes" if t.get("new") else "no", "drain")
    j = log_summary(lines = [e["message"] for e in journal(limit = 5)])
    emit("journal", "lines_count", str(j["lines"]), "drain")
