"""page.md: what was discovered on an estate and what happened since, as an agent writes it (the `page` skill in
estate_template says how). Read here for two uses: `beat page check` tells its author what is missing, and the service
puts each hit on the line it belongs to.

    # what is wrong now, one line each, or "All green"
    ## Found
    - host-1, host-2                      a group of hosts
      - python (orders-api.service)       a process, and what named it
        - /etc/orders-api.ini (unit:10)   what it reads
          The explanation of the line above it.
    ## Happened
    - 2026-03-02 14:10 host-1 /etc/orders-api.ini
      What happened.

Nothing here knows what a program or a file is: a line is found again by its host and its path or unit."""
from __future__ import annotations

import asyncio
import datetime as dt
import os
import re
from pathlib import Path

from . import ask

MAX_BYTES = 256 * 1024
GREEN = "all green"
ITEM = re.compile(r"( *)- (.+)")
EVENT = re.compile(r"(\d{4}-\d\d-\d\d \d\d:\d\d(?::\d\d)?) (\S+) (\S+)$")
NAMED = re.compile(r"(.*\S) \(([^()]*)\)$")
UNIT = re.compile(r"[\w@.\\:-]+\.(?:service|timer|scope|socket|slice|mount|path)")


class Page:
    """now: what is wrong, a line each; rows: the lines of Found, in order ({depth, name, found, say, hosts});
    happened: {at, host, what, say}; unread: entries of Happened that are not in the form."""

    def __init__(self, text: str):
        self.now: list[str] = []
        self.rows: list[dict] = []
        self.happened: list[dict] = []
        self.unread: list[str] = []
        first, part, last, hosts = False, "", None, []
        for line in text.splitlines():
            m = ITEM.match(line)
            if line.startswith("# "):
                first, said = True, line[2:].strip()
                self.now += [said] if said.lower().rstrip(".") != GREEN else []
            elif line.startswith("## "):
                part, last = line[3:].strip().lower(), None
            elif m and part == "found":
                name, found = m[2].strip(), ""
                if n := NAMED.match(name):
                    name, found = n[1], n[2]
                depth = len(m[1]) // 2 if self.rows else 0
                if not depth:
                    hosts = re.split(r",\s*", name)
                last = {"depth": depth, "name": name, "found": found, "say": "", "hosts": hosts}
                self.rows.append(last)
            elif m and part == "happened":
                last = {"at": None, "say": ""}
                if (e := EVENT.match(m[2].strip())) and (at := _time(e[1])):
                    last = {"at": at, "host": e[2], "what": e[3], "say": ""}
                    self.happened.append(last)
                else:
                    self.unread.append(m[2].strip())
            elif line.strip() and last is not None:
                last["say"] = f"{last['say']} {line.strip()}".strip()
        if not first or not self.rows:
            raise ValueError("not a page: it needs a first line `# ...` that says what is wrong now or `# All green`, "
                             "and `## Found` with hosts")
        self.hosts = list(dict.fromkeys(h for r in self.rows for h in r["hosts"]))
        self.at: dict[tuple[str, str], int] = {}  # (host, path or unit) -> its first line
        for i, r in enumerate(self.rows):
            for h in r["hosts"] if r["depth"] else ():
                for k in (r["name"], *(UNIT.findall(r["found"]) if r["depth"] == 1 else ())):
                    self.at.setdefault((h, k), i)

    def place(self, host: str, what: str) -> int | None:
        """The line for a path or a unit on this host; for a path that has none, the nearest directory's."""
        while what:
            if (host, what) in self.at:
                return self.at[host, what]
            what = os.path.dirname(what) if what[0] == "/" and what != "/" else ""
        return None

    def missing(self, orders: list[dict]) -> dict[str, list[str]]:
        """What its author should look at. `orders`: those in force, each with its `hosts` and `files` and `logs`."""
        watched = {(h, f) for o in orders for h in o["hosts"] for f in (*o.get("files", ()), *o.get("logs", ()))}
        return {k: v for k, v in {
            "watched, and has no line": [f"{h} {f}" for h, f in sorted(watched) if (h, f) not in self.at],
            "happened to something that has no line": [f"{e['at']} {e['host']} {e['what']}" for e in self.happened
                                                       if self.place(e["host"], e["what"]) is None],
            "not in the form `YYYY-MM-DD HH:MM host path-or-unit`": self.unread}.items() if v}


def _time(text: str) -> str | None:
    try:
        return dt.datetime.fromisoformat(text).isoformat() + "Z"
    except ValueError:
        return None


# --- the commands -------------------------------------------------------------------------------------------------
def arguments(sub) -> None:
    p = sub.add_parser("page", help="page.md, what was discovered on this estate: `check` says what it lacks and sends "
                       "nothing; `push` stores it at the service, for the members of your org to read")
    p.add_argument("page_cmd", choices=["check", "push"])
    p.add_argument("file", nargs="?", help="default: page.md at the top of the estate")


async def in_force() -> list[dict]:
    """The orders hosts run now, each with the hosts that have it."""
    listed = [o for o in (await ask.api("order.list"))["orders"] if o["watchpoints"]]
    full = await asyncio.gather(*(ask.api("order.get", {"version": o["version"]}) for o in listed))
    return [{**o["order"], "hosts": [h["host"] for h in o["hosts"] if h["state"] != "replaced"]} for o in full]


def main(a) -> None:
    from . import estate
    try:
        path = Path(a.file) if a.file else estate.root() / "page.md"
        text = path.read_text()
        page = Page(text)
    except (estate.EstateError, OSError, ValueError) as e:
        raise SystemExit(f"error: {e}")
    if len(text.encode()) > MAX_BYTES:
        raise SystemExit(f"error: {path}: over {MAX_BYTES // 1024} KiB")
    missing = page.missing(asyncio.run(in_force()))
    for what, lines in missing.items():
        print(f"{what}: {len(lines)}", *(f"  {x}" for x in lines), sep="\n")
    if a.page_cmd == "check":
        if not missing:
            print("nothing is missing")
        raise SystemExit(1 if missing else 0)
    estate.pin_on_first_use()
    r = asyncio.run(ask.api("page.set", {"text": text}, 30))
    print(f"stored {r['at']}: {len(page.hosts)} host{'s' * (len(page.hosts) != 1)}, "
          + (f"{len(page.now)} wrong now" if page.now else "all green"))
