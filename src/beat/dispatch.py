"""The dispatcher from the client: the service reads the hits of standing orders every few minutes, asks a model whether
something must be fixed and how soon, and calls the org's webhook once per episode (what one escalation is about).
The service ends an episode when the counter that showed it is back to normal; else `beat resolve`, or Close on the
org's page, does. Silence does not. `beat explain` says what one was, at any time. `beat dispatch`, `beat episodes`,
`beat episode`, `beat resolve`, `beat explain` and `beat notes` call this. What is said is kept as a note on what the
episode was about, and the dispatcher reads it the next time the same things come up; a note is never wider than its episode
(what holds more widely belongs in the brief)."""
from __future__ import annotations

import asyncio
import datetime as dt
import json
import sys
from pathlib import Path

from . import ask
from .order import ago


def when(t: float | None) -> str:
    return dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%d %H:%M") if t else "-"


def about_text(about: list) -> str:
    return "; ".join(f"{h} {k}" for h, k, _ in about)


def why(answer: dict) -> str:
    """The model's answer in a line or two: what it suspects, and who is hurt."""
    return "; ".join(f"{name}: {answer[k]}" for k, name in (("suspect", "suspect"), ("harm_now", "harm now")) if answer.get(k))


def brief(e: dict) -> dict:
    """An episode for an agent: what was called, on what, and how it ended, without the hashes it is matched by."""
    a, res = e["answer"], e["resolved"]
    return {"id": e["id"], "severity": e["severity"], "opened": when(e["opened"]), "last_named": when(e["last"]),
            **{k: a[k] for k in ("title", "suspect", "harm_now", "unexplained") if a.get(k)}, "about": [f"{h} {k}" for h, k, _ in e["about"]],
            "closed": {"at": when(res["at"]), "by": res["by"], "because": res["because"]} if res else None}


async def for_agent(name: str, args: dict) -> dict:
    """The MCP tools `episodes`, `explain` and `resolve`."""
    if name != "episodes":
        return await ask.api(f"episode.{name}", {"id": args["id"], "because": args["text"]})
    if not args.get("id"):
        since = dt.datetime.fromisoformat(ago(args.get("since") or "7d").replace("Z", "+00:00")).timestamp()
        r = await ask.api("episodes.list", {"since": since, "open": bool(args.get("open"))})
        return {"episodes": [brief(e) for e in r["episodes"]]}
    r = await ask.api("episode.get", {"id": args["id"]})
    return {**brief(r["episode"]),
            "explained": [{"at": when(n["resolved_t"]), "by": n["author"], "text": n["because"]} for n in r.get("notes", [])],
            "looks": [{"at": when(m["at"]), "decision": m["decision"], "event": m["event"], "said": why(m["answers"][0]) if m["answers"] else "",
                       "hits": [f"{k.get('kind')}: {k.get('spread', '')}" for k in m["picture"]]} for m in r["moments"]]}


def arguments(sub) -> None:
    d = sub.add_parser("dispatch", help="the dispatcher: whether it runs, its brief, its webhook")
    ds = d.add_subparsers(dest="dispatch_cmd", required=True)
    leaves = [ds.add_parser("status", help="whether it runs, when it last looked, what it asked and spent in a day, "
                            "what is open"),
              ds.add_parser("on", help="start looking at the hits every few minutes"),
              ds.add_parser("off", help="stop looking; episodes and notes stay")]
    st = ds.add_parser("set", help="change its settings; only those given change")
    st.add_argument("--brief", metavar="FILE", help="what the system is and what matters in it, in prose (- for stdin)")
    st.add_argument("--webhook", metavar="URL", help="where it POSTs an episode called, grown, worse or resolved")
    st.add_argument("--link", metavar="TEMPLATE", help="the link it puts in the webhook; {id} is the episode")
    st.add_argument("--neighbours", metavar="FILE",
                    help="a JSON file {host: [hosts one hop away]}: notes on neighbours are read too")
    cr = ds.add_parser("credential", help="certify the dispatcher's key with your org's root, so sensors run what it "
                       "asks. The service made the key and keeps it; the root stays here. Until the credential ends, "
                       "the service can ask your hosts any read-only question on its own")
    cr.add_argument("--root", metavar="FILE", help="a file with the org root's line, or - for stdin; default: the root "
                    "kept here, else you paste it (hidden)")
    cr.add_argument("--days", type=int, default=30, help="how long it lasts (default 30, at most 90)")
    e = sub.add_parser("episodes", help="what the dispatcher escalated, newest first")
    e.add_argument("--open", action="store_true", help="only the ones not resolved")
    e.add_argument("--since", default="7d", help="90m, 6h, 2d, or a UTC time (default 7d)")
    one = sub.add_parser("episode", help="one episode: each moment, what it saw and what it decided")
    one.add_argument("id")
    r = sub.add_parser("resolve", help="close an episode and say what it was; the dispatcher reads it next time")
    r.add_argument("id")
    r.add_argument("--because", required=True, help="what it was, in words the dispatcher can use next time; 'it stopped, cause "
                   "not found' is an answer too")
    r.add_argument("--about", action="append", metavar="'HOST KIND'",
                   help="keep the note on these of the episode's things only (default: all of them); repeatable")
    x = sub.add_parser("explain", help="say what an episode was, at any time, open or closed: it goes on the org's page, and "
                       "the dispatcher reads it once the episode is closed. It closes nothing")
    x.add_argument("id")
    x.add_argument("text", help="what it was and what was done, in words the dispatcher can use next time (- for stdin)")
    n = sub.add_parser("notes", help="what episodes were: the notes the dispatcher reads")
    n.add_argument("--retired", action="store_true", help="also those no longer in use")
    ns = n.add_subparsers(dest="notes_cmd")
    rt = ns.add_parser("retire", help="stop the dispatcher reading a note: it no longer holds")
    rt.add_argument("note", type=int)
    rt.add_argument("--because", required=True)
    for x in (*leaves, st, cr, e, one, r, x, n, rt):
        x.add_argument("--json", action="store_true", help="print the reply as JSON")


def call(method: str, params: dict | None = None) -> dict:
    return asyncio.run(ask.api(method, params or {}, 30))


def _certify(a) -> None:
    """The root signs the public key the service gives, as a certificate request is signed: no private key moves."""
    from . import seal
    from .cli import the_root
    if not 0 < a.days <= seal.MAX_MEMBER_LIFE_S // 86400:
        raise SystemExit(f"error: --days: from 1 to {seal.MAX_MEMBER_LIFE_S // 86400}")
    k = call("dispatch.key")
    try:
        seal.public_key(k["public"])  # refuses what is not an Ed25519 key
        public = seal.unb64(k["public"])
        root, root_name = the_root(a.root)
    except (seal.Refused, ValueError) as ex:
        raise SystemExit(f"error: {ex}")
    # The name is ours, not the service's: it cannot get a credential in a person's name.
    call("dispatch.credential", {"credential": seal.credential(root, root_name, "dispatcher", public,
                                                               life=a.days * 86400)})


def main(a) -> None:
    out = lambda r: print(json.dumps(r, indent=1, ensure_ascii=False))
    if a.cmd == "dispatch":
        if a.dispatch_cmd in ("on", "off"):
            call("dispatch.set", {"on": a.dispatch_cmd == "on"})
        elif a.dispatch_cmd == "set":
            p = {}
            try:
                if a.brief:
                    p["brief"] = sys.stdin.read() if a.brief == "-" else Path(a.brief).read_text()
                if a.neighbours:
                    p["neighbours"] = json.loads(Path(a.neighbours).read_text())
            except (OSError, ValueError) as ex:
                raise SystemExit(f"error: {ex}")
            p.update({k: v for k, v in (("webhook", a.webhook), ("link", a.link)) if v is not None})
            if not p:
                raise SystemExit("error: nothing to set")
            call("dispatch.set", p)
        elif a.dispatch_cmd == "credential":
            _certify(a)
        r = call("dispatch.get")
        if a.json:
            return out(r)
        print(f"dispatch {'on' if r['on'] else 'off'}, last looked {r['last_moment'] or 'never'}; "
              f"a day: {r['asks_day']} moments asked, ${r['cost_day']:.2f}")
        if f := r.get("failing"):
            print(f"cannot decide since {f['since']}, the hits are not judged: {f['why']}")
        c = r.get("credential")
        print(f"credential: until {when(c['not_after'])}, by root {c['issuer']}" if c
              else "credential: none, so it cannot ask hosts (`beat dispatch credential`)")
        print(f"webhook: {r['webhook'] or 'none'}" + (f", link {r['link']}" if r.get("link") else ""))
        print(f"brief: {len((r['brief'] or '').split())} words" if r["brief"] else "brief: none (`beat dispatch set --brief`)")
        if r["open"]:
            print(f"open: {', '.join(r['open'])}")
        return
    if a.cmd == "episodes":
        since = dt.datetime.fromisoformat(ago(a.since).replace("Z", "+00:00")).timestamp()
        r = call("episodes.list", {"since": since, "open": a.open})
        if a.json:
            return out(r)
        for x in r["episodes"]:
            res = x["resolved"]
            print(f"{x['id']:5} {x['severity']:8} {when(x['opened'])} to {when(x['last'])}  "
                  + (f"resolved: {res['because']}" if res else "open"))
            print(f"      {about_text(x['about'])}")
            print(f"      {why(x['answer'])}")
        return
    if a.cmd == "episode":
        r = call("episode.get", {"id": a.id})
        if a.json:
            return out(r)
        x = r["episode"]
        print(f"{x['id']} {x['severity']}, opened {when(x['opened'])}, last {when(x['last'])}")
        print(f"about: {about_text(x['about'])}")
        if x["resolved"]:
            res = x["resolved"]
            print(f"resolved {when(res['at'])} by {res['by']}: {res['because']}")
        for n in (n for n in r.get("notes", []) if not x["resolved"] or n["because"] != x["resolved"]["because"]):
            print(f"explained {when(n['resolved_t'])} by {n['author']}: {n['because']}")
        for m in r["moments"]:
            print(f"\n{when(m['at'])} {m['decision']} {m['severity']}" + (f" ({m['event']})" if m["event"] else ""))
            print(f"  {why(m['answers'][0])}" if m["answers"] else "")
            for k in m["picture"]:
                print(f"  - {k.get('kind')}: {k.get('spread', '')}")
        return
    if a.cmd == "resolve":
        r = call("episode.resolve", {"id": a.id, "because": a.because, "about": a.about})
        if a.json:
            return out(r)
        return print(f"{r['episode']} resolved; note {r['note']} on {'; '.join(r['about'])}")
    if a.cmd == "explain":
        r = call("episode.explain", {"id": a.id, "because": sys.stdin.read() if a.text == "-" else a.text})
        if a.json:
            return out(r)
        return print(f"{r['episode']} explained; note {r['note']}")
    if a.cmd == "notes":
        if a.notes_cmd == "retire":
            call("note.retire", {"id": a.note, "because": a.because})
        r = call("notes.list", {"retired": a.retired})
        if a.json:
            return out(r)
        for x in r["notes"]:
            print(f"{x['id']:4} {when(x['resolved_t'])} {x['episode']}, by {x['author']}"
                  + (f"  (retired: {x['retired']['because']})" if x["retired"] else ""))
            print(f"     {about_text(x['about'])}")
            print(f"     {x['because']}")
