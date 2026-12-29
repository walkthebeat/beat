"""`beat dispatch`, `beat episodes`, `beat episode`, `beat resolve`, `beat notes` against a fake service."""
import asyncio

import pytest

from beat import ask, mcp, seal
from test_order import beat

KEY = seal.signing_key(bytes(range(32)))
EP = {"id": "E1", "opened": 1766553600.0, "last": 1766554200.0, "severity": "warning",
      "about": [["api-3", "log-levels unit=api level=warn", []], ["db-2", "log-new-kind (sql)", ["t1"]]],
      "answer": {"suspect": "decline_rate set to 0.4", "harm_now": "payments declined"}, "resolved": None}


@pytest.fixture
def service(monkeypatch):
    calls = []
    cfg = {"on": False, "webhook": None, "brief": None, "neighbours": {}, "link": None, "last_moment": None,
           "asks_day": 0, "cost_day": 0.0, "open": ["E1"]}

    async def api(method, params=None, timeout=10):
        calls.append((method, params))
        if method == "dispatch.set":
            cfg.update(params)
            return cfg
        if method == "dispatch.key":
            return {"name": "alice", "public": seal.b64(seal.public_raw(KEY))}
        if method == "dispatch.credential":
            cfg["credential"] = seal.read_credential(params["credential"])
            return cfg["credential"]
        if method == "dispatch.get":
            return cfg
        if method == "episodes.list":
            return {"episodes": [EP]}
        if method == "episode.get":
            said = {"resolved_t": EP["opened"], "author": "ann"}
            return {"episode": {**EP, "resolved": {"at": EP["last"], "by": "sam", "because": "put back"}},
                    "notes": [{**said, "because": "put back"}, {**said, "because": "a refund test"}], "moments": [{"at": EP["opened"], "picture": [{"kind": "x", "spread": "1 of 3"}],
                                                "notes": [], "answers": [{"suspect": "a setting"}], "decision": "escalate",
                                                "severity": "warning", "event": "called"}]}
        if method == "episode.resolve":
            return {"episode": params["id"], "note": 7, "about": params.get("about") or ["api-3 x", "db-2 y"]}
        if method == "episode.explain":
            return {"episode": params["id"], "note": 8}
        if method in ("notes.list", "note.retire"):
            return {"notes": []}
        raise AssertionError(method)
    monkeypatch.setattr(ask, "api", api)
    return calls


def test_dispatch_is_turned_on_and_set(service, monkeypatch, capsys, tmp_path):
    brief = tmp_path / "brief.md"
    brief.write_text("three API servers in front of one database")
    code, out = beat(monkeypatch, capsys, "dispatch", "set", "--brief", str(brief), "--webhook", "https://x.invalid/h")
    assert code == 0 and service[0] == ("dispatch.set", {"brief": brief.read_text(), "webhook": "https://x.invalid/h"})
    code, out = beat(monkeypatch, capsys, "dispatch", "on")
    assert service[2] == ("dispatch.set", {"on": True})
    assert "dispatch on" in out and "brief: 8 words" in out and "open: E1" in out


def test_a_dispatcher_that_cannot_decide_says_so(service, monkeypatch, capsys):
    assert "cannot decide" not in beat(monkeypatch, capsys, "dispatch", "status")[1]
    asyncio.run(ask.api("dispatch.get"))["failing"] = {"since": "2026-12-29T04:03:14Z", "why": "no credit"}
    assert "cannot decide since 2026-12-29T04:03:14Z, the hits are not judged: no credit" in beat(monkeypatch, capsys, "dispatch", "status")[1]


def test_episodes_are_listed_shown_and_resolved(service, monkeypatch, capsys):
    code, out = beat(monkeypatch, capsys, "episodes", "--open")
    assert service[-1][0] == "episodes.list" and service[-1][1]["open"] is True
    assert "suspect: decline_rate set to 0.4; harm now: payments declined" in out
    assert "E1" in out and "api-3 log-levels unit=api level=warn" in out
    code, out = beat(monkeypatch, capsys, "episode", "E1")
    assert "(called)" in out and "1 of 3" in out
    code, out = beat(monkeypatch, capsys, "resolve", "E1", "--because", "usual",
                     "--about", "api-3 log-levels unit=api level=warn")
    assert service[-1] == ("episode.resolve", {"id": "E1", "because": "usual",
                                               "about": ["api-3 log-levels unit=api level=warn"]})
    assert "note 7" in out
    beat(monkeypatch, capsys, "notes", "retire", "7", "--because", "fixed in 41")
    assert ("note.retire", {"id": 7, "because": "fixed in 41"}) in service


def test_an_episode_is_explained_without_closing_it(service, monkeypatch, capsys):
    code, out = beat(monkeypatch, capsys, "explain", "E1", "a release that was slow to start")
    assert code == 0 and service == [("episode.explain", {"id": "E1", "because": "a release that was slow to start"})]
    assert "E1 explained; note 8" in out
    out = beat(monkeypatch, capsys, "episode", "E1")[1]
    assert out.count("put back") == 1 and "by ann: a refund test" in out, "what closed it is said once"


def test_an_agent_reads_and_explains_episodes_over_mcp(service):
    call = lambda name, **args: asyncio.run(mcp._call(name, args))  # noqa: E731
    one = call("episodes", open=True)["episodes"][0]
    assert one["id"] == "E1" and one["suspect"] and one["closed"] is None and "t1" not in str(one["about"])
    assert service[-1][0] == "episodes.list" and service[-1][1]["open"]
    got = call("episodes", id="E1", text="not an explanation")
    assert [n["text"] for n in got["explained"]] == ["put back", "a refund test"] and got["looks"][0]["hits"] == ["x: 1 of 3"]
    assert call("explain", id="E1", text="a refund test")["note"] == 8
    assert service[-1] == ("episode.explain", {"id": "E1", "because": "a refund test"})
    assert call("resolve", id="E1", text="put back")["ok"] and service[-1] == ("episode.resolve", {"id": "E1", "because": "put back"})
    assert not call("explain", id="E1")["ok"] and not call("resolve", id="E1")["ok"]
    assert all(f"`{t}`" in mcp.INSTRUCTIONS for t in ("episodes", "explain", "resolve"))


def test_the_root_certifies_the_dispatchers_key_and_stays_here(service, monkeypatch, capsys, tmp_path):
    root = seal.signing_key(bytes(32))
    (tmp_path / "r1.key").write_text(seal.b64(seal.seed_of(root)))
    code, out = beat(monkeypatch, capsys, "dispatch", "credential", "--root", str(tmp_path / "r1.key"), "--days", "7")
    assert code == 0 and "credential: until" in out and "by root r1:" in out
    cred = next(p for m, p in service if m == "dispatch.credential")["credential"]
    c = seal.check_credential(cred, {"r1": root.public_key()})
    assert c["key"] == seal.b64(seal.public_raw(KEY)) and c["not_after"] - c["not_before"] == 7 * 86400
    assert c["name"] == "dispatcher", "never the name the service gives"
    code, _ = beat(monkeypatch, capsys, "dispatch", "credential", "--root", str(tmp_path / "r1.key"), "--days", "91")
    assert code != 0
