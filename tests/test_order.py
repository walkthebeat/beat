"""Standing orders from the client (order.py): what is signed, what each host made of it, and hits read as groups; the
commands, the MCP tools, and the guide they carry."""
import asyncio
import json
import re
import sys
import time

import pytest

from beat import ask, cli, mcp, order, seal, wire

W = [{"id": "oom", "source": "oom", "key": ["process"], "measure": "each", "trigger": {"always": True}}]


@pytest.fixture
def service(tmp_path, monkeypatch):
    """A stand-in for the service: it checks the signature as a sensor would, and answers with `hosts`."""
    monkeypatch.setenv("BEAT_KEYS", str(tmp_path / "keys"))
    monkeypatch.setenv("BEAT_CCACHE", str(tmp_path / "ccache"))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(ask, "POLL_S", 0)
    monkeypatch.setattr(seal, "member_name", lambda: "alice")
    seal.org_keys().keep("r1", seal.ed25519.Ed25519PrivateKey.generate())
    seal.new_member(seal.org_keys().key(), "r1", "alice")

    class Service:
        version, set, calls, before, hits = int(time.time()), None, 0, [], []
        headers = lambda self, hosts: {"Beat-Key": "a2V5", "Beat-Targets": ",".join(hosts)}  # noqa: E731
        hosts = [[{"host": "a", "state": "watching", "why": None}]]

        async def api(self, method, params=None, timeout=10):
            if method == "order.prepare":
                self.prepared = self.headers(params["targets"])
                return {"version": self.version, "headers": self.prepared, "hosts": params["targets"], "not_live": []}
            if method == "order.set":
                roots = {n: seal.public_key(k) for n, k in seal.org_keys().public().items()}
                m = seal.check_credential(params["credential"], roots)
                seal.verify(m["public"], "order", {**self.prepared, "Beat-Cred": params["credential"],
                                                   "Beat-Signature": params["signature"]}, params["order"].encode(), "order")
                self.set = json.loads(params["order"])
                return {"version": self.version, "hosts": []}
            if method == "order.get":
                self.calls += 1
                return {"version": self.version, "hosts": self.hosts[min(self.calls, len(self.hosts)) - 1], "owner": "alice",
                        "expires": "2026-12-20T00:00:00Z", "order": self.set or {"watchpoints": W, "version": 1, "owner": "x", "expires": 2}}
            if method == "hits.list":
                self.asked = params
                return {"hits": self.hits, "lost": 0}
            return {"orders": self.before}

        async def sensors(self, untrusted=False):
            return {"a": {"order": {}}, "pod": {"order": None}, "old": {}}
    s = Service()
    monkeypatch.setattr(ask, "api", s.api)
    monkeypatch.setattr(ask, "sensors", s.sensors)
    return s


def test_an_order_is_signed_and_every_host_is_waited_for(service):
    service.hosts = [[{"host": "a", "state": "pending", "why": None}, {"host": "b", "state": "down", "why": "x"}],
                     [{"host": "a", "state": "refused", "why": "too many", "holds": 5}, {"host": "b", "state": "down", "why": "x"}]]
    service.before = [{"version": 5, "owner": "bob", "watchpoints": 3, "hosts": [
        {"host": "a", "state": "watching"}, {"host": "b", "state": "replaced"}, {"host": "c", "state": "watching"}]}]
    r = asyncio.run(order.set_order({"watchpoints": W, "settings": {"learn_s": 60}, "version": 1, "owner": "eve"}, ["b", "a", "a"]))
    assert service.set["owner"] == "alice" and service.set["version"] == service.version  # an old order's are not kept
    assert service.set["expires"] <= seal.current_member()[2]["not_after"]
    assert service.calls == 2 and r["findings"] == ["1 of 2 refused (a): too many"]  # down is no fault of the order
    assert r["replaces"] == []  # bob's still runs there
    service.hosts = [[{"host": "a", "state": "watching", "why": None}]]
    r = asyncio.run(order.set_order({"watchpoints": W}, ["a", "b"]))
    assert r["replaces"] == [{"version": 5, "owner": "bob", "hosts": ["a"]}] and r["learns_until"]


def test_what_is_not_signed(service):
    def refused(match, o=None, hosts=("a",), days=None):
        with pytest.raises(RuntimeError, match=match):
            asyncio.run(order.set_order(o or {"watchpoints": W}, list(hosts), days))
        assert service.set is None
    refused("has no watchpoint", {"watchpoints": W, "watchpoint": 1})
    refused("not an order", {"settings": {}})
    refused("no hosts", hosts=())
    refused("at most 30", days=31)
    service.headers = lambda hosts: {"Beat-Key": "a2V5", "Beat-Targets": "a,b"}
    refused("not signed")
    service.headers = lambda hosts: {"Beat-Key": "a2V5", "Beat-Targets": "a", "Beat-More": "1"}
    refused("not signed")
    del service.headers
    seal.new_member(seal.org_keys().key(), "r1", "alice", life=11 * 86400)
    refused("credential expires", days=20)


def test_hits_that_say_the_same_are_one_group():
    def hit(host, at, program):
        return {"host": host, "at": at, "watchpoint": "programs", "hit": {"key": {"program": program}, "trigger": "new", "who": "sam", "by": None}}
    g = order.grouped([hit("b", "2026-12-13T03", "/x"), hit("a", "2026-12-13T02", "/y"), hit("a", "2026-12-13T01", "/x")])
    assert [(x["key"]["program"], x["hits"], x["hosts"], x["first"][-2:], x["last"][-2:]) for x in g] == [
        ("/x", 2, ["a", "b"], "01", "03"), ("/y", 1, ["a"], "02", "02")]
    assert g[0]["latest"] == {"who": "sam"}
    assert abs(ask.wire_time(order.ago("2h")) - (time.time() - 7200)) < 3
    with pytest.raises(RuntimeError):
        order.ago("yesterday")


def beat(monkeypatch, capsys, *argv) -> tuple[int, str]:
    monkeypatch.setattr(sys, "argv", ["beat", *argv])
    try:
        cli.main()
        code = 0
    except SystemExit as e:
        code = e.code
    return code, capsys.readouterr().out


def test_the_commands(service, monkeypatch, capsys, tmp_path):
    (tmp_path / "o.json").write_text(json.dumps({"watchpoints": W}))
    code, out = beat(monkeypatch, capsys, "order", "set", "o.json", "--all")
    assert code == 0 and "1  watching" in out and "left out" in out and "old, pod" in out and "learning" in out
    assert service.prepared["Beat-Targets"] == "a"
    service.hosts = [[{"host": "a", "state": "no_answer", "why": "investigate"}]]
    assert beat(monkeypatch, capsys, "order", "set", "o.json", "a")[0] == 1
    assert "name the hosts" in beat(monkeypatch, capsys, "order", "set", "o.json")[0]
    code, out = beat(monkeypatch, capsys, "order", "show", "1", "--order")
    assert json.loads(out) == {"watchpoints": W}  # what `set` takes back
    service.hosts = [[{"host": "a", "state": "ended", "why": "by alice"}]]
    assert beat(monkeypatch, capsys, "order", "end", "a")[0] == 0 and service.set["watchpoints"] == []
    assert "no hits" in beat(monkeypatch, capsys, "hits")[1]
    service.hits = [{"host": "a", "at": "2026-12-13T03:00:00Z", "watchpoint": "w", "hit": {"key": {"process": "java"}, "trigger": "always", "count": 2}}]
    assert "process=java" in beat(monkeypatch, capsys, "hits", "--host", "a")[1] and service.asked["host"] == "a"
    assert "count=2" in beat(monkeypatch, capsys, "hits", "--each")[1]


def test_the_mcp_tools(service):
    call = lambda name, **args: asyncio.run(mcp._call(name, args))  # noqa: E731
    assert call("set_order", watchpoints=W, hosts=["a"], days=7)["hosts"][0]["state"] == "watching"
    assert service.set["expires"] == service.version + 7 * 86400
    call("set_order", watchpoints=W, hosts=["a"], files=["/etc/app.conf"])
    assert service.set["files"] == ["/etc/app.conf"]
    port = {"unit": "app.service", "at": "*:80", "checks": {"closed": {"hold_s": 30, "why": "a restart takes 8 s"}}}
    db = {"unit": "app.service", "to": "db:5432", "at": ["10.0.0.1:5432"], "checks": {"silent": {"hold_s": 3, "why": "queries end at 5 s"}}}
    call("set_order", watchpoints=W, hosts=["a"], listeners=[port], connections=[db])
    assert service.set["listeners"] == [port] and service.set["connections"] == [db]
    assert "end_order" in call("set_order", watchpoints=[], hosts=["a"])["error"]
    assert "no hosts" in call("set_order", watchpoints=W)["error"]
    assert call("orders", version=1)["order"] and call("orders")["orders"] == []
    assert call("hits")["groups"] == [] and not call("hits", since="soon")["ok"]
    call("end_order", hosts=["a"], watchpoints=W)
    assert service.set["watchpoints"] == []
    tools = {t.name: t for t in mcp.tool_defs(None, ["a"])}
    assert order.guide() in tools["set_order"].description
    assert all(f"`{t}`" in mcp.INSTRUCTIONS for t in ("hits", "orders", "set_order", "end_order"))


def test_the_guides_orders_are_orders():
    blocks = [json.loads(b) for b in re.findall(r"```json\n(.*?)```", order.guide(), re.S)]
    whole = [b for b in blocks if "watchpoints" in b]
    assert len(whole) == 4 and all(wire.canonical(order.body(b)) for b in whole)
    names = {w["source"] for b in blocks for w in b.get("watchpoints", [b])}
    assert all(f"`{n}`" in order.guide() for n in names)


def test_a_group_says_what_was_wrong_with_a_service():
    hit = {"key": {"unit": "web.service", "state": "not-answering"}, "trigger": "state", "count": 3, "peers": "10.0.0.7",
           "processes": "3 stopped (T)"}
    g, = order.grouped([{"at": "2027-01-02T01:53", "host": "a", "watchpoint": "ports", "hit": hit}])
    assert g["latest"] == {"count": 3, "peers": "10.0.0.7", "processes": "3 stopped (T)"}
