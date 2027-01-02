"""ask.report (MCP `survey`, `beat ask --analyze`): the comparison comes back instead of the raw records; and
`beat run` asks all its hosts in one survey, so the collector can compare them."""
import asyncio

from beat import ask, estate


def _survey(hosts):
    rec = {"subject": "conf", "key": "pool_max", "value": "5", "source": "file:/etc/x"}
    return {"survey": "S1", "question": "q", "expected": hosts, "down": [], "no_answer": [], "running": [],
            "not_live": [], "live": hosts,
            "answers": {h: {"answer_hash": "h1", "outcome": "ok",
                            "answer": {"records": [rec], "failures": [], "notes": [], "outcome": "ok"}}
                        for h in hosts}}


def test_report_returns_the_comparison_not_the_records(monkeypatch):
    calls = []

    async def fake_ask(name, source, hosts=None, timeout=120, via="", profile=False, **target):
        return _survey(hosts or ["a", "b"])

    async def fake_api(method, params=None, timeout=10):
        calls.append(method)
        if method == "analysis.get":
            return {"survey": "S1", "history_surveys": ["S0"], "analysis": {"targets": 2, "groups": []},
                    "drift": {"changes": []}}
        return {"survey": "S1", "logs": {}}

    monkeypatch.setattr(ask, "ask", fake_ask)
    monkeypatch.setattr(ask, "api", fake_api)
    r = asyncio.run(ask.report("p.star", "src"))
    assert r["answers"] == [{"hosts": ["a", "b"], "outcome": "ok", "records": 1}]  # counts, no records
    assert r["analysis"]["targets"] == 2 and r["drift"] == {"changes": []} and "logs" not in r
    assert calls == ["analysis.get", "logs.get"]
    assert "answer" in asyncio.run(ask.report("p.star", "src", records=True))["answers"][0]


def test_report_gives_the_values_where_there_is_nothing_to_compare(monkeypatch):
    """Two ends of a connection answer different things: a comparison of them says only that (network lab, 2027-01-02)."""
    async def fake_ask(name, source, hosts=None, timeout=120, via="", profile=False, **target):
        s = _survey(["a", "b"])
        s["answers"]["b"] = {**s["answers"]["b"], "answer_hash": "h2"}
        return s

    async def fake_api(method, params=None, timeout=10):
        return {"analysis": {}, "history_surveys": [], "logs": {}}

    monkeypatch.setattr(ask, "ask", fake_ask)
    monkeypatch.setattr(ask, "api", fake_api)
    assert [x["values"] for x in asyncio.run(ask.report("p.star", "src"))["answers"]] == [["conf pool_max = 5"]] * 2
    monkeypatch.setattr(ask, "VALUES_MAX", 1)
    assert "values" not in asyncio.run(ask.report("p.star", "src"))["answers"][0]


def test_beat_run_asks_all_hosts_in_one_survey(tmp_path, monkeypatch):
    repo = tmp_path / "est"
    (repo / "probes").mkdir(parents=True)
    (repo / "probes" / "p.star").write_text("def main():\n    pass\n")
    monkeypatch.setattr(estate, "root", lambda: repo)
    asked = []

    async def fake_ask(name, source, hosts=None, timeout=120, via="", profile=False, **target):
        asked.append(list(hosts))
        s = _survey([h for h in hosts if h != "gone"])
        s["expected"], s["not_live"] = hosts, [h for h in hosts if h == "gone"]
        return s

    monkeypatch.setattr(ask, "ask", fake_ask)
    survey, answers = estate.ask_star("p", ["a", "b", "gone"])
    assert asked == [["a", "b", "gone"]] and survey == "S1"
    assert answers["a"]["records"] and isinstance(answers["gone"], estate.EstateError)


def test_mcp_survey_by_saved_probe_is_the_same_question_as_beat_run(tmp_path, monkeypatch):
    from beat import mcp
    repo = tmp_path / "est"
    (repo / "probes").mkdir(parents=True)
    (repo / "probes" / "nginx.star").write_text("def main():\n    pass\n")
    monkeypatch.setattr(estate, "root", lambda: repo)
    seen = {}

    async def fake_report(name, source, hosts=None, timeout=120, history=3, records=False, via=""):
        seen.update(name=name, source=source, hosts=hosts)
        return {"survey": "S1"}

    monkeypatch.setattr(ask, "report", fake_report)
    r = asyncio.run(mcp._call("survey", {"probe": "nginx", "hosts": ["lb-1"]}))
    assert r["ok"] and seen == {"name": "nginx.star", "source": "def main():\n    pass\n", "hosts": ["lb-1"]}
    assert not asyncio.run(mcp._call("survey", {"probe": "nope"}))["ok"]
    assert "probe" in asyncio.run(mcp._call("survey", {}))["error"]


def _summary_records(log: str, templates: int, minutes: int = 0) -> list[dict]:
    """What emit_log_summary emits: the log's totals, and per template its text, lines and per-minute counts. The
    first template has the most lines; the last is outside the curated set (`new`), with one line."""
    rows = [{"subject": f"log:{log}", "key": "lines_count", "value": "999", "kind": "metric", "source": "drain"}]
    for t in range(templates):
        s = f"log:{log}#{t:016x}"
        rows += [{"subject": s, "key": "template", "value": f"template {t} " + "x" * 200, "source": "drain"},
                 {"subject": s, "key": "lines_count", "value": str(1 if t == templates - 1 else 1000 - t),
                  "kind": "metric", "source": "drain"}]
        rows += [{"subject": s, "key": f"lines_count@2026-11-01T00:{m:02d}", "value": "1", "kind": "metric",
                  "source": "drain"} for m in range(minutes)]
    rows.append({"subject": f"log:{log}#{templates - 1:016x}", "key": "new", "value": "yes", "source": "drain"})
    return rows


def test_a_run_answer_that_fits_is_left_alone():
    from beat import mcp
    out = {"ok": True, "survey": "s1", "records": _summary_records("app", 3, 2)}
    assert mcp._cap_log_summaries(out) is out


def test_a_large_run_answer_loses_its_per_minute_records_first_and_says_so():
    from beat import mcp
    records = _summary_records("app", 5, 40)
    out = {"ok": True, "survey": "s1", "records": records}
    budget = mcp._size(out) // 2
    r = mcp._cap_log_summaries(out, budget)
    assert mcp._size(r) <= budget
    assert not any("@" in x["key"] for x in r["records"])
    assert {x["subject"] for x in r["records"]} == {x["subject"] for x in records}  # every template still there
    assert r["cut"]["per_minute_records_omitted"] == 200 and "templates_kept_per_log" not in r["cut"]
    assert "s1" in r["cut"]["the_rest"] and "`logs`" in r["cut"]["the_rest"]


def test_a_larger_one_keeps_its_top_templates_and_the_new_ones_and_other_records():
    from beat import mcp
    other = {"subject": "nginx", "key": "version", "value": "1.24", "source": "osq"}
    records = [other] + _summary_records("app", 64, 2)
    out = {"ok": True, "survey": "s1", "answer_hash": "h", "records": records}
    r = mcp._cap_log_summaries(out, 8000)
    assert mcp._size({**r, "cut": None}) <= 8000
    subjects = {x["subject"] for x in r["records"]}
    assert other in r["records"] and "log:app" in subjects  # what is not a template stays, the log's totals too
    assert f"log:app#{0:016x}" in subjects and f"log:app#{63:016x}" in subjects  # the most lines; the new one
    assert f"log:app#{40:016x}" not in subjects
    kept, _, total = r["cut"]["templates_kept_per_log"]["log:app"].partition(" of ")
    assert total == "64" and int(kept) < 64 and r["answer_hash"] == "h"


def test_a_large_answer_with_no_log_summary_is_not_cut():
    from beat import mcp
    out = {"ok": True, "survey": "s1", "records": [{"subject": "x", "key": "k", "value": "v" * 100}] * 100}
    assert mcp._cap_log_summaries(out, 1000) is out


def test_mcp_run_caps_but_catalog_does_not(monkeypatch):
    from beat import mcp
    big = _summary_records("app", 400, 30)

    async def ask_one(host, name, source, timeout=120, profile=False, params=None, why=None):
        return {"ok": True, "survey": "s1", "records": big}
    monkeypatch.setattr(mcp, "_ask_one", ask_one)
    r = asyncio.run(mcp._call("run", {"host": "a", "source": "x"}))
    assert "cut" in r and mcp._size({**r, "cut": None}) <= mcp.RUN_MAX_BYTES
    c = asyncio.run(mcp._call("catalog", {"host": "a"}))  # needs every record: a table list is not a log summary
    assert "cut" not in c and len(c["osquery_tables"]) == len(big)


def _survey_reply(dimensions: int, slots: int) -> dict:
    """A survey's reply shaped like a discovery's (2026-11-29: 79-111 KB, most of it dimensions' slot lists)."""
    dims = [{"id": d, "slots": [f"log:app#{t:016x}|p{d}" for t in range(slots)]} for d in range(dimensions)]
    return {"ok": True, "survey": "s1", "asked": ["a", "b"], "answers": [{"hosts": ["a", "b"], "outcome": "ok"}],
            "analysis": {"slots": {"count": dimensions * slots}, "dimensions": dims},
            "logs": {"app": {"templates": [{"template": f"t{t} " + "x" * 100, "lines": t} for t in range(200)]}}}


def test_a_large_survey_reply_is_cut_to_the_first_items_of_its_lists_and_says_so():
    from beat import mcp
    out = _survey_reply(8, 300)
    assert mcp._size(out) > mcp.RUN_MAX_BYTES
    r = mcp._fit(out, ("analysis", "logs"), "the rest")
    assert mcp._size({**r, "cut": None}) <= mcp.RUN_MAX_BYTES
    assert r["answers"] == out["answers"] and r["survey"] == "s1"  # what is not named stays whole
    dims = r["analysis"]["dimensions"]
    assert dims[0]["slots"][0] == out["analysis"]["dimensions"][0]["slots"][0] and dims[0]["slots"][-1].endswith("more")
    assert r["cut"]["lists_cut"] > 0 and r["cut"]["the_rest"] == "the rest"
    small = _survey_reply(1, 3)
    assert mcp._fit(small, ("analysis", "logs"), "x") is small


def test_a_run_answer_with_a_long_print_keeps_its_ends():
    from beat import mcp
    diag = "start " + "y" * 73_000 + " the error"
    r = mcp._fit({"ok": True, "survey": "s1", "diag": diag, "records": []}, ("diag", "error"), "x")
    assert mcp._size({**r, "cut": None}) <= mcp.RUN_MAX_BYTES
    assert r["diag"].startswith("start ") and r["diag"].endswith(" the error") and "characters cut" in r["diag"]
    assert r["cut"]["texts_cut"] == 1


def test_mcp_survey_and_run_are_cut(monkeypatch):
    from beat import mcp

    async def report(*a, **k):
        return _survey_reply(8, 300)

    async def ask_one(*a, **k):
        return {"ok": True, "survey": "s2", "diag": "z" * 80_000, "records": []}
    monkeypatch.setattr(mcp.ask, "report", report)
    monkeypatch.setattr(mcp, "_ask_one", ask_one)
    r = asyncio.run(mcp._call("survey", {"source": "x"}))
    assert "cut" in r and mcp._size({**r, "cut": None}) <= mcp.RUN_MAX_BYTES and "`analyze`" in r["cut"]["the_rest"]
    r = asyncio.run(mcp._call("run", {"host": "a", "source": "x"}))
    assert "cut" in r and mcp._size({**r, "cut": None}) <= mcp.RUN_MAX_BYTES


def test_a_loss_at_the_service_does_not_send_the_agent_to_the_host():
    loss = {"messages_dropped": 3, "hosts": 1, "note": "..."}
    say = " ".join(ask.standing({"ok": 9, "no_answer": 1}, True, 0, loss))
    assert "points at beat" in say and "look at those sensors" not in say
    assert "look at those sensors" in " ".join(ask.standing({"ok": 9, "no_answer": 1}, True))  # no loss: as before
    survey = {"no_answer": ["a", "b"], "maybe_lost": ["a"]}
    assert "points at beat" in ask.why_not(survey, "a")
    assert "look at the sensor" in ask.why_not(survey, "b")


def test_a_secret_walk_is_mentioned_only_when_something_was_not_looked_at():
    assert ask.secret_walk_note(None) == ""
    assert ask.secret_walk_note({"at": "t", "secrets": 3, "skipped": [], "cut": None, "error": None, "uncovered": []}) == ""
    note = ask.secret_walk_note({"at": "t", "skipped": [["/var/lib/docker", "container storage"]], "uncovered": ["/a b"]})
    assert "/var/lib/docker (container storage)" in note and "/a b" in note
    assert "not finished" in ask.secret_walk_note({"at": None})


def test_phases_and_a_profiled_answer_split():
    """Where a host's time went (docs/hosted.md H25): Beat-Phases read, and a --profile answer's host calls taken out
    of its records, so they never reach an estate's facts."""
    text = "queue=0,secrets=3,run=6700,unit=6690,tools=220,eval=6400,osq=6380,osq_calls=7,read_bytes=17000000"
    p = ask.phases(text)
    assert p["osq_calls"] == 7 and p["run"] == 6700
    line = ask.phases_line(text)
    assert line.startswith("run 6700 ms") and "osq 6380 (7 calls)" in line
    answer = {"outcome": "ok", "records": [
        {"subject": "host", "key": "os", "value": "Ubuntu"},
        {"subject": "beat:profile:osq#02", "key": "ms", "value": "80"},
        {"subject": "beat:profile:osq#02", "key": "call", "value": "select 2"},
        {"subject": "beat:profile:osq#01", "key": "ms", "value": "900"},
        {"subject": "beat:profile:osq#01", "key": "call", "value": "select 1"},
        {"subject": "beat:profile:osq#01", "key": "failed", "value": "true"},
        {"subject": "beat:profile", "key": "calls", "value": "2"}]}
    own, calls = ask.split_profile(answer)
    assert own["records"] == [{"subject": "host", "key": "os", "value": "Ubuntu"}]
    assert calls == [{"builtin": "osq", "ms": 900, "call": "select 1", "failed": True},
                     {"builtin": "osq", "ms": 80, "call": "select 2", "failed": False}]


def test_the_client_signs_beat_profile_only_when_it_asked():
    """A collector cannot turn profiling on for a question the member did not ask to profile, nor drop it."""
    from beat import seal, wire
    key = seal.ed25519.Ed25519PrivateKey.generate()
    q = wire.question("p.star", "def main():\n    pass\n")
    base = {"Beat-Survey": "S1", "Beat-Question": wire.sha256_hex(q), "Beat-Timeout": "60", "Beat-Key": "k",
            "Beat-Issued": "2026-11-08T00:00:00Z", "Beat-Deadline": "2026-11-08T00:02:00Z"}
    with_profile = {**base, "Beat-Profile": "1"}
    assert ask.sign_envelope(key, with_profile, q, "S1", 60, None, "cred", profile=True)
    assert ask.sign_envelope(key, base, q, "S1", 60, None, "cred")
    for headers, profile in ((with_profile, False), (base, True)):
        try:
            ask.sign_envelope(key, headers, q, "S1", 60, None, "cred", profile=profile)
        except RuntimeError as e:
            assert "Beat-Profile" in str(e)
        else:
            raise AssertionError("signed what was not asked")


def test_the_client_signs_the_subjects_it_asked_about():
    """Beat-Subjects is signed as the member gave it: a collector cannot add, change or drop the pods a question is
    about. It is not part of the question's hash (Beat-Question stays the probe's)."""
    from beat import seal, wire
    key = seal.ed25519.Ed25519PrivateKey.generate()
    q = wire.question("p.star", "def main():\n    pass\n")
    base = {"Beat-Survey": "S1", "Beat-Question": wire.sha256_hex(q), "Beat-Timeout": "60", "Beat-Key": "k",
            "Beat-Issued": "2026-11-08T00:00:00Z", "Beat-Deadline": "2026-11-08T00:02:00Z"}
    pods = [{"namespace": "shop", "name": "web-1", "uid": "u1"}]
    with_pods = {**base, "Beat-Subjects": wire.subjects_header(pods)}
    assert ask.sign_envelope(key, with_pods, q, "S1", 60, None, "cred", subjects=pods)
    other = {**base, "Beat-Subjects": wire.subjects_header([{**pods[0], "uid": "u2"}])}
    for headers, subjects in ((with_pods, None), (base, pods), (other, pods)):
        try:
            ask.sign_envelope(key, headers, q, "S1", 60, None, "cred", subjects=subjects)
        except RuntimeError as e:
            assert "Beat-Subjects" in str(e)
        else:
            raise AssertionError("signed what was not asked")


def test_select_asks_the_cluster_sensor_then_names_the_nodes(monkeypatch):
    """kube.select: the cluster sensor's records become the pods, the nodes' sensors to ask (C_<node>) and those on
    no node yet; the selector reaches the cluster sensor as its subject, not in the source."""
    import json
    from beat import kube
    asked = []

    def pod(name, node, uid):
        return {"subject": f"shop/{name}", "key": "pod", "value": json.dumps(
            {"namespace": "shop", "name": name, "uid": uid, "node": node, "owner": "Deployment/web",
             "labels": {"app": "web"}, "containers": [{"name": "web", "id": "c" + uid}]})}

    async def fake_ask(name, source, hosts=None, timeout=120, via="", profile=False, **target):
        asked.append((hosts, target))
        return {"survey": "R1", "expected": hosts, "answers": {"lab_api": {"answer": {
            "records": [pod("web-b", "n2", "2"), pod("web-a", "n1", "1"), pod("web-c", None, "3")]}}}}

    monkeypatch.setattr(ask, "ask", fake_ask)
    sel = asyncio.run(kube.select("lab", "app=web", "shop"))
    assert asked == [(["lab_api"], {"subjects": [{"selector": "app=web", "namespace": "shop"}],
                                    "selector": "cluster:lab resolve"})]
    assert sel["hosts"] == ["lab_n1", "lab_n2"] and sel["unscheduled"] == ["shop/web-c"]
    assert [p["name"] for p in sel["subjects"]] == ["web-a", "web-b"]
    assert "app=web" in sel["selector"] and "R1" in sel["selector"]
    assert "2 pods on 2 nodes" in kube.summary(sel) and "web-c" in kube.summary(sel)


def test_params_are_part_of_the_question_the_client_signs():
    """A question's params are inside its hash: the same code with other arguments is another question, and a
    collector that prepared the question without them (or with others) gets no signature."""
    from beat import seal, wire
    key = seal.ed25519.Ed25519PrivateKey.generate()
    src = "def main():\n    emit('log', 'path', params()['log'], 'test')\n"
    plain, a = wire.question("p.star", src), wire.question("p.star", src, params={"log": "/var/log/a.log"})
    assert len({wire.sha256_hex(x) for x in (plain, a, wire.question("p.star", src, params={"log": "/b"}))}) == 3
    base = {"Beat-Survey": "S1", "Beat-Timeout": "60", "Beat-Key": "k",
            "Beat-Issued": "2026-11-08T00:00:00Z", "Beat-Deadline": "2026-11-08T00:02:00Z"}
    assert ask.sign_envelope(key, {**base, "Beat-Question": wire.sha256_hex(a)}, a, "S1", 60, None, "cred")
    try:
        ask.sign_envelope(key, {**base, "Beat-Question": wire.sha256_hex(plain)}, a, "S1", 60, None, "cred")
    except RuntimeError as e:
        assert "Beat-Question" in str(e)
    else:
        raise AssertionError("signed another question")


def test_param_flags_are_json_else_text():
    from beat import cli
    assert cli._params(["log=/var/log/a.log", "lines=200", "units=[\"a\",\"b\"]", "on=true", "x=a=b"]) == {
        "log": "/var/log/a.log", "lines": 200, "units": ["a", "b"], "on": True, "x": "a=b"}
    try:
        cli._params(["nokey"])
    except SystemExit as e:
        assert "KEY=VALUE" in str(e)
    else:
        raise AssertionError("took a param with no value")


def test_a_surveys_why_goes_to_prepare_and_never_into_the_question(monkeypatch):
    from beat import mcp, wire
    sent = {}

    async def fake_api(method, params=None, timeout=10):
        sent.setdefault(method, params)
        raise RuntimeError("stop after prepare")

    monkeypatch.setattr(ask, "api", fake_api)
    monkeypatch.setattr(ask.seal, "member", lambda: (None, "cred"))
    monkeypatch.setattr(ask.estate, "pin_on_first_use", lambda: None)
    import pytest
    with pytest.raises(RuntimeError, match="stop after prepare"):
        asyncio.run(mcp._call("run", {"host": "a", "source": "def main():\n    pass\n", "why": "is a's pool exhausted?"}))
    assert sent["survey.prepare"]["why"] == "is a's pool exhausted?"
    assert "why" not in wire.question("probe.star", "def main():\n    pass\n").decode()
