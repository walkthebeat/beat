"""page.md read back (page.py): its lines, what it lacks, and the two commands."""
import sys

import pytest

from beat import ask, cli, estate, page

TEXT = """# orders-api on api-2 refuses connections

## Found
- api-1, api-2
  - python (orders-api.service)
    - /etc/orders-api/orders-api.ini (orders-api.service:10)
      The two replicas differ:
      5 on api-1 and 50 on api-2.
      - db-1:5432 (orders-api.ini:3)
- db-1
  - /etc/fstab

## Happened
- 2026-03-02 14:10 api-2 /etc/orders-api/orders-api.ini
  Changed on api-2 alone.
"""


def test_a_page_is_read():
    p = page.Page(TEXT)
    assert p.now == ["orders-api on api-2 refuses connections"] and p.hosts == ["api-1", "api-2", "db-1"]
    assert [(r["depth"], r["name"], r["found"]) for r in p.rows][1:4] == [
        (1, "python", "orders-api.service"), (2, "/etc/orders-api/orders-api.ini", "orders-api.service:10"),
        (3, "db-1:5432", "orders-api.ini:3")]
    assert p.rows[2]["say"] == "The two replicas differ: 5 on api-1 and 50 on api-2."
    assert p.happened == [{"at": "2026-03-02T14:10:00Z", "host": "api-2", "what": "/etc/orders-api/orders-api.ini",
                           "say": "Changed on api-2 alone."}]
    assert page.Page(TEXT.replace("# orders-api on api-2 refuses connections", "# All green")).now == []


def test_a_line_is_found_by_host_and_path_or_unit():
    p = page.Page(TEXT)
    assert p.place("api-1", "orders-api.service") == 1 and p.place("api-1", "/etc/orders-api/orders-api.ini") == 2
    assert p.place("db-1", "/etc/fstab") == 5 and p.place("db-1", "/etc/orders-api/orders-api.ini") is None
    assert page.Page(TEXT.replace("/etc/fstab", "/etc/ssh")).place("db-1", "/etc/ssh/keys/root") == 5  # its directory's


def test_what_is_missing():
    p = page.Page(TEXT + "- yesterday api-1 /etc/x\n- 2026-13-02 14:10 api-1 /etc/x\n- 2026-03-02 14:10 api-1 /srv/y\n")
    assert p.missing([{"hosts": ["api-1", "db-1"], "files": ["/etc/fstab"], "logs": ["/var/log/a"]}]) == {
        "watched, and has no line": ["api-1 /etc/fstab", "api-1 /var/log/a", "db-1 /var/log/a"],
        "happened to something that has no line": ["2026-03-02T14:10:00Z api-1 /srv/y"],
        "not in the form `YYYY-MM-DD HH:MM host path-or-unit`": ["yesterday api-1 /etc/x", "2026-13-02 14:10 api-1 /etc/x"]}
    assert page.Page(TEXT).missing([]) == {}


@pytest.mark.parametrize("text", ["", "hello", "# All green\n", "## Found\n- a\n"])
def test_what_is_not_a_page(text):
    with pytest.raises(ValueError, match="not a page"):
        page.Page(text)


def test_check_sends_nothing_and_push_stores(tmp_path, monkeypatch, capsys):
    estate.init(tmp_path / "e")
    monkeypatch.chdir(tmp_path / "e")
    monkeypatch.setattr(estate, "pin_on_first_use", lambda: None)
    (tmp_path / "e" / "page.md").write_text(TEXT)
    sent = []

    async def api(method, params=None, timeout=10):
        if method == "order.list":
            return {"orders": [{"version": 1, "watchpoints": 1}, {"version": 2, "watchpoints": 0}]}
        if method == "order.get":
            return {"order": {"files": ["/etc/fstab", "/etc/hosts"], "watchpoints": []},
                    "hosts": [{"host": "db-1", "state": "watching"}, {"host": "api-1", "state": "replaced"}]}
        sent.append((method, params))
        return {"at": "2026-03-02T15:00:00Z"}
    monkeypatch.setattr(ask, "api", api)

    def run(*args):
        monkeypatch.setattr(sys, "argv", ["beat", "page", *args])
        try:
            cli.main()
            return 0
        except SystemExit as e:
            return e.code
    assert run("check") == 1 and not sent
    assert "db-1 /etc/hosts" in capsys.readouterr().out
    assert not run("push") and sent == [("page.set", {"text": TEXT})]
    assert "3 hosts, 1 wrong now" in capsys.readouterr().out
    (tmp_path / "e" / "page.md").unlink()
    assert "page.md" in run("push")


def test_the_agent_may_check_and_must_ask_to_push(tmp_path):
    import json
    estate.init(tmp_path / "e")
    may = json.loads((tmp_path / "e" / ".claude" / "settings.json").read_text())["permissions"]
    assert any(p.endswith("page check:*)") for p in may["allow"]) and any(p.endswith("page push:*)") for p in may["ask"])
    assert any(p.endswith("resolve:*)") for p in may["ask"]), "an agent has its person's login: closing is asked"
