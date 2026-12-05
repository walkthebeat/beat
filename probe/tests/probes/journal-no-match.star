"""journal(): a grep that matches nothing is no entries, not a failure (journalctl exits 1 then)."""

def main() -> None:
    emit("journal_none", "n", str(len(journal(grep = "no-such-text", limit = 5))), "journal")
