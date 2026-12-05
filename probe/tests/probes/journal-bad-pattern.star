"""journal(): a pattern journalctl refuses is an error that says why."""

def main() -> None:
    for e in journal(grep = "[", limit = 5):
        emit("journal", e["ts"], e["message"], "journal")
