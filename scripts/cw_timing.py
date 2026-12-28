"""Read native session files locally. Print timing and compaction counts, never chat text."""

import argparse
import csv
from datetime import datetime
import json
from pathlib import Path
import sys


def turns(lines):
    start = None
    for line in lines:
        record = json.loads(line)
        payload = record.get("payload", {})
        kind = payload.get("type")
        if record["type"] == "event_msg" and kind == "task_started":
            if start:
                yield turn, start, None, None
            turn, start = payload["turn_id"], datetime.fromisoformat(record["timestamp"])
            compactions = 0
        elif start and record["type"] == "compacted":
            compactions += 1
        elif (start and record["type"] == "event_msg" and kind in ("task_complete", "turn_aborted")
              and payload.get("turn_id") == turn):
            end = datetime.fromisoformat(record["timestamp"])
            yield turn, start, (end - start).total_seconds(), compactions
            start = None
    if start:
        yield turn, start, None, None


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sessions", type=Path)
    args = parser.parse_args()
    writer = csv.writer(sys.stdout)
    writer.writerow(["session", "turn", "start", "active_seconds", "compactions"])
    for path in sorted(args.sessions.rglob("rollout-*.jsonl")):
        with path.open(encoding="utf8") as stream:
            for row in turns(stream):
                writer.writerow([path.stem, *row])
