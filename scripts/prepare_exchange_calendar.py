"""Convert a supplied Syrup exchange-sessions/v1 document for the trusted feed mount."""

import argparse
from datetime import date, datetime
import json
from pathlib import Path
from zoneinfo import ZoneInfo


def convert(document, covered_from, source):
    if document["schema"] != "exchange-sessions/v1" or not source or not document["exchange"]:
        raise ValueError("An exchange-sessions/v1 snapshot and source are required")
    through = date.fromisoformat(document["covered_through"])
    zone = ZoneInfo(document["market_zone"])
    sessions = {}
    previous = None
    if through < covered_from:
        raise ValueError("Invalid coverage interval")
    for row in document["sessions"]:
        day = date.fromisoformat(row["session"])
        close = datetime.fromisoformat(row["close_at"])
        if (not close.tzinfo or close.astimezone(zone).date() != day
                or not covered_from <= day <= through or previous and day <= previous):
            raise ValueError("Expected ordered, dated closes within coverage")
        sessions[day.isoformat()] = close.isoformat()
        previous = day
    return {"maple-syrup": [dict(name=document["exchange"], title=document["exchange"] + " close",
                                 source=source, timezone=zone.key, covered_from=covered_from.isoformat(),
                                 covered_through=through.isoformat(), sessions=sessions)]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("--covered-from", type=date.fromisoformat, required=True)
    parser.add_argument("--source", required=True)
    args = parser.parse_args()
    print(json.dumps(convert(json.loads(args.snapshot.read_bytes()), args.covered_from, args.source)))
