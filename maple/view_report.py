"""The read-only chart contract shared by the renderer host and Slack delivery."""

from datetime import date
import json


def dated(history, columns):
    if not isinstance(history, list) or not 3 <= len(history) <= 300:
        return False
    previous = ""
    for point in history:
        if not isinstance(point, list) or len(point) != columns:
            return False
        day, *values = point
        if not isinstance(day, str) or day <= previous:
            return False
        try:
            if date.fromisoformat(day).isoformat() != day:
                return False
        except ValueError:
            return False
        if not all(type(n) in (int, float) and abs(n) <= 1e12 for n in values):
            return False
        previous = day
    return True


def label(s):
    return isinstance(s, str) and 0 < len(s) <= 160 and s.isprintable()


def valid_row(row):
    return (isinstance(row, list) and len(row) == 2 and label(row[0])
            and type(row[1]) in (int, float) and abs(row[1]) <= 1e14)


def valid_report(data):
    if isinstance(data, dict) and data.get("type") == "canvas":
        return (data.keys() - {"data"} == {"type", "title", "source", "summary", "program"}
                and isinstance(data.get("data", {}), dict)
                and all(isinstance(data[k], str) and data[k].strip() for k in ("title", "source", "summary"))
                and isinstance(data["program"], str) and 0 < len(data["program"]) <= 12000
                and len(json.dumps(data)) <= 32768)
    required = {"title", "source", "unit", "type", "rows"}
    if not isinstance(data, dict) or not required <= data.keys():
        return False
    if not all(label(data[k]) for k in ("title", "unit", "source")):
        return False
    kind, rows = data["type"], data["rows"]
    extra = data.keys() - required
    if kind == "trend":
        if extra - {"reference"} or not dated(rows, 2):
            return False
        if "reference" in data and not valid_row(data["reference"]):
            return False
    else:
        if not isinstance(rows, list) or not 1 <= len(rows) <= 200 or not all(map(valid_row, rows)):
            return False
        if len({r[0] for r in rows}) != len(rows):
            return False
        if kind == "comparison":
            history = data.get("history")
            if (extra != {"history"} or data["unit"] != "%" or len(rows) != 2
                    or not dated(history, 3) or history[0][1:] != [0, 0]
                    or history[-1][1:] != [r[1] for r in rows]):
                return False
        elif extra or kind not in ("bar", "donut") or kind == "donut" and not composition(rows, data["unit"]):
            return False
    return len(json.dumps(data, separators=(",", ":"))) <= 32768


def composition(rows, unit):
    """Small complete amounts only. Signed changes and percentages remain bars."""
    return (2 <= len(rows) <= 6 and unit != "%" and all(value >= 0 for _, value in rows)
            and sum(value > 0 for _, value in rows) >= 2)


def presentation(result, args):
    """Select a presentation without changing reported figures or inline fallback."""
    report = result.get("report")
    if args.get("subject") == "canvas":
        if not valid_report(report) or report["type"] != "canvas":
            return {"error": "Illustration unavailable. Use a short text explanation."}
        return result
    if args.get("chart_type") == "trend":
        if not valid_report(report) or report["type"] != "trend":
            return {"error": "Trend unavailable. Use verified text only."}
        return result
    if "history" in args:
        if not valid_report(report) or report["type"] != "comparison":
            return {"error": "Comparison history unavailable. Use verified text only."}
        return result
    if not valid_report(report) or not composition(report["rows"], report["unit"]):
        return result
    if args.get("subject") == "custom" and args.get("chart_type") == "donut":
        return dict(result, report=dict(report, type="donut"))
    # Only the complete valuation has this title in the pinned provider renderer.
    if args.get("subject") == "allocation" and report["title"].startswith("Allocation · total "):
        return dict(result, report=dict(report, title="Allocation", type="donut"))
    return result


def pane_feedback(result):
    """Keep the full journal result intact and omit duplicate inline rows for the model."""
    report = result.get("report")
    if not valid_report(report):
        return result
    if result.get("board_updated"):
        return {"board_updated": True, "text": result["text"],
                "guidance": "The board already changed. Stay silent for a visual-only edit unless the person needs a reply."}
    if report["type"] in ("comparison", "trend", "canvas"):
        return dict(chart_delivery="slack_pane", text=result["text"])
    lines = result["text"].splitlines()
    rows = report["rows"]
    # Other renderer formats may mix explanatory notes with their data.
    if len(lines) > len(rows) and all(
        lines[i].startswith(label + "  ") for i, (label, _) in enumerate(rows, 1)
    ):
        lines = lines[len(rows) + 1:]
    return dict(result, chart_delivery="slack_pane", text="\n".join(lines))
