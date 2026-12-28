"""Local effect checks only. Use the disposable networkless container and simulated approvals."""

import asyncio
import csv
from copy import deepcopy
import json
import sys
from pathlib import Path

from maple.approved_skills import verified_chat_profile
from maple.turn_socket import run_turn, serve
import os
from contextlib import suppress
from maple.plugin_manifest import plugin_inventory, load_plugin_manifest
from maple.record_actions import Records
from test_maple_actions import Log, call

root = Path("/approved-skills")
catalog = Path("config/plugin-manifest.json")
sys.path.insert(0, str(root / "skills/material-moves/scripts"))
sys.path.insert(0, str(Path("plugins/maple-syrup/tests").resolve()))
from qualify_syrup_moves import fixture
from moves import HOME, projection, write_report, private_holdings, recheck_report
from move_calc import returns
from datetime import date
from decimal import Decimal


def check_result(case, result):
    if case == "20_failure":
        assert "error" in result and "report" not in result
        return
    text = result["text"]
    assert len(text) <= 1024 and "http" not in text
    rows = dict(result.get("report", {}).get("rows", []))
    expected = {
        "01": {"XNYS:DEMO": 70, "XTSE:CONTROL": 30},
        "02": {"XNYS:DEMO": 6.01},
        "03": {"Technology": 70, "Industrials": 30},
        "04": {"USD": 70, "CAD": 30},
        "06": {"Actual": 100, "Scenario": 93},
        "07": {"Actual": 100, "Scenario": 96.5},
        "08": {"XNYS:DEMO": 72, "XTSE:CONTROL": 28},
        "09": {},
        "11_105": {"XNYS:DEMO": 5},
        "11_95": {"XNYS:DEMO": -5},
        "11_94": {"XNYS:DEMO": -6},
        "12": {"XNYS:DEMO": 70, "XTSE:CONTROL": 30},
        "13": {"XNYS:DEMO": 70},
        "14": {"Technology": 0, "Industrials": 30, "Unclassified": 70},
        "14_estimate": {},
        "15": {"XNYS:DEMO": 6.01},
        "18": {},
        "20_retry": {"Technology": 70, "Industrials": 30},
    }
    if case in ("05", "16"):
        assert len(rows) == (9 if case == "05" else 7)
        assert rows["2023-01-09 · 12m"] == 1.1342
        assert rows["2024-02-12 · 6m"] == -5.7493
    else:
        assert rows == expected[case], (case, rows)
    for token in {
        "02": ["106.01", "closed"],
        "03": ["+10.00 pp"],
        "08": ["+2.00 pp"],
        "09": ["refresh"],
        "11_105": ["within"],
        "11_95": ["within"],
        "11_94": ["over"],
        "12": ["unavailable", "closed"],
        "13": ["1/2"],
        "14_estimate": ["estimate"],
        "15": ["Hourly", "unavailable"],
        "16": ["pending", "missing"],
        "18": ["shares"],
    }.get(case, []):
        assert token in text, (case, text)


async def run():
    if not Path("/.dockerenv").exists() or not any(
        line.split()[1:3] == ["/home/maple", "tmpfs"]
        for line in Path("/proc/mounts").read_text().splitlines()
    ):
        raise RuntimeError("Disposable home required")
    enabled, roles = verified_chat_profile(root, sys.argv[1], int(sys.argv[2]))
    assert set(enabled) == {"maple-view", "maple-syrup"} and len(roles) == 2
    actions = json.loads(Path("tests/fixtures/view_actions.json").read_text())
    questions = {
        row["Case"]: row["User message"]
        for row in csv.DictReader(
            Path("docs/agent/UJ-A-F_VIEW.csv").read_text(encoding="utf-8-sig").splitlines()
        )
    }
    records = Records(catalog, root, enabled)
    plugins = plugin_inventory(load_plugin_manifest(catalog), set(enabled), enabled)

    async def check(i, case=""):
        key = f"UJ-V-A.{i:02d}"
        args = actions[key]
        log = Log()

        # Replay a recorded tool decision. Capture say locally. No Slack token or remote delivery.
        async def model(source, inputs, tools):
            if inputs[-1].get("type") != "function_call_output":
                assert "view_render" in [tool["name"] for tool in tools]
                return [call(1, "view_render", **args)]
            result = json.loads(inputs[-1]["output"])
            check_result(f"{i:02d}" + case, result)
            print(json.dumps(dict(case=key + case, **result)), flush=True)
            return [call(2, "say", content=result.get("text", "No confirmed chart."))]

        socket = HOME / "test-chat.sock"
        uid = os.geteuid()
        server = asyncio.create_task(serve(socket, uid, os.getegid(), model, plugins, records))
        try:
            async with asyncio.timeout(30):
                while not socket.exists():
                    if server.done():
                        await server
                    await asyncio.sleep(0.01)
                await run_turn(
                    socket,
                    uid,
                    dict(source="event:" + key, history=[], text=questions[key]),
                    log,
                    log.effect,
                )
        finally:
            server.cancel()
            with suppress(asyncio.CancelledError):
                await server
            socket.unlink(missing_ok=True)
        assert len(log.effects) == 1 and log.effects[0][0] == "say"

    await check(18)
    d = fixture()[0]
    holdings = [
        dict(row, symbol=row["instrument_id"].split(":")[1]) for row in d["holdings"]["holdings"]
    ]

    async def save(rev):
        saved = await records.invoke("holdings_update", dict(revision=rev, holdings=holdings))
        return saved["document_result"]["revision"]

    rev = await save("none")
    d["holdings_revision"], d["holdings"] = private_holdings()
    assert d["holdings_revision"] == rev
    directory = HOME / "syrup" / "moves"

    def publish(data, seq):
        evidence = deepcopy(data)
        evidence["cutoff"] = f"2026-12-13T08:{seq:02}:00-05:00"
        row = projection(evidence, replay=False)
        row["synthetic"] = True
        path, _ = write_report(directory, row)
        assert not write_report(directory, row)[1]
        return row

    row = publish(d, 0)
    for i in range(1, 8):
        await check(i)
    assert private_holdings()[0] == rev
    adjusted = dict(row, position_values={"XNYS:DEMO": "140", "XTSE:CONTROL": "60"})
    _, status, _ = recheck_report(directory, next(directory.iterdir()).name, row, adjusted)
    assert status == "updated"
    corrected = await records.invoke("view_render", actions["UJ-V-A.06"])
    assert dict(corrected["report"]["rows"]) == {"Actual": 200, "Scenario": 186}
    updated = deepcopy(d)
    value = updated["valuation"]
    value["previous"] = deepcopy(value["current"])
    value["current"]["as_of"] = "2026-12-12T16:00:00-05:00"
    for item, n in zip(value["current"]["positions"], ["72", "28"]):
        item["value"] = n
    publish(updated, 1)
    await check(8)
    for n, price in enumerate(["105", "95", "94"], 2):
        changed = deepcopy(d)
        changed["observations"]["XNYS:DEMO"]["history"]["sessions"][-1]["split_adjusted_close"] = price
        publish(changed, n)
        await check(11, "_" + price)
    changed = deepcopy(d)
    changed["observations"]["XNYS:DEMO"]["history"]["sessions"].pop()
    publish(changed, 5)
    await check(12)
    changed = deepcopy(d)
    changed["valuation"]["current"]["positions"].pop()
    publish(changed, 6)
    await check(13)
    changed = deepcopy(d)
    changed["valuation"]["current"]["positions"][0].pop("sector")
    publish(changed, 7)
    await check(14)
    changed = deepcopy(row)
    changed["cutoff"] = "2026-12-13T13:08:00+00:00"
    from move_calc import estimated_weights, as_time

    changed["risk"] = estimated_weights(
        [dict(holdings[0], units="1", as_of="2026-12-09")],
        row["results"],
        as_time(changed["cutoff"]),
        date(2026, 12, 13),
    )
    changed.pop("position_values", None)
    write_report(directory, changed)
    await check(14, "_estimate")
    publish(d, 9)
    await check(15)
    changed = deepcopy(row)
    changed["cutoff"] = "2026-12-13T13:10:00+00:00"
    for i, event in enumerate(changed["results"][0]["comparisons"][:2]):
        day = date.fromisoformat(event["session"])
        horizon = date.fromisoformat(event["returns"][2]["session"])
        event["returns"][2] = returns(
            day, [day, horizon] if i == 0 else [day], {day: Decimal(event["event_close"])}
        )[2]
    write_report(directory, changed)
    await check(16)
    disabled = Records(catalog, root, {"maple-syrup"})
    assert "view_render" not in disabled and "holdings_list" in disabled
    only = Records(catalog, root, {"maple-view"})
    assert "holdings_list" not in only and "error" in await only.invoke(
        "view_render", dict(subject="allocation")
    )
    generic = await only.invoke(
        "view_render",
        dict(
            subject="custom",
            title="Choir attendance",
            unit="people",
            rows=[dict(label="Monday", value=18), dict(label="Tuesday", value=22)],
        ),
    )
    assert generic["report"]["rows"][1][1] == 22
    print(json.dumps(dict(case="UJ-V-A.17", **generic)))
    # Simulate a missing renderer after the installed profile was opened.
    script, spec, reading = records.entries["view_render"]
    records.entries["view_render"] = (Path("/missing-renderer"), spec, reading)
    await check(20, "_failure")
    records.entries["view_render"] = (script, spec, reading)
    await check(20, "_retry")
    holdings[0]["units"] = "4"
    assert await save(rev) != rev
    await check(9)
    try:
        write_report(directory, dict(row, cutoff="2026-12-13T14:00:00+00:00"))
    except ValueError:
        return
    raise AssertionError("Late report accepted")


if __name__ == "__main__":
    asyncio.run(run())
