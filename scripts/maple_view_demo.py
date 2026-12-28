"""Run only in the disposable container documented in MAPLE_VIEW_LOCAL.md."""
import asyncio
import json
from decimal import Decimal
from pathlib import Path
import sys

from maple.plugin_manifest import load_plugin_manifest, plugin_inventory
from maple.record_actions import Records


def quantities(positions):
    return sorted((p["symbol"], Decimal(p["units"])) for p in positions)


async def demo():
    if not Path("/.dockerenv").exists() or not any(
        row.split()[1:3] == ["/home/maple", "tmpfs"]
        for row in Path("/proc/mounts").read_text().splitlines()
    ):
        raise RuntimeError("Run with an empty disposable home")
    catalog = Path("config/plugin-manifest.json")
    enabled = {"maple-syrup", "maple-view"}
    profile = plugin_inventory(load_plugin_manifest(catalog), enabled, enabled)
    if {p["id"] for p in profile if p["enabled"] and p["description"]} != enabled:
        raise RuntimeError("Missing report plugins")
    records = Records(catalog, "plugins/maple-syrup/modules/maple-syrup", {"maple-syrup"})
    initial = (await records.invoke("holdings_list", {}))["document_result"]
    if initial["revision"] is not None or initial["document"]["holdings"]:
        raise RuntimeError("Refusing to replace an existing portfolio")
    revision = "none"
    positions = [{"symbol": symbol, "units": units} for symbol, units in
                 [("ADBE", "4"), ("COST", "3.5"), ("IBM", "2")]]
    while True:
        result = await records.invoke("holdings_update", {
            "revision": revision, "holdings": positions})
        saved = (await records.invoke("holdings_list", {}))["document_result"]
        revision = saved["revision"]
        actual = saved["document"]["holdings"]
        if (not revision or result.get("document_result", {}).get("revision") != revision
                or quantities(actual) != quantities(positions)):
            raise RuntimeError("Unconfirmed update")
        positions = actual
        request = {"source": "yahoo", "sample": True, "positions": [
            {"symbol": ticker, "units": float(amount)} for ticker, amount in quantities(actual)
        ]}
        print(json.dumps(request, allow_nan=False), flush=True)
        value = sys.stdin.readline().strip()
        if not value:
            return
        next(p for p in positions if p["symbol"] == "COST")["units"] = value


if __name__ == "__main__":
    asyncio.run(demo())
