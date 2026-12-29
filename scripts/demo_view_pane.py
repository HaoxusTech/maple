"""Local-only browser fixture. No live Slack credentials, workspace or account."""

import asyncio
from decimal import Decimal, ROUND_HALF_UP
import json
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile

from aiohttp import web
from test_slack_views import Fixture, OWNER

sys.path.insert(0, str(Path("plugins/maple-view/modules/maple-view/skills/maple-view").resolve()))
from render import chart


def example(period):
    # Recorded Yahoo Finance closes for Nov 25, Dec 23 and Dec 24, 2026.
    # Fixed example quantities. Round each day's position before subtraction.
    stocks = [
        ("Costco", "3.5", "1086.81", "1046.57", "1051.81"),
        ("Adobe", "4", "232.83", "205.06", "209.30"),
        ("IBM", "2", "243.47", "280.08", "284.53"),
    ]
    rows = []
    for name, qty, first, prior, last in stocks:

        def value(price):
            return (Decimal(qty) * Decimal(price)).quantize(Decimal(".01"), rounding=ROUND_HALF_UP)

        rows.append((name, value(last) - value(prior if period == 1 else first)))
    net = sum(x for _, x in rows)
    title = f"${abs(net)} {'gain' if net>0 else 'loss'} in " + (
        "one session" if period == 1 else "20 sessions"
    )
    source = (
        "Yahoo Finance · "
        + ("Dec 23" if period == 1 else "Nov 25")
        + " – Dec 24, 2026 · Sample holdings"
    )
    return chart(title, source, "USD", rows)["report"]


async def main():
    port = 4197
    origin = f"https://127.0.0.1:{port}"
    f = Fixture()
    assets = Path("plugins/maple-view/dist-pane")
    if not (assets / "terrain.js").is_file():
        raise RuntimeError("Build Maple View with npm run build:pane before checking layers")
    await f.start(origin, assets=assets)
    # Only this local test allows its own page to stand in for Slack's iframe parent.
    f.panes.headers["Content-Security-Policy"] = f.panes.headers["Content-Security-Policy"].replace(
        "frame-ancestors ", "frame-ancestors " + origin + " "
    )
    app = web.Application()
    f.panes.routes(app)

    network_attempts = 0

    async def probe(request):
        nonlocal network_attempts
        network_attempts += 1
        return web.Response(text="unreachable")

    app.router.add_get("/isolation-check", probe)

    async def parent(request):
        return web.Response(
            content_type="text/html",
            text='<style>body{margin:0}iframe{width:100%;height:100%;border:0}</style><iframe sandbox="allow-scripts"></iframe>',
        )

    app.router.add_get("/fixture", parent)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    with tempfile.TemporaryDirectory() as temp:
        key, cert = Path(temp) / "key", Path(temp) / "cert"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-keyout",
                str(key),
                "-out",
                str(cert),
                "-subj",
                "/CN=127.0.0.1",
            ],
            check=True,
            stderr=subprocess.DEVNULL,
        )
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
    await web.TCPSite(
        runner, "0.0.0.0" if Path("/.dockerenv").exists() else "127.0.0.1", port, ssl_context=ctx
    ).start()
    try:
        await f.publish(example(1))
        print(json.dumps({"ready": origin + "/fixture"}), flush=True)
        while command := await asyncio.to_thread(sys.stdin.readline):
            result = {}
            if command.startswith("{"):
                value = json.loads(command)
                if "label" in value:
                    row = next(iter(f.panes.live.values()))
                    finish = f.panes.drawing(row.snapshot.scope, lambda: asyncio.sleep(0, value["label"]))
                else:
                    await f.publish(value["report"])
            if command.strip() == "finished":
                finish()
            if command.strip() == "open":
                result = dict(url=await f.grant())
            if command.strip() in ("allocation", "withdrawal"):
                cash = 4720 if command.strip() == "allocation" else 3720
                # December 24 closes times fixed quantities, plus available cash.
                rows = [("QQQ", 32680.32), ("BND", 12736.80), ("Costco", 12621.72),
                        ("IBM", 12519.32), ("Adobe", 7325.50), ("Cash", cash)]
                report = chart("Brokerage account", "Supplied figures", "USD", rows)["report"]
                await f.publish(dict(report, type="donut"))
            if command.strip() == "warnings":
                await f.publish(dict(example(20), source=(
                    "Fixed-unit estimate · Synthetic replay · Syrup · Dec 24, 2026"
                )))
            if command.strip() == "attempts":
                result = dict(count=network_attempts)
            if command.strip() in ("stuck", "later", "isolation"):
                programs = {
                    "stuck": 'postMessage("ready"); while(true) {}',
                    "later": 'setTimeout(() => {while(true) {}}, 10);',
                    "isolation": 'ctx.fillRect(0,0,width,height);',
                }
                await f.publish(dict(type="canvas", title=command.strip(), source="Fixture",
                                     summary="Summary stays visible.", program=programs[command.strip()]))
            if command.strip() == "drawing":
                # Component fixture only. No model or Slack result is implied.
                await f.publish(dict(type="canvas", title="The two paths meet", source="Example",
                    summary="Both routes lead to the same stop.", data={"labels": ["Park", "Lake", "Hub"]},
                    program="""
                    if (typeof Worker !== 'undefined') throw Error();
                    const x = width / 2, y = height - 64;
                    ctx.font = 'bold 17px system-ui';
                    ctx.textAlign = 'center';
                    for (const [i, label] of data.labels.entries()) {
                      const color = ['#55e9cf','#ae9aff','#fff'][i];
                      const a = [x/2, x*1.5, x][i], b = i===2 ? y : 72;
                      ctx.strokeStyle = ctx.fillStyle = color;
                      ctx.lineWidth = 6;
                      if (i < 2) {
                        ctx.beginPath(); ctx.moveTo(a,b);
                        ctx.bezierCurveTo(a,y*.8,x,y*.4,x,y); ctx.stroke();
                      }
                      ctx.fillText(label,a,i===2 ? b+36 : b-24);
                      ctx.beginPath(); ctx.arc(a,b,10,0,2*Math.PI); ctx.fill();
                    }
                    """))
            if command.strip() == "update":
                await f.publish(example(20))
            if command.strip() == "revoke":
                await f.panes.revoke_owner(OWNER)
            print(json.dumps(result), flush=True)
    finally:
        await runner.cleanup()
        await f.api.close()


if __name__ == "__main__":
    asyncio.run(main())
