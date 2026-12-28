"""Exercise real Codex input and steering against a disposable local model fixture."""

import argparse
import asyncio
import base64
import codecs
import json
from pathlib import Path
import tempfile
import uuid

from aiohttp import web
import pyte

from maple.tui import Terminal, codex_command
from scripts.qualification_codex_proxy import CodexProxy


def user_texts(request):
    return [part.get("text") for item in request["input"] if item.get("role") == "user"
            for part in item.get("content", []) if part.get("type") == "input_text"]


async def qualify(binary):
    requests = asyncio.Queue()
    finish_first = asyncio.Event()

    async def fixture(request):
        await requests.put(await request.json())
        await finish_first.wait()
        response = web.StreamResponse(headers={"Content-Type": "text/event-stream"})
        await response.prepare(request)
        event = {"type": "response.completed", "response": {"id": "fixture-response", "object": "response",
                 "status": "completed", "model": "offline-test", "output": [],
                 "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}}}
        await response.write(("data: " + json.dumps(event) + "\n\n").encode())
        await response.write_eof()
        return response

    app = web.Application()
    app.router.add_post("/v1/responses", fixture)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    binary = Path(binary).resolve(strict=True)
    try:
        with tempfile.TemporaryDirectory(prefix="maple-input-", dir=Path.home()) as temporary:
            root = Path(temporary)
            home, work = root / "home", root / "work"
            home.mkdir(mode=0o700)
            work.mkdir()
            (home / "config.toml").write_text(
                'model_provider = "maple"\nmodel = "offline-test"\n'
                '[model_providers.maple]\nname = "Maple"\n'
                f'base_url = "http://127.0.0.1:{port}/v1"\nwire_api = "responses"\n'
                'requires_openai_auth = false\n'
                f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n'
            )
            env = {"HOME": str(root), "CODEX_HOME": str(home),
                   "PATH": f"{binary.parent}:/usr/bin:/bin", "LANG": "C.UTF-8"}
            upstream, observed = root / "native.sock", root / "observed.sock"
            server = Terminal([str(binary), "app-server", "--listen", f"unix://{upstream}"],
                              work, root / "server", environment=env, inherit_environment=False)
            proxy, tui = CodexProxy(upstream, observed), None
            try:
                async with asyncio.timeout(20):
                    while not upstream.exists():
                        if server.status()["exit_code"] is not None:
                            raise RuntimeError("Codex app-server exited before opening its socket")
                        await asyncio.sleep(.05)
                await proxy.start()
                tui = Terminal(codex_command(binary, work, remote=f"unix://{observed}"),
                               work, root / "tui", environment=env, inherit_environment=False)
                _, opened = await asyncio.wait_for(proxy.roots.get(), 30)
                if "error" in opened:
                    raise RuntimeError("Native TUI could not open its conversation")
                thread = opened["result"]["thread"]["id"]
                original = "Original fixture input: Ω and newline\nsecond line"
                steer = "Steer fixture Ω during work"
                started = await proxy.call("turn/start", {"threadId": thread,
                    "clientUserMessageId": str(uuid.uuid4()), "input": [{"type": "text", "text": original}]})
                if "error" in started or started["result"]["turn"]["status"] != "inProgress":
                    raise RuntimeError("Native turn did not start")
                first = await asyncio.wait_for(requests.get(), 20)
                if original not in user_texts(first):
                    raise RuntimeError("The first fixture model request altered the original message")
                steered = await proxy.call("turn/steer", {"threadId": thread,
                    "expectedTurnId": started["result"]["turn"]["id"], "clientUserMessageId": str(uuid.uuid4()),
                    "input": [{"type": "text", "text": steer}]})
                if steered.get("result", {}).get("turnId") != started["result"]["turn"]["id"]:
                    raise RuntimeError("Native steering was not accepted by the active turn")
                finish_first.set()
                async with asyncio.timeout(20):
                    while True:
                        # Codex can issue other model calls before continuing the visible turn.
                        texts = user_texts(await requests.get())
                        if original in texts and steer in texts:
                            break
                screen = pyte.HistoryScreen(120, 40, history=2000)
                stream = pyte.Stream(screen)
                decoder = codecs.getincrementaldecoder("utf-8")("replace")
                offset = 0
                async with asyncio.timeout(20):
                    while True:
                        chunk = await asyncio.to_thread(tui.read, offset, tui.generation, wait=.2)
                        offset = chunk["next"]
                        stream.feed(decoder.decode(base64.b64decode(chunk["data"])))
                        displayed = "\n".join(screen.display)
                        if all(value in displayed for value in ("Original fixture input: Ω and newline", "second line", steer)):
                            break
                        if chunk["eof"]:
                            raise RuntimeError("Native TUI exited before displaying input and steering")
                print("The real Codex TUI displayed the original message and steering in the same conversation.")
                print("A local simulated model endpoint received both unchanged; no real model or Slack was used.")
            finally:
                finish_first.set()
                if tui:
                    await asyncio.to_thread(tui.close)
                await proxy.close()
                await asyncio.to_thread(server.close)
    finally:
        await runner.cleanup()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    asyncio.run(qualify(parser.parse_args().binary))
