"""Qualify a real Codex TUI attachment, without credentials or network access."""

import argparse
import asyncio
import base64
import codecs
import json
from pathlib import Path
import tempfile

import pyte

from maple.tui import Terminal, codex_command
from scripts.qualification_codex_proxy import CodexProxy


async def qualify(binary):
    binary = Path(binary).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="maple-attach-", dir=Path.home()) as temporary:
        root = Path(temporary)
        home, work = root / "home", root / "work"
        home.mkdir(mode=0o700)
        work.mkdir()
        (home / "config.toml").write_text(
            'model_provider = "maple"\nmodel = "offline-test"\n'
            '[model_providers.maple]\nname = "Maple"\n'
            'base_url = "http://127.0.0.1:1/v1"\nwire_api = "responses"\n'
            'requires_openai_auth = false\n'
            f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n'
        )
        env = {"HOME": str(root), "CODEX_HOME": str(home),
               "PATH": f"{binary.parent}:/usr/bin:/bin", "LANG": "C.UTF-8"}
        upstream, observed = root / "native.sock", root / "observed.sock"
        server = Terminal([str(binary), "app-server", "--listen", f"unix://{upstream}"],
                          work, root / "server-state", environment=env, inherit_environment=False)
        proxy, tui = CodexProxy(upstream, observed), None
        try:
            async with asyncio.timeout(20):
                while not upstream.exists():
                    if server.status()["exit_code"] is not None:
                        raise RuntimeError("Codex app-server exited before opening its socket")
                    await asyncio.sleep(.05)
            await proxy.start()
            tui = Terminal(codex_command(binary, work, remote=f"unix://{observed}"),
                           work, root / "tui-state", environment=env, inherit_environment=False)
            try:
                method, response = await asyncio.wait_for(proxy.roots.get(), 30)
            except TimeoutError:
                chunk = tui.read(0, tui.generation)
                print("TUI startup output:", base64.b64decode(chunk["data"])[-4000:].decode("utf-8", "replace"))
                raise
            if method != "thread/start" or "error" in response:
                raise RuntimeError(f"TUI did not create its root conversation: {response}")
            result = response["result"]
            thread = result["thread"]
            if (not thread["id"] or Path(thread["cwd"]).resolve() != work
                    or result["approvalPolicy"] != "never"
                    or result["sandbox"] != {"type": "dangerFullAccess"}):
                raise RuntimeError("TUI conversation did not confirm the workspace and YOLO policy")
            screen = pyte.HistoryScreen(120, 40, history=2000)
            stream = pyte.Stream(screen)
            decoder = codecs.getincrementaldecoder("utf-8")("replace")
            generation, offset = tui.generation, 0

            async def wait_for(predicate):
                nonlocal offset
                async with asyncio.timeout(30):
                    while True:
                        chunk = await asyncio.to_thread(tui.read, offset, generation, wait=.2)
                        offset = chunk["next"]
                        stream.feed(decoder.decode(base64.b64decode(chunk["data"])))
                        text = "\n".join(screen.display)
                        if predicate(text):
                            return
                        if chunk["eof"]:
                            raise RuntimeError("Native TUI exited during attachment")

            await wait_for(lambda text: "›" in text)
            tui.send("/status")
            await wait_for(lambda text: thread["id"] in text and "Full Access" in text)
            observed = await proxy.call("thread/read", {"threadId": thread["id"]})
            if "error" in observed or observed["result"]["thread"]["id"] != thread["id"]:
                raise RuntimeError("Attached native connection did not read its displayed conversation")
            print("Real Codex TUI displays the observed conversation and Full Access in its status panel.")
            print("An internal read on the same connection returned that conversation.")
            print("No model request, user message, steering, Slack, resume, or gateway was exercised.")
        finally:
            if tui:
                await asyncio.to_thread(tui.close)
            await proxy.close()
            await asyncio.to_thread(server.close)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    asyncio.run(qualify(parser.parse_args().binary))
