"""Opt-in native image provider for a dedicated, signed-in InkBox Codex home."""
import asyncio
import base64
import json
import os
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import uuid

from aiohttp import web

from .image_action import IMAGE_TOOL
from .outbound_files import decoded_image, image_for_delivery
from .private_storage import private_directory


def inputs(request):
    if not isinstance(request.get("model"), str) or not request["model"]:
        raise ValueError("Missing image model")
    [message] = request["input"]
    prompt, *references = message["content"]
    if (request["tools"] != [IMAGE_TOOL] or message["role"] != "user"
            or prompt["type"] != "input_text" or not isinstance(prompt["text"], str)
            or not 0 < len(prompt["text"]) <= 12000):
        raise ValueError("Invalid image request")
    if not references:
        return prompt["text"], None
    [ref] = references
    header, encoded = ref["image_url"].split(",", 1)
    if ref["type"] != "input_image" or header not in ("data:image/jpeg;base64", "data:image/png;base64"):
        raise ValueError("Only an inline photo is accepted")
    return prompt["text"], base64.b64decode(encoded, validate=True)


class CodexImages:
    """One job at a time in the operator's isolated image provider."""
    def __init__(self, home):
        self.home = private_directory(home, require_absolute=True)
        if not (self.home / "auth.json").is_file():
            raise ValueError("Sign in with Codex in the dedicated image home first")
        self.lock = asyncio.Lock()

    async def generate(self, prompt, reference):
        with TemporaryDirectory() as folder:
            args = ["codex", "exec", "--ignore-user-config", "--skip-git-repo-check",
                    "--ephemeral", "--json", "--sandbox", "read-only", "-c", 'web_search="disabled"']
            for feature in ("shell_tool", "unified_exec", "view_image", "multi_agent", "plugins"):
                args.extend(["--disable", feature])
            if reference is not None:
                with await asyncio.to_thread(decoded_image, reference) as original:
                    photo = Path(folder) / ("reference." + original.format.lower())
                photo.write_bytes(reference)
                args.extend(["-i", str(photo)])
            process = await asyncio.create_subprocess_exec(
                *args, "-", cwd=folder, env={"PATH": os.environ["PATH"], "HOME": folder,
                                              "CODEX_HOME": str(self.home)},
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL)
            output = None
            completed = False
            try:
                process.stdin.write(("Use only the built-in image generator. Make one image. "
                                     "Use the attached photo if provided. No other tools.\n" + prompt).encode())
                process.stdin.close()
                async for line in process.stdout:
                    event = json.loads(line)
                    if event["type"] == "thread.started":
                        if output is not None:
                            raise ValueError("Unexpected second thread")
                        thread = str(uuid.UUID(event["thread_id"]))
                        output = self.home / "generated_images" / thread
                    elif event["type"] == "turn.completed":
                        completed = True
                    elif event["type"] in ("turn.failed", "error"):
                        raise ValueError("Image turn failed")
                if await process.wait() or not completed or output is None or output.is_symlink():
                    raise ValueError("No completed image turn")
                [image] = output.glob("*.png")
                if image.is_symlink() or not image.is_file() or image.stat().st_size > 16 << 20:
                    raise ValueError("Invalid image artifact")
                return await asyncio.to_thread(image.read_bytes)
            finally:
                if process.returncode is None:
                    try:
                        process.kill()
                    except ProcessLookupError:
                        pass
                    await process.wait()
                if output is not None and output.is_dir() and not output.is_symlink():
                    shutil.rmtree(output)

    async def respond(self, request):
        try:
            prompt, reference = inputs(request)
        except (ValueError, TypeError, AttributeError, KeyError):
            return web.json_response({"error": "Invalid image input"}, status=400)
        if self.lock.locked():
            return web.json_response({"error": "Image provider busy"}, status=429)
        try:
            async with self.lock, asyncio.timeout(125):
                raw = await self.generate(prompt, reference)
                image = await asyncio.to_thread(image_for_delivery, raw)
        except (ValueError, TypeError, KeyError, OSError):
            return web.json_response({"error": "No finished image"}, status=502)
        result = dict(type="image_generation_call", id="ig_" + uuid.uuid4().hex,
                      status="completed", result=base64.b64encode(image).decode())
        response = dict(id="resp_" + uuid.uuid4().hex, object="response",
                        model=request["model"], status="completed", output=[result])
        event = dict(type="response.completed", response=response, sequence_number=0)
        return web.Response(content_type="text/event-stream",
                            text="event: response.completed\ndata: " + json.dumps(event) + "\n\ndata: [DONE]\n\n")
