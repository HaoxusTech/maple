"""Transport checks only. The portrait journey runs through the real Maple DM."""
import asyncio
import base64
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import uuid

from maple.codex_images import CodexImages, inputs
from maple.image_action import IMAGE_TOOL


class CodexImageTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        (self.home / "auth.json").touch(mode=0o600)
        self.provider = CodexImages(self.home)
        self.request = dict(model="configured", tools=[IMAGE_TOOL],
                            input=[dict(role="user", content=[dict(type="input_text", text="a landscape")])])
        self.thread = str(uuid.uuid4())
        self.target = self.home / "generated_images" / self.thread
        self.target.mkdir(parents=True)
        self.other = self.target.parent / str(uuid.uuid4())
        self.other.mkdir()
        (self.other / "other.png").write_bytes(b"another user's file")

    def process(self, *, finished=True):
        from unittest.mock import AsyncMock, Mock
        stream = asyncio.StreamReader()
        stream.feed_data(json.dumps({"type":"thread.started", "thread_id":self.thread}).encode() + b"\n")
        stream.feed_data(b'{"type":"item.completed","item":{"text":"Done! /tmp/other.png"}}\n')
        if finished:
            stream.feed_data(b'{"type":"turn.completed"}\n')
        stream.feed_eof()
        return Mock(stdout=stream, wait=AsyncMock(return_value=0), returncode=0)

    async def test_only_current_completed_artifact_is_eligible(self):
        (self.target / "created.png").write_bytes(b"current")
        with patch("asyncio.create_subprocess_exec", return_value=self.process()) as launch:
            data = await self.provider.generate("--fake-arg", None)
        self.assertEqual(data, b"current")
        self.assertNotIn("--fake-arg", launch.call_args.args)
        self.assertFalse(Path(launch.call_args.kwargs["cwd"]).exists())
        self.assertFalse(self.target.exists())
        self.assertTrue((self.other / "other.png").exists())

    async def test_prose_only_does_not_count(self):
        with patch("asyncio.create_subprocess_exec", return_value=self.process()):
            self.assertEqual((await self.provider.respond(self.request)).status, 502)

    async def test_partial_generation_is_discarded(self):
        (self.target / "partial.png").write_bytes(b"unfinished")
        with patch("asyncio.create_subprocess_exec", return_value=self.process(finished=False)):
            self.assertEqual((await self.provider.respond(self.request)).status, 502)
        self.assertFalse(self.target.exists())

    async def test_no_urls_or_user_controlled_paths(self):
        content = self.request["input"][0]["content"]
        for ref in ("file:///secret", "https://example.org/photo.jpg", "/tmp/photo.png"):
            content[1:] = [dict(type="input_image", image_url=ref)]
            self.assertEqual((await self.provider.respond(self.request)).status, 400)
        content[1:] = [dict(type="input_image", image_url="data:image/jpeg;base64," +
                            base64.b64encode(b"data").decode())]
        self.assertEqual(inputs(self.request), ("a landscape", b"data"))
