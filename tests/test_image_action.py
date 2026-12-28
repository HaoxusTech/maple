import base64
import json
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock

from maple.action_session import conversation_actions
from maple.governed_model import _client_tools_only
from maple.image_action import IMAGE_TOOL, share_image


class ImageTests(unittest.IsolatedAsyncioTestCase):
    def test_only_the_trusted_image_route_accepts_this_tool(self):
        self.assertNotIn("image", conversation_actions())
        self.assertIn("image", conversation_actions(images=True))
        raw = json.dumps(dict(tools=[IMAGE_TOOL]))
        with self.assertRaises(ValueError):
            _client_tools_only(raw)
        _client_tools_only(raw, image=True)
        with self.assertRaises(ValueError):
            _client_tools_only(json.dumps(dict(tools=[IMAGE_TOOL, {"type":"web_search"}])), image=True)

    async def asyncSetUp(self):
        self.request = SimpleNamespace(event_id="event1")
        self.photo = b"\xff\xd8\xffsource\xff\xd9"
        self.picture = b"\xff\xd8\xff" + b"x"*160000 + b"\xff\xd9"
        self.result = {"status":"completed", "output":[dict(type="image_generation_call",
            status="completed", result=base64.b64encode(self.picture).decode())]}

        self.frame_type = "response.completed"
        self.truncated = False
        async def send(**kw):
            self.assertTrue(kw["image"])
            self.assertEqual(kw["verified_chat_event_id"], self.request.event_id)
            self.body = json.loads(kw["request"])
            _client_tools_only(kw["request"], image=True)
            await kw["emit"](dict(type="start",status=200))
            self.assertTrue(self.body["stream"])
            event = {"type":self.frame_type, "response":self.result}
            data = b"data: " + json.dumps(event).encode().replace(b", ", b",\r\ndata: ", 1)
            if not self.truncated:
                data += b"\r\n\r\ndata: [DONE]\n\n"
            for chunk in (data[:31], data[31:124], data[124:]):
                await kw["emit"](dict(type="chunk",data=chunk))
            return True

        self.service = SimpleNamespace(image_model=SimpleNamespace(call=AsyncMock(side_effect=send)),
            image_alias="configured-model", web_reader=SimpleNamespace(chat=AsyncMock(
                return_value={"body":base64.b64encode(self.photo).decode()})),
            file_sender=SimpleNamespace(post=AsyncMock(
                return_value=dict(delivered=True,thread="confirmed",ts="1.23"))))

    async def invoke(self, **args):
        return await share_image(self.service,self.request,"principal","k",dict(prompt="illustration",**args),())

    async def test_fetch_review_and_deliver_only_the_result(self):
        result = await self.invoke(reference_url="https://example.org/photo")
        self.assertTrue(result["delivered"])
        self.assertNotIn("example.org",json.dumps(self.body))
        self.assertIn(base64.b64encode(self.photo).decode(),json.dumps(self.body))
        post = self.service.file_sender.post.call_args.kwargs
        self.assertIs(post["request"],self.request)
        self.assertEqual(post["attachment"], ("image.jpeg",self.picture))
        self.assertNotIn("result",result)

    async def test_missing_reference_cannot_be_silently_dropped(self):
        self.service.web_reader.chat.return_value = {"error":"unavailable"}
        self.assertIn("error",await self.invoke(reference_url="https://example.org/missing"))
        self.assertIn("error",await self.invoke(attachment=1))
        self.service.image_model.call.assert_not_called()

    async def test_incomplete_or_invalid_output_is_not_uploaded(self):
        self.result["status"]="incomplete"
        self.assertIn("error",await self.invoke())
        self.result["status"]="completed"
        self.result["output"][0]["result"]="invalid!"
        self.assertIn("error",await self.invoke())
        self.service.file_sender.post.assert_not_called()

    async def test_only_complete_streams_can_upload(self):
        for kind in ("response.image_generation_call.partial_image", "response.output_item.done"):
            self.frame_type = kind
            self.assertIn("error",await self.invoke())
        self.frame_type = "response.completed"
        self.truncated = True
        self.assertIn("error",await self.invoke())
        self.service.file_sender.post.assert_not_called()

    async def test_unconfirmed_share_is_not_success(self):
        self.service.file_sender.post.return_value = dict(share_started=True)
        self.assertTrue((await self.invoke())["uncertain"])
        self.service.file_sender.post.assert_awaited_once()
