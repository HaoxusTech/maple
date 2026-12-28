"""InkBox image creation through the deployment's reviewed Responses route."""
import base64
import json
import uuid

from .mediation import EffectNotApplied, EffectUncertain, ReviewUnavailable
from .model_limits import MAX_REQUEST_BYTES
from .response_frames import ResponseFrames
from .slack_workspace_attachment import ATTACHMENT_REPLY

# The 1 MiB action frame includes base64 plus the review envelope. Its
# nested audit record must also fit after two more base64 encodings.
MAX_IMAGE = 512 * 1024
IMAGE_TOOL = {"type": "image_generation", "output_format": "jpeg", "output_compression": 82}


def media_type(data):
    if data.startswith(b"\xff\xd8\xff") and data.endswith(b"\xff\xd9"):
        return "jpeg"
    if data.startswith(b"\x89PNG\r\n\x1a\n") and data.endswith(b"IEND\xaeB\x60\x82"):
        return "png"
    raise ValueError("Expected JPEG or PNG")


async def render(model, alias, principal, source, prompt, reference):
    content = [{"type": "input_text", "text": prompt}]
    if reference:
        content.append({"type": "input_image", "image_url": reference})
    body = json.dumps(dict(model=alias, store=False, stream=True,
                           instructions="Create the requested picture with the image tool. Preserve the reference subject when editing.",
                           input=[dict(role="user", content=content)],
                           tools=[IMAGE_TOOL], tool_choice="required")).encode()
    if len(body) > MAX_REQUEST_BYTES:
        return {"error": "The reference is too large. Ask for a smaller copy."}
    response = bytearray()
    status = None

    async def collect(event):
        nonlocal status
        if event["type"] == "start":
            status = event["status"]
        elif event["type"] == "chunk":
            if len(response) + len(event["data"]) > 8 * 1024 * 1024:
                raise ValueError("Oversized image response")
            response.extend(event["data"])

    ok = await model.call(principal=principal, request=body, emit=collect,
                          verified_chat_event_id=source, image=True)
    if not ok or status != 200:
        return {"error": "Image request was declined. No image was sent.", "status": status}
    # A partial preview or even an item.done is not confirmation of a
    # completed response. HTTP chunks can split an event anywhere.
    parser = ResponseFrames()
    result = None
    for event in parser.feed(bytes(response)) + parser.finish():
        data = "\n".join(value for field, value in event.fields if field == "data")
        if not data or data.strip() == "[DONE]":
            continue
        frame = json.loads(data)
        result = (frame.get("response") if isinstance(frame, dict)
                  and frame.get("type") == "response.completed" else None)
    if not isinstance(result, dict) or result.get("status") != "completed":
        return {"error": "The image did not finish."}
    items = result.get("output")
    if not isinstance(items, list):
        return {"error": "No image was returned."}
    for item in items:
        if (isinstance(item, dict) and item.get("type") == "image_generation_call"
                and item.get("status") == "completed" and isinstance(item.get("result"), str)):
            data = base64.b64decode(item["result"], validate=True)
            if len(data) <= MAX_IMAGE:
                return ("image." + media_type(data), data)
    return {"error": "No finished image was returned. Do not claim delivery."}


async def share_image(service, request, principal, key, args, parts):
    """Only the image returned for this request can be attached to its thread."""
    reference = None
    try:
        if "reference_url" in args:
            result = await service.web_reader.chat(request.event_id, "fetch", args["reference_url"])
            if "body" not in result:
                return {"error": "Could not read the reference photo."}
            kind = media_type(base64.b64decode(result["body"], validate=True))
            reference = "data:image/" + kind + ";base64," + result["body"]
        elif "attachment" in args:
            index = args["attachment"] - 1
            if index >= len(parts) or parts[index].get("type") != "input_image":
                return {"error": "That attachment isn't an available image."}
            reference = parts[index]["image_url"]
        image = await render(service.image_model, service.image_alias, principal, request.event_id,
                             args["prompt"], reference)
    except (ValueError, OSError, TimeoutError, EffectUncertain, EffectNotApplied, ReviewUnavailable):
        return {"error": "Couldn't obtain a finished image. Nothing was sent to chat."}
    if isinstance(image, dict):
        return image
    job = str(uuid.uuid5(uuid.NAMESPACE_URL, request.event_id + ":" + key))
    try:
        result = await service.file_sender.post(
            request=request, principal=principal, job_id=job, chat=True, attachment=image,
            text=ATTACHMENT_REPLY, preview=ATTACHMENT_REPLY)
    except (EffectNotApplied, ReviewUnavailable):
        return {"error": "The image was created but could not be shared."}
    except (EffectUncertain, OSError, TimeoutError, ValueError):
        result = {}
    if result.get("delivered") and result.get("thread") == "confirmed":
        return {"delivered": True, "file": True, "ts": result["ts"], "text": ATTACHMENT_REPLY}
    return {"uncertain": True, "error": "Image delivery unconfirmed. Do not send it again."}
