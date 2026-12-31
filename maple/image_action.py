"""InkBox image creation through the deployment's reviewed Responses route."""
import base64
import json

from .mediation import EffectNotApplied, EffectUncertain, ReviewUnavailable
from .model_limits import MAX_REQUEST_BYTES
from .response_frames import ResponseFrames
from .outbound_files import MAX_IMAGE, media_type
from .slack_file_reply import share_attachment


IMAGE_TOOL = {"type": "image_generation", "output_format": "jpeg", "output_compression": 82}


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
    return await share_attachment(service, request, principal, key, image)
