"""Private Slack Work Object panes. Only confirmed charts survive a restart."""

import asyncio
import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from collections import deque
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path

from aiohttp import web, WSMsgType

from . import view_history
from .mediation import Mediator
from .slack_ingress import InvalidIngress, identifier
from .slack_interaction import SlackInteraction
from .slack_terminal_handoff import _encoded, _origin, _PresentExecutor
from .terminal_grants import PaneGrants
from .terminal_web import terminal_headers
from .view_report import valid_report
from .trusted_secret import read_private_bytes


@dataclass(frozen=True)
class Snapshot:
    scope: tuple
    key: str
    entity: dict
    report: dict
    render_key: str | None = None


def _digest(token):
    return hashlib.sha256(token.encode()).digest()


@dataclass
class Preview:
    """Slack can request several preview URLs and display any one of them."""
    session: str = field(default_factory=lambda: secrets.token_urlsafe(24))
    ready: asyncio.Event = field(default_factory=asyncio.Event)
    socket: object = None
    until: float = float("inf")


@dataclass
class Live:
    snapshot: Snapshot
    messages: dict = field(default_factory=dict)
    revision: int = 0
    request_order: int = 0
    previews: dict = field(default_factory=dict)
    admission: asyncio.Lock = field(default_factory=asyncio.Lock)
    seen: deque = field(default_factory=lambda: deque(maxlen=64))
    updates: int = 0
    labels: dict = field(default_factory=dict)

    def progress(self):
        data = {"updating": bool(self.updates or self.labels)}
        if self.labels and (label := next(reversed(self.labels.values()))):
            data["label"] = label
        return data

    def payload(self):
        data = {"revision": self.revision, "report": self.snapshot.report}
        if self.updates or self.labels:
            data.update(self.progress())
        return data

    async def push(self, data):
        async def send(ws):
            try:
                await asyncio.wait_for(ws.send_json(data), 2)
            except (ConnectionError, TimeoutError, RuntimeError):
                await ws.close()
        await asyncio.gather(*(send(p.socket) for p in self.previews.values() if p.socket is not None))


class SlackViews:
    """One live board per verified owner and private DM. No data on the public card."""

    def __init__(
        self,
        audit,
        identity,
        loader,
        checkbox,
        *,
        origin,
        bot_token,
        audit_key,
        assets,
        receipts=None,
        fixture_api=None,
        preview_file=None,
        previous_origins=(),
    ):
        self.origin = _origin(origin)
        self.preview_file = preview_file
        self.card_origins = {self.origin, *(_origin(value) for value in previous_origins)}
        self.headers = terminal_headers(self.origin)
        self.headers["Content-Security-Policy"] += "; frame-src 'self'"
        if (
            identity.audit is not audit
            or loader.audit is not audit
            or getattr(checkbox, "audit", audit) is not audit
            or len(audit_key) != 32
            or not re.fullmatch(r"xoxb-[A-Za-z0-9-]+", bot_token)
        ):
            raise ValueError("Trusted View dependencies required")
        if fixture_api and not re.fullmatch(r"http://127\.0\.0\.1:\d+/api/", fixture_api):
            raise ValueError("Loopback fixture required")
        self.api = fixture_api or "https://slack.com/api/"
        self.audit, self.identity, self.loader, self.checkbox = audit, identity, loader, checkbox
        self.token, self.key = bot_token, audit_key
        self.grants = PaneGrants(audit, lifetime=None, capacity=1024)
        self.receipts = receipts
        self.boards = asyncio.Lock()
        self.live = {}
        self.board_secret = secrets.token_bytes(32)
        self.tasks = set()
        self.drawings = set()
        self.assets = {
            name: (Path(assets) / name).read_bytes() for name in ("index.html", "pane.css", "pane.js")
        }

        for name in ("terrain.js", "stage.html"):
            path = Path(assets) / name
            if path.is_file():
                self.assets[name] = path.read_bytes()

    def preview_origin(self):
        if self.preview_file is None:
            return self.origin
        state = json.loads(read_private_bytes(self.preview_file, limit=512))
        origin = state["origin"]
        if not (re.fullmatch(r"https://[a-z0-9-]{1,63}\.trycloudflare\.com", origin)
                and 0 <= time.time() - state["checked"] < 90):
            raise ValueError("No recent verified View tunnel")
        return origin

    def routes(self, app):
        app.router.add_get("/view/{key}", self.page)
        app.router.add_get("/view-assets/{name}", self.asset)
        app.router.add_get("/view-stream/{key}", self.stream)
        app.on_shutdown.append(self.close)

    async def from_render(self, log, key):
        report = log.results[key].get("report")
        if valid_report(report):
            async with self.boards:
                await self._restore(log.scope)
                return self.prepare(log.scope, report, render_key=key)

    def prepare(self, scope, report, *, key=None, render_key=None):
        team, user, principal, channel, thread = scope
        if (
            team != self.identity.team_id
            or not re.fullmatch(r"D[A-Z0-9]+", channel)
            or not thread
            or not valid_report(report)
        ):
            raise ValueError("Invalid private snapshot")
        key = key or next(
            (
                key
                for key, row in self.live.items()
                if row.snapshot.scope[:-1] == scope[:-1]
            ),
            None,
        )
        # Use the same key for concurrent first posts, then keep the published key.
        key = key or hmac.digest(self.board_secret, _encoded(scope[:-1]), "sha256").hex()[:32]
        entity = {
            "entity_type": "slack#/entities/file",
            "url": self.origin + "/view/" + key,
            "external_ref": {"id": key, "type": "maple-view"},
            "entity_payload": {
                "attributes": {
                    "title": {"text": "Open interactive board"},
                    "product_name": "Maple View",
                    "full_size_preview": {
                        "is_supported": True,
                        "mime_type": "application/vnd.slack-embed",
                    },
                },
                "fields": {},
            },
        }
        return Snapshot(scope, key, entity, report, render_key)

    async def _restore(self, scope):
        # Only called under the board lock, for an authenticated user and thread.
        for row in self.live.values():
            if row.snapshot.scope[:-1] == scope[:-1]:
                return row
        if self.receipts is None:
            return
        saved = await view_history.latest(self.receipts, scope)
        if not saved:
            return
        key, report, messages, thread, revision, order = saved
        if not valid_report(report) or key in self.live:
            return
        snapshot = self.prepare((*scope[:-1], thread), report, key=key)
        await self._make_room()
        row = self.live[key] = Live(snapshot, revision=revision, request_order=order)
        row.messages.update(messages)
        return row

    async def _make_room(self):
        if len(self.live) >= 128:
            await self._drop(next(iter(self.live)))

    def drawing(self, scope, describe):
        """Follow the worker across turns without blocking it on the label."""
        done = asyncio.Event()

        async def follow():
            async with self.boards:
                row = await self._restore(scope)
            if row is None or done.is_set():
                return
            row.labels[done] = None
            try:
                await row.push(row.progress())
                try:
                    label = await describe()
                except Exception:
                    # Progress still works if the optional model is unavailable.
                    label = None
                if label and not done.is_set() and next(reversed(row.labels)) is done:
                    row.labels[done] = label
                    await row.push(row.progress())
                async with asyncio.timeout(600):
                    await done.wait()
            except TimeoutError:
                pass
            finally:
                row.labels.pop(done)
                await row.push(row.progress())

        task = asyncio.create_task(follow())
        self.drawings.add(task)
        task.add_done_callback(self.drawings.discard)

        def finish():
            done.set()
            if not task.done():
                task.cancel()
        return finish

    @asynccontextmanager
    async def updating(self, snapshot):
        """Show activity on the existing board without exposing unconfirmed data."""
        row = self.live.get(snapshot.key)
        if row is None or row.snapshot.scope[:-1] != snapshot.scope[:-1]:
            yield
            return
        row.updates += 1
        try:
            if row.updates == 1 and not row.labels:
                await row.push({"updating": True})
            yield
        finally:
            row.updates -= 1
            if not row.updates and not row.labels and self.live.get(snapshot.key) is row:
                await row.push({"updating": False})

    async def update(self, snapshot, log):
        """Review a private board change without posting to Slack."""
        intent = _encoded(dict(purpose="Update private Maple View board",
                               scope=log.scope, board=snapshot.key, view_report=snapshot.report))

        class Update:
            async def execute(_, material):
                applied = await self.publish(snapshot, None, log)
                return _encoded({"updated": bool(applied)})

        result = await Mediator(self.audit, self.loader, self.checkbox, Update()).handle(
            principal=log.scope[2], request=intent)
        return result.decision and json.loads(result.output)["updated"]

    async def publish(self, snapshot, ts, log=None):
        # Only a confirmed first card establishes access. Later revisions
        # use the original request order, never the worker completion time.
        async with self.boards:
            row = self.live.get(snapshot.key)
            order = log.request_order if log else 0
            if row is None:
                if ts is None:
                    return False
                await self._make_room()
                row = Live(snapshot)
            if row.snapshot.scope[:-1] != snapshot.scope[:-1] or ts in row.messages:
                return False
            stale = order < row.request_order
            if ts and row.messages and order == row.request_order:
                stale = tuple(map(int, ts.split("."))) <= max(
                    tuple(map(int, stamp.split("."))) for stamp in row.messages)
            if stale and not ts:
                return False
            if self.receipts is not None:
                if log.scope != snapshot.scope or snapshot.render_key is None:
                    raise ValueError("Missing board provenance")
                kind = "view_published" if ts else "view_revision"
                receipt = {"board": snapshot.key}
                if stale:
                    kind = "view_card"
                else:
                    receipt.update(render=snapshot.render_key, request_order=order, revision=row.revision + 1)
                if not await log.append(kind, ts or snapshot.render_key, receipt):
                    return False
            if ts:
                if len(row.messages) == 32:
                    del row.messages[next(iter(row.messages))]
                row.messages[ts] = snapshot.scope[-1]
                if stale:
                    return True  # Keep access without replacing the newer report.
            row.request_order = order
            row.snapshot = snapshot
            row.revision += 1
            self.live.pop(snapshot.key, None)
            self.live[snapshot.key] = row
        await row.push(row.payload())
        return True

    async def revoke(self, key):
        async with self.boards:
            if self.receipts is not None:
                await view_history.revoke(self.receipts, self.identity.team_id, key=key)
            self.board_secret = secrets.token_bytes(32)
            await self._drop(key)

    async def _drop(self, key):
        row = self.live.pop(key, None)
        if row:
            for digest in list(row.previews):
                await self._forget(row, digest)

    async def _forget(self, row, digest):
        pane = row.previews.pop(digest, None)
        if pane is not None:
            pane.ready.set()
            await self.grants.revoke_session(pane.session)
            if pane.socket is not None:
                await pane.socket.close(code=4003)

    async def revoke_owner(self, principal):
        async with self.boards:
            if self.receipts is not None:
                await view_history.revoke(self.receipts, self.identity.team_id, principal=principal)
            self.board_secret = secrets.token_bytes(32)
            for key, row in list(self.live.items()):
                if row.snapshot.scope[2] == principal:
                    await self._drop(key)

    async def close(self, app):
        running = self.tasks | self.drawings
        for task in running:
            task.cancel()
        await asyncio.gather(*running, return_exceptions=True)
        for key in list(self.live):
            await self._drop(key)

    async def offer(self, raw):
        if len(raw) > 1024 * 1024:
            return
        frame = json.loads(raw)
        if not isinstance(frame, dict) or frame.get("type") != "events_api":
            return
        event = frame.get("payload")
        if not isinstance(event, dict):
            return
        event = event.get("event")
        if not isinstance(event, dict) or event.get("type") != "entity_details_requested":
            return
        if len(self.tasks) >= 32:
            return
        task = asyncio.create_task(self._handle(frame))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def _handle(self, frame):
        try:
            async with asyncio.timeout(25):
                return await self.present(frame)
        except Exception as error:
            await self.audit.record("view_handoff_failed", _encoded({"type": type(error).__name__}))

    async def present(self, frame):
        # Frames only arrive from the authenticated Socket Mode listener after ACK.
        payload = frame["payload"]
        e = payload["event"]
        key = e["external_ref"]["id"]
        if (frame["type"] != "events_api" or e["type"] != "entity_details_requested"
                or payload["team_id"] != self.identity.team_id or not isinstance(key, str)
                or e["external_ref"] != {"id": key, "type": "maple-view"}
                or e["entity_url"] not in {host + "/view/" + key for host in self.card_origins}):
            return False
        team, user = payload["team_id"], e["user"]
        channel, thread = e["channel"], e["thread_ts"]
        if not all(isinstance(v, str) and v and "\0" not in v
                   for v in (user, channel, thread, e["message_ts"])):
            return False
        event_id = identifier(payload["event_id"])
        trigger = identifier(e["trigger_id"])
        interaction = SlackInteraction(
            identifier(frame["envelope_id"]), "view:" + event_id,
            team, user, "view_details", _encoded(frame),
        )
        try:
            principal = (await self.identity.resolve(interaction))[0]
        except InvalidIngress:
            return False
        scope = (team, user, principal, channel, thread)
        async with self.boards:
            row = await self._restore(scope)
            if row is None or key != row.snapshot.key or event_id in row.seen:
                return False
            if row.messages.get(e["message_ts"]) != thread:
                return False
            row.seen.append(event_id)
            snapshot = row.snapshot
        # Never derive the destination of a private grant from a Slack URL.
        preview_origin = self.preview_origin()
        pane = Preview()
        subject = dict(principal=principal, team_id=team, user_id=user, session_id=pane.session)
        # Slack alone receives this bearer URL. The public card has no grant.
        grant = secrets.token_urlsafe(32)
        private = json.loads(_encoded(snapshot.entity))
        private["entity_payload"]["attributes"]["full_size_preview"]["preview_url"] = (
            preview_origin + "/view/" + key + "#" + grant
        )

        async def reviewed(method, body, description):
            endpoint = self.api + method
            raw = _encoded(body)
            intent = _encoded(
                dict(
                    method="POST",
                    destination=endpoint,
                    event_id=interaction.event_id,
                    team_id=team,
                    user_id=user,
                    channel=channel,
                    thread_ts=thread,
                    metadata=snapshot.entity,
                    purpose=description,
                    body_sha256=hashlib.sha256(raw).hexdigest(),
                )
            )
            executor = _PresentExecutor(
                self.audit,
                key=self.key,
                token=self.token,
                endpoint=endpoint,
                intent=intent,
                body=raw,
                grants=self.grants,
                grant=None,
                subject=subject,
                native_session_id=None,
                session_resolver=None,
            )
            result = await Mediator(self.audit, self.loader, self.checkbox, executor).handle(
                principal=principal, request=intent
            )
            return result.decision is True

        digest = _digest(grant)
        row.previews[digest] = pane
        confirmed = False
        try:
            if not await reviewed(
                "entity.presentDetails",
                dict(trigger_id=trigger, metadata=private),
                "Open the verified user's chart once in the private Slack pane",
            ):
                return False
            if self.live.get(key) is not row:
                return False
            await self.grants.issue(**subject, token=grant)
            if self.live.get(key) is not row:
                await self.grants.revoke(grant)
                return False
            # Keep a bounded overlap. Never displace a working pane for a failed preview.
            async with row.admission:
                active = [d for d, p in row.previews.items() if p.ready.is_set()]
                if len(active) >= 4:
                    # Keep the newest four, including URLs Slack has yet to display.
                    await self._forget(row, active[0])
                if self.live.get(key) is not row or row.previews.get(digest) is not pane:
                    return False
                confirmed = True
                pane.until = time.monotonic() + 15
                pane.ready.set()
            return True
        finally:
            if not confirmed:
                await self._forget(row, digest)

    def _page_headers(self):
        if not self.preview_file:
            return self.headers
        headers = terminal_headers(self.preview_origin())
        headers["Content-Security-Policy"] += "; frame-src 'self'"
        return headers

    async def page(self, request):
        return web.Response(
            body=self.assets["index.html"], headers=self._page_headers(), content_type="text/html"
        )

    async def asset(self, request):
        name = request.match_info["name"]
        if name not in self.assets or name == "index.html":
            raise web.HTTPNotFound()
        if name == "stage.html":
            # Hash the trusted bootstrap alone. The drawing is delivered separately
            # after authentication, to a sandbox without cookies or network access.
            body = self.assets[name].replace(b"\r\n", b"\n")
            script = body.split(b"<script>", 1)[1].split(b"</script>", 1)[0]
            digest = base64.b64encode(hashlib.sha256(script).digest()).decode("ascii")
            policy = ("default-src 'none'; sandbox allow-scripts; base-uri 'none'; "
                      "form-action 'none'; style-src 'unsafe-inline'; worker-src blob:; "
                      f"script-src 'sha256-{digest}'; connect-src 'none'")
            return web.Response(body=body, content_type="text/html",
                                headers=self.headers | {"Content-Security-Policy": policy})
        return web.Response(
            body=self.assets[name],
            headers=self.headers,
            content_type="text/javascript" if name.endswith(".js") else "text/css",
        )

    async def stream(self, request):
        # Slack's sandboxed iframe has an opaque origin. Origin is not the authorization.
        if request.headers.get("Origin") != "null":
            raise web.HTTPForbidden()
        key = request.match_info["key"]
        ws = web.WebSocketResponse(max_msg_size=256, heartbeat=20, compress=False)
        await ws.prepare(request)
        row = self.live.get(key)
        pane = None
        try:
            msg = await asyncio.wait_for(ws.receive(), 5)
            if msg.type != WSMsgType.TEXT or not row:
                raise ValueError
            digest = _digest(msg.data)
            pane = row.previews.get(digest)
            if pane is None:
                raise ValueError
            # Wait for the exact response Slack displayed, even on overlapping opens.
            await asyncio.wait_for(pane.ready.wait(), 25)
            if pane.until < time.monotonic():
                await self._forget(row, digest)
                raise ValueError
            subject = await self.grants.consume(msg.data, session_id=pane.session)
            if ((subject.team_id, subject.user_id, subject.principal) != row.snapshot.scope[:3]
                    or self.live.get(key) is not row or row.previews.get(digest) is not pane):
                raise ValueError
            # Rotate on every connection. This secret stays in this iframe's memory.
            resume = await self.grants.issue(**vars(subject))
            if self.live.get(key) is not row or row.previews.pop(digest, None) is not pane:
                await self.grants.revoke(resume)
                raise ValueError
            digest = _digest(resume)
            row.previews[digest] = pane
            old, pane.socket = pane.socket, ws
            pane.until = float("inf")
            if old is not None:
                await old.close(code=4003)
            if row.previews.get(digest) is not pane:
                raise ValueError
            await ws.send_json(dict(row.payload(), resume=resume))
            event = await ws.receive()
            if event.type == WSMsgType.TEXT or ws.close_code == 1000:
                await self._forget(row, digest)
        except (ValueError, TimeoutError, ConnectionError):
            pass
        finally:
            if pane and pane.socket is ws:
                pane.socket = None
                pane.until = time.monotonic() + 90
            await ws.close(code=4003)
        return ws
