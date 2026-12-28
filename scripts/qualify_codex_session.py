"""Exercise the reference-derived session against a local model fixture."""

import argparse
import asyncio
import hashlib
import json
from pathlib import Path
import tempfile
from aiohttp import web
from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.agent import ControlRefused
from maple.live import NativeSession
from maple.receipt_storage import followup_correlation
from maple.rules_snapshot import RulesSnapshot
from maple.session_preservation import latest_user_correlation
from maple.slack_delivery import SlackDelivery
from maple.slack_identity import SlackIdentity
from maple.slack_receipt_acknowledgement import SlackReceiptAcknowledgements
from maple.slack_reaction import SlackReaction
from maple.slack_receipts import SlackReceipts
from maple.slack_service import SlackService
from maple.worker_transport import WorkerClient, WorkerServer
from maple.worker_event_collector import WorkerEventCollector
from maple.worker_event_inbox import WorkerEventInbox
from maple.worker_events import WorkerEventClient, WorkerEventServer


def user_texts(request):
    return [part.get("text") for item in request["input"] if item.get("role") == "user"
            for part in item.get("content", []) if part.get("type") == "input_text"]


def slack_frame(event_id, text, timestamp):
    return json.dumps({"type": "events_api", "envelope_id": "E" + event_id, "payload": {
        "team_id": "T1", "event_id": event_id, "event": {"type": "message", "channel_type": "im",
        "user": "U1", "channel": "D1", "ts": timestamp, "text": text}}}, ensure_ascii=False).encode()


async def qualify(binary, *, socket_mode_fixture=False, private_followup=False, native_sessions=None):
    if native_sessions is not None and not socket_mode_fixture:
        raise ValueError('Native session mapping requires the Socket Mode identity fixture')
    requests = asyncio.Queue()
    finish_first = asyncio.Event()
    hold_goal, goal_started, finish_goal = asyncio.Event(), asyncio.Event(), asyncio.Event()
    slack_outbound, slack_acks = asyncio.Queue(), asyncio.Queue()
    reactions = asyncio.Queue()

    async def fixture(request):
        await requests.put(await request.json())
        await finish_first.wait()
        if hold_goal.is_set():
            goal_started.set()
            await finish_goal.wait()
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

    async def identity_fixture(request):
        if request.headers.get('Authorization') != 'Bearer xoxb-fixture' or (await request.post()).get('user') != 'U1':
            raise web.HTTPUnauthorized()
        return web.json_response({'ok':True, 'user':{'id':'U1', 'team_id':'T1', 'is_email_confirmed':True,
                                                     'profile':{'email':'fixture@example.org'}}})
    app.router.add_post('/api/users.info', identity_fixture)

    async def reaction_fixture(request):
        if request.headers.get('Authorization') != 'Bearer xoxb-fixture':
            raise web.HTTPUnauthorized()
        await reactions.put(await request.json())
        return web.json_response({'ok':True})
    app.router.add_post('/api/reactions.add', reaction_fixture)

    async def socket_peer(request):
        socket = web.WebSocketResponse()
        await socket.prepare(request)
        try:
            while True:
                message = await slack_outbound.get()
                if message is None:
                    break
                await socket.send_str(message)
                await slack_acks.put(await socket.receive_json())
        finally:
            await socket.close()
        return socket

    app.router.add_get("/socket", socket_peer)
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
            env = {"HOME": str(root), "PATH": f"{binary.parent}:/usr/bin:/bin", "LANG": "C.UTF-8"}
            session = NativeSession(binary, work, root / "state", home, environment=env,
                                    persist_empty=native_sessions is not None)
            receipts = SlackReceipts(root / "receipts")
            journal = AuditJournal(root / "audit")
            socket_client = None
            coordinator_task = None
            worker_server = event_server = inbox = None
            acknowledgement_recorded = asyncio.Event()
            worker_results = asyncio.Queue()

            class SignallingAudit:
                async def record(self, kind, raw):
                    result = await journal.record(kind, raw)
                    if kind == "slack_ack_outcome":
                        acknowledgement_recorded.set()
                    elif kind == "worker_submission_result":
                        await worker_results.put(json.loads(raw)["event_id"])
                    return result

            audit = AuditLatch(SignallingAudit())

            async def retain(event_id, text, timestamp):
                frame = slack_frame(event_id, text, timestamp)
                if socket_client is None:
                    receipts.ingest(frame, team_id="T1", bot_id="B1")
                else:
                    acknowledgement_recorded.clear()
                    await slack_outbound.put(frame.decode("utf-8"))
                    acknowledgement = await asyncio.wait_for(slack_acks.get(), 10)
                    if acknowledgement != {"envelope_id": "E" + event_id}:
                        raise RuntimeError("Socket Mode fixture received an incorrect acknowledgement")
                    await asyncio.wait_for(acknowledgement_recorded.wait(), 10)
                    stored = receipts.db.execute("SELECT raw_frame FROM observations WHERE event_id = ? "
                                                 "ORDER BY sequence DESC LIMIT 1", ("event:" + event_id,)).fetchone()
                    observed = journal.db.execute("SELECT raw FROM observations WHERE kind = 'slack_frame' "
                                                  "ORDER BY sequence DESC LIMIT 1").fetchone()
                    if stored is None or observed is None or stored[0] != frame or observed[0] != frame:
                        raise RuntimeError("The Socket Mode fixture frame was not retained exactly")

            async def verify_fixture(request):
                if request.user_id != "U1":
                    raise ValueError("fixture sender did not match")
                return "fixture@example.org"

            try:
                if socket_mode_fixture:
                    from importlib.metadata import version
                    from slack_sdk.socket_mode.aiohttp import SocketModeClient
                    from slack_sdk.web.async_client import AsyncWebClient

                    if version("slack-sdk") != "3.45.0":
                        raise RuntimeError("Socket Mode qualification requires Slack SDK 3.45.0")

                    socket_client = SocketModeClient(app_token="fixture", web_client=AsyncWebClient(token="fixture"),
                                                     auto_reconnect_enabled=False)
                    socket_client.proxy = None
                    socket_client.wss_uri = f"http://127.0.0.1:{port}/socket"
                await session.start()
                if native_sessions is not None:
                    empty_thread = session.thread
                    await native_sessions.bind(email='fixture@example.org',team_id='T1',user_id='U1',
                                               thread_id=empty_thread)
                    await session.close()
                    # Use the database ID and native home, without Maple's
                    # local session record, to select the resumed thread.
                    (root/'state'/'session.json').unlink()
                    resume = await native_sessions.lookup(email='fixture@example.org',team_id='T1',user_id='U1')
                    session = NativeSession(binary,work,root/'state',home,environment=env,resume=resume,
                                            persist_empty=True)
                    await session.start()
                    if session.thread != empty_thread:
                        raise RuntimeError('The empty native session did not survive restart')
                    restored = await session.call('thread/read',{'threadId':empty_thread,'includeTurns':True})
                    if restored['thread']['turns'] or restored['thread']['section'] is not None:
                        raise RuntimeError('Empty-session persistence changed its history or section')
                    print('An empty PostgreSQL-bound native session resumed without adding a message.')
                worker_server = await WorkerServer(session).listen(root / 'worker.sock')
                if socket_client is not None:
                    event_server = await WorkerEventServer(session).listen(root / 'events.sock')
                    inbox = WorkerEventInbox(root / 'inbox', audit, principal='fixture@example.org')
                    collector = WorkerEventCollector(inbox, WorkerEventClient(root / 'events.sock', audit,
                        principal='fixture@example.org'), audit)
                    identity = SlackIdentity(audit,token='xoxb-fixture',team_id='T1',bot_id='B1',
                        principal='fixture@example.org',endpoint=f'http://127.0.0.1:{port}/api/users.info',
                        allow_loopback_fixture=True)
                    class Rules:
                        def __init__(self): self.audit=audit
                        async def load_current(self):
                            content=b'fixture policy'
                            return RulesSnapshot('a'*40,'b'*40,hashlib.sha256(content).hexdigest(),content)
                    class Checkbox:
                        async def review(self,material):
                            return b'{"decision":true,"explaination":"fixture","mutating":true}'
                    sender=SlackReaction(audit,Rules(),Checkbox(),team_id='T1',token='xoxb-fixture',
                        reply_endpoint=f'http://127.0.0.1:{port}/api/chat.postMessage',allow_loopback_fixture=True)
                    indicators=SlackReceiptAcknowledgements(receipts,identity,sender,audit)
                    service = SlackService(socket_client, receipts, audit, bot_token='xoxb-fixture',
                                           team_id='T1', bot_id='B1', principal='fixture@example.org',
                                           worker_socket=root / 'worker.sock',
                                           identity_endpoint=f'http://127.0.0.1:{port}/api/users.info',
                                           allow_loopback_fixture=True, event_collector=collector,
                                           acknowledgements=indicators,
                                           native_sessions=native_sessions)
                    coordinator = service.coordinator
                    coordinator_task = asyncio.create_task(service.run())
                    await asyncio.wait_for(coordinator.supervisor.connected.wait(), 10)
                else:
                    worker_client = WorkerClient(root / 'worker.sock', audit)
                    delivery = SlackDelivery(receipts, audit, verify_fixture, worker_client, team_id="T1", bot_id="B1",
                                             principal="fixture@example.org")
                original = "Original fixture input: Ω and newline\nsecond line"
                steer = "Steer fixture Ω during work"
                native_thread=session.thread
                await retain("one", original, "123.45")
                if socket_client is None:
                    await delivery.deliver_next()
                elif await asyncio.wait_for(worker_results.get(), 20) != "event:one":
                    raise RuntimeError("First fixture event was not delivered")
                if native_sessions is not None and await native_sessions.lookup(
                        email='fixture@example.org',team_id='T1',user_id='U1') != native_thread:
                    raise RuntimeError('PostgreSQL did not retain the actual native session ID')
                if not session.busy:
                    raise RuntimeError("Native turn did not start")
                first = await asyncio.wait_for(requests.get(), 20)
                if f'[Message ID: u-0001]\n[Maple routing instruction, not a user request: Prefix the answer with [Reply to: u-0001]; Maple removes the label.]\n{original}' not in user_texts(first):
                    raise RuntimeError("The first fixture model request lost its ID or altered the original message")
                await retain("two", steer, "123.46")
                if socket_client is None:
                    await delivery.deliver_next()
                elif await asyncio.wait_for(worker_results.get(), 20) != "event:two":
                    raise RuntimeError("Steering fixture event was not delivered")
                # The audit observes the worker result before receipt binding commits.
                async with asyncio.timeout(10):
                    while True:
                        bindings = receipts.db.execute("SELECT event_id,turn_id,correlation FROM turn_bindings ORDER BY sequence").fetchall()
                        if len(bindings)>=2: break
                        await asyncio.sleep(.01)
                if (len(bindings) != 2 or [row[0] for row in bindings] != ["event:one", "event:two"]
                        or not bindings[0][1] or bindings[0][1] != bindings[1][1]):
                    raise RuntimeError("Fixture input and steering were not bound to the same claimed turn")
                sources=receipts.bindings(bindings[0][1],principal='fixture@example.org')
                timestamps=[json.loads(row[3])['payload']['event']['ts'] for row in sources]
                if timestamps != ['123.45','123.46']:
                    raise RuntimeError("The two inputs did not come from distinct Slack threads")
                if session.thread != native_thread or not session.busy:
                    raise RuntimeError("Steering did not remain in the same active native session")
                if inbox is not None:
                    async with asyncio.timeout(10):
                        while True:
                            reaction=await reactions.get()
                            if reaction == {'channel':'D1','timestamp':'123.46','name':'eyes'}: break
                    if not session.busy or finish_first.is_set():
                        raise RuntimeError('Steering acknowledgement arrived after the active turn')
                internal='Internal follow-up: user message u-0001 needs an answer.'
                if private_followup:
                    result=await session.send(internal,followup_correlation('event:one'))
                    if result.get('turnId')!=bindings[0][1]:
                        raise RuntimeError('Internal follow-up left the active native turn')
                finish_first.set()
                # Native Codex can issue an unrelated title request or retry
                # before the continuation that incorporates the steering.
                # Do not mistake that intervening request for the continuation.
                async with asyncio.timeout(20):
                    while True:
                        following = await requests.get()
                        texts = user_texts(following)
                        if (f'[Message ID: u-0001]\n[Maple routing instruction, not a user request: Prefix the answer with [Reply to: u-0001]; Maple removes the label.]\n{original}' in texts
                                and f'[Message ID: u-0002]\n[Maple routing instruction, not a user request: Prefix the answer with [Reply to: u-0002]; Maple removes the label.]\n{steer}' in texts
                                and (not private_followup or internal in texts)):
                            break
                await session.wait_screen(lambda displayed: all(value in displayed for value in
                    ("Original fixture input: Ω and newline", "second line", steer)))
                if private_followup:
                    await session.wait_screen(lambda displayed: internal in displayed)
                    print('The internal follow-up reached the same native turn and appeared in its terminal.')
                async with asyncio.timeout(20):
                    while session.busy:
                        await asyncio.sleep(.05)
                latest=followup_correlation('event:one') if private_followup else bindings[1][2]
                async def check_latest_input(native):
                    page=await native.call('thread/turns/list',{'threadId':native.thread,'limit':8,
                        'sortDirection':'desc','itemsView':'full'})
                    if latest_user_correlation(page)!=latest:
                        raise RuntimeError('Latest native input correlation did not match the retained source')
                await check_latest_input(session)
                if inbox is not None:
                    async with asyncio.timeout(20):
                        while not any(entry['event']['type'] == 'turn/completed'
                                      and entry['event']['turn_id'] == bindings[0][1] for entry in inbox.pending()):
                            await asyncio.sleep(.05)
                previous = session.thread
                await session.close()
                resume = (await native_sessions.lookup(email='fixture@example.org',team_id='T1',user_id='U1')
                          if native_sessions is not None else None)
                session = NativeSession(binary, work, root / "state", home, environment=env,resume=resume,
                                        persist_empty=native_sessions is not None)
                resumed_calls=[]
                if native_sessions is not None:
                    original_call=session._call
                    async def traced(method,params):
                        resumed_calls.append(method)
                        return await original_call(method,params)
                    session._call=traced
                await session.start()
                if session.thread != previous or not session.yolo_confirmed():
                    raise RuntimeError("The native conversation or YOLO policy did not survive restart")
                await check_latest_input(session)
                print('The latest native input correlation survived steering and resume.')
                if 'thread/section/move' in resumed_calls:
                    raise RuntimeError('Resume attempted to change the native session section')
                try:
                    await session.clear()
                except ControlRefused as error:
                    if "Use the native terminal to clear" not in str(error): raise
                else:
                    raise RuntimeError("Unsafe remote clear was accepted")
                if session.thread != previous or not session.yolo_confirmed():
                    raise RuntimeError("Refused native clear changed the conversation or YOLO policy")
                preserved = await session.call("thread/read", {"threadId": previous})
                if preserved["thread"]["id"] != previous:
                    raise RuntimeError("Refused native clear did not preserve the earlier conversation record")
                try:
                    await session.preserve_inactive('a'*32,[],expected_session=previous,
                                                     expected_input_correlation=bindings[0][2])
                except ControlRefused:
                    pass
                else:
                    raise RuntimeError('A superseded native input was accepted for preservation')
                hold_goal.set()
                result=await session.preserve_inactive('a'*32,[],expected_session=previous,
                                                       expected_input_correlation=latest)
                if result!='Preservation is scheduled.':
                    raise RuntimeError('Current native input was not accepted for preservation')
                async with asyncio.timeout(20):
                    await goal_started.wait()
                await session.call('thread/goal/set',{'threadId':previous,'status':'complete'})
                finish_goal.set()
                async with asyncio.timeout(20):
                    while session.busy:
                        await asyncio.sleep(.05)
                page=await session.call('thread/turns/list',{'threadId':previous,'limit':8,
                    'sortDirection':'desc','itemsView':'full'})
                if (not page.get('data') or any(item.get('type')=='userMessage'
                        for item in page['data'][0].get('items',[])) or latest_user_correlation(page)!=latest):
                    raise RuntimeError('A goal-only native turn did not precede the retained user input')
                result=await session.preserve_inactive('a'*32,[],expected_session=previous,
                    expected_input_correlation=latest,retry_completed=True)
                if result!='Preservation is scheduled.':
                    raise RuntimeError('Retry after a goal-only native turn did not schedule')
                print('A real goal-only turn preceded the user input; the same-session retry scheduled.')
                print('Native preservation refused the superseded input and accepted the latest input.')
                print("The real Codex session received identified, unchanged input and steering, resumed with YOLO, and refused unguarded clear.")
                print("The retained fixture messages used the actual Unix worker transport.")
                print("Two distinct Slack threads were submitted immediately to the same active native turn and session.")
                if socket_client is not None:
                    print("The pinned Slack SDK received and acknowledged both loopback fixture frames.")
                    print("The steered message received a reviewed reaction before the real Codex turn finished.")
                    print("The composed Slack service verified both senders through its identity fixture.")
                    print("The supervised collector retained a completed native turn in the trusted inbox.")
                print("Retained simulated Slack DMs reached the TUI and local model fixture unchanged; no real model or Slack was used.")
            finally:
                finish_first.set()
                coordinator_stopped = False
                outcome = None
                if coordinator_task is not None:
                    await slack_outbound.put(None)
                    coordinator_task.cancel()
                    outcome = (await asyncio.gather(coordinator_task, return_exceptions=True))[0]
                    coordinator_stopped = not isinstance(outcome, asyncio.CancelledError)
                elif socket_client is not None:
                    await socket_client.close()
                if worker_server is not None:
                    worker_server.close()
                    await worker_server.wait_closed()
                if event_server is not None:
                    event_server.close()
                    await event_server.wait_closed()
                await session.close()
                if inbox is not None:
                    inbox.close()
                receipts.close()
                await journal.close()
                if coordinator_stopped:
                    raise RuntimeError("Fixture coordinator stopped unexpectedly") from outcome
    finally:
        await runner.cleanup()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("--socket-mode-fixture", action="store_true", help="exercise the pinned Slack SDK via loopback")
    parser.add_argument("--private-followup", action="store_true", help="verify an internal same-turn follow-up")
    args = parser.parse_args()
    asyncio.run(qualify(args.binary, socket_mode_fixture=args.socket_mode_fixture,private_followup=args.private_followup))
