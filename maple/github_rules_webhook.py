"""Authenticate GitHub push notifications without accepting policy from them."""

import hashlib
import hmac
import json

from aiohttp import web

from .gh_pr_queries import _branch


def _push_ref(value):
    if not isinstance(value,str): return False
    for prefix in ('refs/heads/','refs/tags/'):
        if value.startswith(prefix):
            name=value[len(prefix):]
            # A full Git ref may have the literal name '@'.
            return name=='@' or _branch(name)
    return False


class RulesSignal:
    def __init__(self): self.generation = 0
    def wake(self): self.generation += 1


class RulesWebhook:
    def __init__(self, audit, signal, *, repository_id, branch, secret):
        if (not callable(getattr(audit, 'record', None)) or not isinstance(signal, RulesSignal)
                or type(repository_id) is not int or repository_id <= 0 or not isinstance(branch, str) or not branch
                or not isinstance(secret, bytes) or len(secret) < 32):
            raise ValueError('Trusted webhook configuration is required')
        self.audit, self.signal, self.repository_id, self.branch, self._secret = (
            audit, signal, repository_id, branch, secret)

    async def handle(self, request):
        signatures = request.headers.getall('X-Hub-Signature-256', [])
        events = request.headers.getall('X-GitHub-Event', [])
        raw = await request.read()
        await self.audit.record('github_rules_webhook_request', raw)
        expected = 'sha256=' + hmac.new(self._secret, raw, hashlib.sha256).hexdigest()
        valid = (len(signatures) == 1 and len(events) == 1 and signatures[0].isascii()
                 and hmac.compare_digest(signatures[0], expected))
        if not valid:
            await self.audit.record('github_rules_webhook_refused', b'{"reason":"authentication"}')
            return web.Response(status=403)
        try:
            value = json.loads(raw)
            if (not isinstance(value,dict) or type(value['repository']['id']) is not int
                    or value['repository']['id'] != self.repository_id):
                raise ValueError('Unrelated webhook')
            if events[0] != 'ping' and (events[0] != 'push' or not _push_ref(value['ref'])):
                raise ValueError('Unsupported webhook event')
        except (ValueError, TypeError, KeyError, UnicodeError):
            await self.audit.record('github_rules_webhook_refused', b'{"reason":"event"}')
            return web.Response(status=400)
        if events[0] == 'ping':
            await self.audit.record('github_rules_webhook_ignored', b'{"reason":"ping"}')
            return web.Response(status=204)
        if value['ref'] != 'refs/heads/' + self.branch:
            await self.audit.record('github_rules_webhook_ignored', b'{"reason":"branch"}')
            return web.Response(status=204)
        await self.audit.record('github_rules_webhook', raw)
        self.signal.wake()
        return web.Response(status=202)

    async def listen(self, *, host, port):
        app = web.Application(client_max_size=1024*1024)
        app.router.add_post('/github/rules', self.handle)
        runner = web.AppRunner(app, access_log=None, shutdown_timeout=2)
        await runner.setup()
        try:
            site = web.TCPSite(runner, host, port)
            await site.start()
            return runner, site
        except BaseException:
            await runner.cleanup()
            raise
