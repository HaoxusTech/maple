"""Exercise Codex and a separate CheckBox against the local model via InkBox.

Rules and agent justification are synthetic, and audit is stored in a local
fixture journal. This is not approved production policy, complete audit,
deployed isolation or a live Slack journey.
"""

import argparse

from scripts import qualify_local_codex_roles as roles


INKBOX = r'''
import asyncio, hashlib, json, os, sys
from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditServer
from maple.checkbox_transport import CheckBoxClient
from maple.governed_model import GovernedModel
from maple.governor_gateway import GovernorGateway
from maple.model_relay import ModelRelay
from maple.rules_snapshot import RulesSnapshot
RULES=b'Approve the fixture model request only when its separate justification is fixture justification supplied by test.'
async def main():
    journal=AuditJournal('/trusted/audit'); audit=AuditLatch(journal)
    class Loader:
        def __init__(self): self.audit=audit
        async def load_current(self):
            return RulesSnapshot('a'*40,'b'*40,hashlib.sha256(RULES).hexdigest(),RULES)
    gateway=GovernorGateway(audit,model='local-qwen',peer_uid=10002,
        endpoint=f'http://127.0.0.1:{sys.argv[1]}/v1/chat/completions',token='sk-fixture-master',
        allow_loopback_fixture=True)
    gateway_server=await gateway.listen('/governor-gateway/model.sock')
    audit_server=await CheckBoxAuditServer(audit,peer_uid=10002).listen('/governor-gateway/audit.sock')
    checkbox=CheckBoxClient('/check-channel/check.sock',audit,peer_uid=10002)
    model=GovernedModel(audit,Loader(),checkbox,endpoint=f'http://127.0.0.1:{sys.argv[1]}/v1/responses',
                        token='sk-fixture-master',allow_loopback_fixture=True)
    server=await ModelRelay(model,audit,principal='fixture@example.org').listen('/relay/model.sock')
    assert os.getuid()==10001; os.chmod('/relay/model.sock',0o660)
    try:
        print(json.dumps({'ready':'inkbox'}),flush=True)
        assert (await asyncio.to_thread(sys.stdin.readline)).strip()=='finish'
        kinds=[row[0] for row in journal.db.execute('SELECT kind FROM observations ORDER BY sequence')]
        assert 'checkbox_transport_request' in kinds and 'checkbox_decision' in kinds
        assert 'gateway_model_request' in kinds and 'gateway_model_response' in kinds
        assert 'model_http_response_chunk' in kinds
        observed=[json.loads(row[0])['kind'] for row in journal.db.execute(
            "SELECT raw FROM observations WHERE kind='checkbox_observation'")]
        assert 'checkbox_server_request' in observed and 'governor_model_response' in observed
        assert 'checkbox_server_response' in observed
        decisions=[json.loads(row[0])['decision'] for row in journal.db.execute(
            "SELECT raw FROM observations WHERE kind='checkbox_decision'")]
        assert True in decisions
        print('InkBox audited the CheckBox request, its local model call and the worker model stream.',flush=True)
    finally:
        server.close(); await server.wait_closed()
        audit_server.close(); await audit_server.wait_closed()
        gateway_server.close(); await gateway_server.wait_closed(); await journal.close()
asyncio.run(main())
'''


CHECKBOX = r'''
import asyncio, hashlib, json, sys
from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditClient
from maple.checkbox_model import CheckBoxModel
from maple.checkbox_transport import CheckBoxServer
from maple.governor_gateway import GovernorGatewayClient
from maple.rules_snapshot import RulesSnapshot
RULES=b'Approve the fixture model request only when its separate justification is fixture justification supplied by test.'
async def main():
    audit=AuditLatch(CheckBoxAuditClient('/governor-gateway/audit.sock',peer_uid=10001))
    class Loader:
        def __init__(self): self.audit=audit
        async def load_current(self):
            return RulesSnapshot('a'*40,'b'*40,hashlib.sha256(RULES).hexdigest(),RULES)
    model=CheckBoxModel(GovernorGatewayClient('/governor-gateway/model.sock',peer_uid=10001),audit,model='local-qwen')
    server=await CheckBoxServer(model,Loader(),audit,peer_uid=10001).listen('/check-channel/check.sock')
    try:
        print(json.dumps({'ready':'checkbox'}),flush=True)
        assert (await asyncio.to_thread(sys.stdin.readline)).strip()=='finish'
        print('Separate CheckBox obtained and remotely audited a tool-free local model decision.',flush=True)
    finally:
        server.close(); await server.wait_closed()
asyncio.run(main())
'''


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image'); parser.add_argument('codex')
    parser.add_argument('--with-denial', action='store_true')
    args=parser.parse_args()
    roles.INKBOX=INKBOX
    if args.with_denial:
        roles.INKBOX=roles.INKBOX.replace('assert True in decisions','assert True in decisions and False in decisions')
        needle="    bridge,site=await ModelHTTP(ModelRelayClient('/relay/model.sock')).listen()"
        assert roles.SANDBOX.count(needle)==1
        roles.SANDBOX=roles.SANDBOX.replace(needle,
            "    denied=[event async for event in ModelRelayClient('/relay/model.sock').stream("
            "b'{\\\"model\\\":\\\"local-qwen\\\",\\\"input\\\":\\\"fixture\\\"}',b'unapproved reason')]\n"
            "    assert len(denied)==1 and denied[0].get('decision') is False\n"+needle,1)
    roles.qualify(args.image,args.codex,supports_reasoning=True,checkbox_code=CHECKBOX)


if __name__ == '__main__': main()
