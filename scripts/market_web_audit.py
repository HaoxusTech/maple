#!/usr/bin/env python3
"""Extract one market-demo stage's session-bound web events to a private file."""
import argparse
import asyncio
import base64
from collections import defaultdict
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re

from maple.worker_transport import _json
from scripts.qualification_audit import Configuration, connect, require_read_only

KINDS = ('web_read_request','web_read_session_binding','web_read_http_request','web_read_http_response',
         'web_read_http_complete','web_read_failure','web_read_connect_failure')


def decode_records(rows, *, uid, principal, thread):
    groups = defaultdict(list)
    for row in rows:
        envelope = _json(bytes(row['raw']))
        if (not isinstance(envelope,dict) or set(envelope) != {'id','uid','kind','raw_base64'}
                or not isinstance(envelope['id'],str) or not re.fullmatch(r'[0-9a-f]{32}',envelope['id'])
                or type(envelope['uid']) is not int or envelope['uid'] != uid or envelope['kind'] not in KINDS):
            continue
        body = _json(base64.b64decode(envelope['raw_base64'],validate=True))
        if not isinstance(body,dict) or not isinstance(body.get('call_id'),str):
            raise ValueError('Invalid web audit observation')
        groups[body['call_id']].append((row['sequence'],row['observed_ns'],envelope['kind'],body))
    result = []
    for call_id, events in groups.items():
        requests = [e for e in events if e[2] == 'web_read_request']
        bindings = [e for e in events if e[2] == 'web_read_session_binding']
        if len(requests) != 1 or len(bindings) != 1: continue
        request, binding = requests[0], bindings[0]
        if (request[3].get('principal') != principal or binding[3].get('principal') != principal
                or binding[3].get('native_thread') != thread or request[0] >= binding[0]): continue
        op = _json(base64.b64decode(request[3]['request_base64'],validate=True))
        if (not isinstance(op,dict) or set(op) != {'operation','value'}
                or op['operation'] not in ('search','fetch') or not isinstance(op['value'],str)):
            raise ValueError('Invalid scoped web request')
        def items(kind): return [e[3] for e in events if e[2] == kind]
        result.append({'sequence':request[0], 'observed_utc':datetime.fromtimestamp(
            request[1]/1_000_000_000,timezone.utc).isoformat(), 'call_id':call_id,
            'operation':op['operation'], 'value':op['value'],
            'http_requests':[{'url':v.get('url'),'hop':v.get('hop')} for v in items('web_read_http_request')],
            'http_responses':[{'status':v.get('status'),'hop':v.get('hop')} for v in items('web_read_http_response')],
            'complete':[{'status':v.get('status'),'bytes':v.get('bytes'),'sha256':v.get('body_sha256'),
                         'capture_policy':v.get('capture_policy')} for v in items('web_read_http_complete')],
            'failure':[{'type':v.get('type'),'bytes':v.get('bytes')} for v in items('web_read_failure')]})
    return sorted(result,key=lambda item:item['sequence'])


async def extract(transcript, stage, config):
    turns = transcript['turns']
    matches = [i for i,item in enumerate(turns) if item['id'] == stage and item['state'] == 'replied']
    if len(matches) != 1: raise ValueError('The stage has no confirmed audit boundary')
    index = matches[0]
    lower = transcript['scope']['watermark'] if index == 0 else turns[index-1]['audit_watermark']
    upper = turns[index]['audit_watermark']
    if type(lower) is not int or type(upper) is not int or not 0 <= lower < upper:
        raise ValueError('Invalid audit interval')
    state = await connect(config.state_dsn_file,fixture=config.allow_insecure_loopback_fixture)
    audit = None
    try:
        audit = await connect(config.audit_dsn_file,fixture=config.allow_insecure_loopback_fixture)
        await require_read_only(state,audit)
        mapping = await state.fetchrow(
            'SELECT email,thread_id FROM maple_session_ledger.native_user_sessions WHERE team_id=$1 AND user_id=$2',
            transcript['team'],transcript['user'])
        if (not mapping or mapping['email'] != transcript['scope']['principal']
                or mapping['thread_id'] != transcript['scope']['thread_id']):
            raise ValueError('The transcript does not match the verified native user session')
        scope = await state.fetchrow(
            'SELECT session_id FROM maple_session_ledger.audit_scopes WHERE principal=$1 AND native_thread=$2',
            mapping['email'],mapping['thread_id'])
        if not scope or scope['session_id'] != transcript['scope']['session_id']:
            raise ValueError('The transcript does not match the verified audit scope')
        rows = await audit.fetch("SELECT sequence,observed_ns,raw FROM maple_checkbox_audit.observations "
            "WHERE sequence>$1 AND sequence<=$2 AND kind='checkbox_observation' "
            "AND (convert_from(raw,'UTF8')::json)->>'kind'=ANY($3::text[]) "
            "ORDER BY sequence LIMIT 5001",lower,upper,list(KINDS))
        if len(rows) > 5000: raise ValueError('Web audit scan exceeds its bound')
        events = decode_records(rows,uid=config.inkbox_uid,principal=transcript['scope']['principal'],
                                thread=transcript['scope']['thread_id'])
        return {'stage':stage,'start_exclusive':lower,'end_inclusive':upper,
                'limitations':['HTTP success does not prove the model read or used the page.',
                               'Metadata-only web audit does not retain page bodies.',
                               'Other activity types are outside this web-only extraction.'],
                'events':events}
    finally:
        if audit is not None: await audit.close()
        await state.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--audit-config',type=Path,required=True)
    parser.add_argument('--transcript',type=Path,required=True)
    parser.add_argument('--stage',choices=('A1','A2','B','C','D','WATCH','DEMO','STOP','ERROR','E'),required=True)
    parser.add_argument('--output',type=Path,required=True,help='New owner-only file outside Git')
    args = parser.parse_args()
    transcript = json.loads(args.transcript.read_text(encoding='utf-8'))
    result = asyncio.run(extract(transcript,args.stage,Configuration.load(args.audit_config)))
    fd = os.open(args.output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'w',encoding='utf-8') as target:
        json.dump(result,target,ensure_ascii=False,indent=2)
    print('Stored',len(result['events']),'session-bound web calls in the private output.')


if __name__ == '__main__': main()
