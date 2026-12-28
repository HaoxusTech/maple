"""Exercise the native Ollama context guard through the real model relay.

This uses a temporary loopback LiteLLM gateway, an observing loopback proxy and
a digest-pinned local Ollama model. Requests and the gateway token are synthetic.
It does not qualify a live deployment, policy or model decision quality.
"""

import argparse
import asyncio
import base64
import hashlib
import http.client
import http.server
import json
import threading

from maple.audit_latch import AuditLatch
from maple.governance_agent_model import GovernanceAgentModel, _PRINCIPAL, _PURPOSE
from scripts.qualify_local_governance_candidate import candidate_gateway, verify_backend
from scripts.qualify_local_governance_model import StructuralAudit


class Probe(http.server.BaseHTTPRequestHandler):
    """Forward only fixture traffic while retaining structural observations."""

    def log_message(self,*args): pass

    def do_POST(self):
        if self.path!='/api/chat':
            self.send_error(404); return
        try:
            size=int(self.headers.get('Content-Length','0'))
            if not 0<size<1024*1024:
                self.send_error(413); return
            body=self.rfile.read(size); value=json.loads(body)
            flags=(value.get('truncate'),value.get('shift'))
            index=len(self.server.observations)
            expected=self.server.expected[index] if index<len(self.server.expected) else None
            messages=value.get('messages',[])
            input_preserved=(isinstance(messages,list) and expected is not None and any(
                isinstance(item,dict) and item.get('role')=='user' and item.get('content')==expected
                for item in messages))
            observation={'truncate_disabled':flags[0] is False,'shift_disabled':flags[1] is False,
                         'input_preserved':input_preserved,'request_bytes':len(body)}
            self.server.observations.append(observation)
            if flags!=(False,False):
                self.send_error(422); return
            connection=http.client.HTTPConnection('127.0.0.1',11435,timeout=180)
            try:
                connection.request('POST','/api/chat',body,{'Content-Type':'application/json'})
                response=connection.getresponse(); data=response.read(8*1024*1024+1)
                if len(data)>8*1024*1024: raise ValueError('Oversized synthetic response')
                observation['status']=response.status
                self.send_response(response.status)
                self.send_header('Content-Type',response.getheader('Content-Type','application/json'))
                self.send_header('Content-Length',str(len(data)))
                self.end_headers(); self.wfile.write(data)
            finally:
                connection.close()
        except (OSError,ValueError,TypeError,json.JSONDecodeError):
            try: self.send_error(502)
            except OSError: pass


async def exercise(endpoint,payload):
    audit=AuditLatch(StructuralAudit())
    model=GovernanceAgentModel(audit,model='maple-candidate',endpoint=endpoint,
                               token='sk-fixture-master',allow_loopback_fixture=True)
    async def call(content,**extra):
        events=[]
        async def emit(event): events.append(event)
        body=json.dumps({'model':'maple-candidate','store':False,'stream':False,
                         'input':content,**extra}).encode()
        forwarded=await model.call(principal=_PRINCIPAL,request=body,
                                  justification=_PURPOSE.encode(),emit=emit)
        status=next((item['status'] for item in events if item['type']=='start'),None)
        response=b''.join(item['data'] for item in events if item['type']=='chunk')
        return forwarded,status,response
    small=await call('Reply with READY.')
    large=await call(payload)
    override=await call('fixture',extra_body={'truncate':True,'shift':True})
    try:
        error=json.loads(large[2]); description=json.dumps(error).lower()
        context_error=('context' in description and any(word in description
                       for word in ('length','limit','size','exceed')))
    except (ValueError,TypeError,RecursionError):
        context_error=False
    return {'small_status':small[1],'large_status':large[1],
            'large_reported_context_limit':context_error,'override_refused':override[0] is False}


def run(backend,digest):
    verify_backend(backend,digest)
    server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Probe)
    server.observations=[]
    payload=base64.b64encode(hashlib.shake_256(b'synthetic-context').digest(70*1024)).decode()
    server.expected=['Reply with READY.',payload]
    thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
    try:
        params={'model':'ollama_chat/'+backend,'api_base':f'http://127.0.0.1:{server.server_port}',
                'extra_body':{'truncate':False,'shift':False},'reasoning_effort':'none'}
        with candidate_gateway(params) as (endpoint,_):
            result=asyncio.run(exercise(endpoint,payload))
        result['upstream']=server.observations
        print(json.dumps(result,sort_keys=True),flush=True)
        return (result['small_status']==200 and result['large_status']==400
                and result['large_reported_context_limit'] and result['override_refused']
                and len(server.observations)==2
                and all(item['truncate_disabled'] and item['shift_disabled'] and item['input_preserved']
                        for item in server.observations)
                and [item.get('status') for item in server.observations]==[200,400])
    finally:
        server.shutdown(); server.server_close(); thread.join()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--backend',required=True); parser.add_argument('--backend-digest',required=True)
    args=parser.parse_args()
    try: return 0 if run(args.backend,args.backend_digest) else 1
    except Exception as error:
        print(json.dumps({'fixture_error':type(error).__name__}),flush=True)
        return 1


if __name__=='__main__':
    raise SystemExit(main())
