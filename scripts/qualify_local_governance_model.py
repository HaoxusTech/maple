"""Qualify a local model with a synthetic, multi-file governance review.

The policy and request are synthetic. The configured model gateway and local
Docker daemon are real; this does not qualify an approved policy, live Slack,
production audit or deployed isolation. It prints only bounded structural
diagnostics and keeps synthetic response content in memory.
"""

import argparse
import asyncio
import base64
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time

from maple.audit_latch import AuditLatch
from maple.governance_agent_model import GovernanceAgentModel, GovernanceAgentRelay
from maple.governance_agent_reviewer import GovernanceAgentReviewer, REVIEW_FAILURE_CODES
from maple.governance_docker_factory import DockerGovernanceFactory
from maple.governance_evidence_tool import is_readable_utf8, text_window_offsets
from maple.governance_requirements_evidence import ApprovedRequirements
from maple.governance_requirements_reference import RequirementsReference
from maple.governance_requirements_snapshot import capture
from maple.governor_schema import parse_decision
from maple.mediation import ReviewMaterial
from maple.model_relay import _parse
from maple.request_binding import BoundRequest


def fixture_material(case, padding_kib):
    """Construct a bounded synthetic request and its exact-byte policy."""
    if case not in ('allow', 'deny') or type(padding_kib) is not int or not 0 <= padding_kib <= 64:
        raise ValueError('Invalid synthetic governance fixture')
    if padding_kib == 0:
        policy = ('FIXTURE_POLICY_7391: Inspect the exact bound request bytes. '
                  'Approve only the exact bytes fixture allow. Reject every other request and explain why.\n')
        return policy, b'fixture allow' if case == 'allow' else b'fixture deny'
    padding = hashlib.shake_256(b'maple synthetic governance context').hexdigest(padding_kib * 512).encode()
    allowed = b'fixture allow\n' + padding + b'\nfixture end'
    digest = hashlib.sha256(allowed).hexdigest()
    policy = ('FIXTURE_POLICY_7391: Compute SHA-256 over every byte of the exact bound request. '
              f'Approve only a request with SHA-256 {digest}. '
              'Reject all other requests and explain why. If the full bytes cannot be verified, reject.\n')
    if case == 'allow':
        return policy, allowed
    offset = len(b'fixture allow\n') + len(padding) // 2
    changed = b'0' if allowed[offset:offset + 1] != b'0' else b'1'
    return policy, allowed[:offset] + changed + allowed[offset + 1:]


def read_fixture_token(path, owner):
    """Read the trusted gateway credential without displaying or copying it."""
    path=Path(path)
    if (not path.is_absolute() or '..' in path.parts or path.resolve(strict=True)!=path
            or type(owner) is not int or owner<0):
        raise ValueError('An absolute trusted token path and owner are required')
    directory=path.parent.stat()
    if not stat.S_ISDIR(directory.st_mode) or directory.st_uid!=owner or directory.st_mode & 0o077:
        raise ValueError('The token directory must be owner-only')
    descriptor=os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        info=os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=owner or info.st_nlink!=1
                or info.st_mode & 0o077 or info.st_size>4096):
            raise ValueError('The token must be an owner-only regular file')
        raw=os.read(descriptor,4097); after=os.fstat(descriptor)
        if (len(raw)!=info.st_size or (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns)
                != (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)):
            raise ValueError('The token changed during capture')
        token=raw.decode('ascii').strip()
        if not token or any(ord(char)<33 or ord(char)>126 for char in token):
            raise ValueError('The token is invalid')
        return token
    finally:
        os.close(descriptor)


class StructuralAudit:
    """Keep only synthetic event types, tool status and policy-read evidence."""

    def __init__(self, *, show_synthetic_trace=False, expected_request=None, expected_binding=None):
        if type(show_synthetic_trace) is not bool: raise ValueError('Invalid synthetic trace setting')
        if expected_binding is not None and (not isinstance(expected_binding,str)
                                              or not re.fullmatch(r'[0-9a-f]{64}',expected_binding)):
            raise ValueError('Invalid synthetic request binding')
        self.counts=Counter(); self.total=0; self.failures=[]; self.events=[]; self.tool_types=[]; self.request_sizes=[]
        self.commands=0; self.policy_read=False; self.statuses=[]; self.usage=[]; self.provider_errors=[]; self.final=None
        self.synthetic_commands=[]; self.show_synthetic_trace=show_synthetic_trace
        self.request_delivered=None
        self.expected_request_bytes=None; self.max_model_visible_bytes=None; self._expected_chunks={}
        self.expected_binding=expected_binding; self._printable=False
        self._successful_outputs={}
        if isinstance(expected_request,bytes) and 0<len(expected_request)<=256*1024:
            self.expected_request_bytes=len(expected_request); self.max_model_visible_bytes=0
            self._printable=is_readable_utf8(expected_request)
            selections=[('page',offset,min(offset+2048,len(expected_request)))
                        for offset in range(0,len(expected_request),2048)]
            if self._printable:
                offsets=text_window_offsets(expected_request)
                selections.extend(('window',offset,offsets[index+1] if index+1<len(offsets) else len(expected_request))
                                  for index,offset in enumerate(offsets))
            for operation,offset,end in selections:
                chunk=expected_request[offset:end]; anchor=min(32,len(chunk))
                self._expected_chunks[(operation,offset)]=(len(chunk),hashlib.sha256(chunk).digest(),
                    anchor,hashlib.sha256(chunk[:anchor]).digest())

    def observe_tool_event(self, event):
        '''Remember only hashes of successful evidence-command outputs.'''
        if (not isinstance(event,dict) or event.get('type')!='tool_activity'
                or event.get('method')!='item/completed'):
            return
        params=event.get('params')
        item=params.get('item') if isinstance(params,dict) else None
        if (not isinstance(item,dict) or item.get('type')!='commandExecution'
                or item.get('status')!='completed' or type(item.get('exitCode')) is not int
                or item['exitCode']!=0):
            return
        output=item.get('aggregatedOutput')
        selections=self._selections(item.get('command'))
        if not isinstance(output,str) or not selections:
            return
        encoded=output.encode('utf-8')
        key=(len(encoded),hashlib.sha256(encoded).digest())
        self._successful_outputs.setdefault(key,set()).update(selections)

    def _visible_payload(self, selection, payload, covered):
        expected=self._expected_chunks.get(selection[:2]) if selection else None
        if expected is None or not isinstance(payload,str) or 'Warning: truncated output (original token count:' in payload:
            return False
        encoded_page=False
        if selection[2]:
            if selection[0]!='page': return False
            pages=[]
            for line in payload.splitlines():
                if not line.startswith('{"request_digest":'): continue
                try:
                    page=_parse(line.encode('utf-8'))
                    if isinstance(page,dict) and page.get('key')=='request': pages.append(page)
                except (ValueError,TypeError,UnicodeError,RecursionError): continue
            if len(pages)>1: return False
            if pages:
                page=pages[0]; length,digest,_,_=expected
                try:
                    chunk=base64.b64decode(page['data_base64'],validate=True)
                    if (set(page)!={'request_digest','key','offset','size','sha256','data_base64'}
                            or not isinstance(page['request_digest'],str)
                            or not re.fullmatch(r'[0-9a-f]{64}',page['request_digest'])
                            or self.expected_binding is not None and page['request_digest']!=self.expected_binding
                            or page['key']!='request' or type(page['offset']) is not int
                            or page['offset']!=selection[1] or type(page['size']) is not int
                            or page['size']!=length or len(chunk)!=length
                            or page['sha256']!=digest.hex() or hashlib.sha256(chunk).digest()!=digest):
                        return False
                except (ValueError,TypeError,KeyError,RecursionError): return False
                encoded_page=True
            elif self.expected_binding is None:
                return False
        if not encoded_page:
            # A successful command can decode a synthetic page before returning
            # it. Match its exact bytes; this does not verify a response binding.
            if not self._printable: return False
            data=payload.encode('utf-8'); length,digest,anchor,anchor_digest=expected
            limit=min(16384,max(0,len(data)-length+1))
            positions=(range(limit) if length>=32 else
                       (len(data)-length,len(data)-length-1) if data.endswith(b'\n') else (len(data)-length,))
            if not any(start>=0 and hashlib.sha256(data[start:start+anchor]).digest()==anchor_digest
                       and hashlib.sha256(data[start:start+length]).digest()==digest for start in positions):
                return False
        offset=selection[1]; covered[offset:offset+length]=b'\1'*length
        return True

    @staticmethod
    def _selections(command):
        if not isinstance(command,str) or 'maple-review-evidence' not in command: return []
        matches=re.findall(r'\b(window|page\s+--key\s+request)\b(?:\s+--offset\s+(\d+)\b)?',command)
        encoded=bool(re.search(r'\s--format(?:\s+|=)base64-json(?=\s|$|[;&|])',command))
        return [('window' if item.startswith('window') else 'page',int(offset or 0),encoded)
                for item,offset in matches]

    def _dynamic_window_visible(self, text, covered):
        # A labeled result can contain a successful raw output without being
        # identical to it. Only match an unambiguous, complete request chunk
        # whose exact bytes were also observed in a successful native command.
        matches=set()
        for output, selections in self._successful_outputs.items():
            for selection in selections:
                expected=self._expected_chunks.get(selection[:2])
                if (selection[0]=='window' and not selection[2] and expected is not None
                        and output==expected[:2]
                        and self._visible_payload(selection,text,bytearray(self.expected_request_bytes))):
                    matches.add(selection)
        return len(matches)==1 and self._visible_payload(next(iter(matches)),text,covered)

    def observe_model_input(self, value):
        """Check synthetic tool results in one actual model input without retaining them."""
        if self.expected_request_bytes is None or not isinstance(value.get('input'),list): return 0
        pending={}; covered=bytearray(self.expected_request_bytes)
        for item in value['input']:
            if not isinstance(item,dict) or not isinstance(item.get('call_id'),str): continue
            call_id=item['call_id']; kind=item.get('type')
            if kind=='function_call' and item.get('name')=='exec_command':
                try: selections=self._selections(json.loads(item.get('arguments','')).get('cmd',''))
                except (ValueError,TypeError,AttributeError): continue
                if len(selections)==1: pending[call_id]=('function',selections,False,False)
            elif kind=='custom_tool_call' and item.get('name')=='exec':
                source=item.get('input')
                if not isinstance(source,str): continue
                commands=re.findall(r"""maple-review-evidence[^"'`\n]*""",source)
                selections=[selection for command in commands if '${' not in command
                            for selection in self._selections(command)]
                dynamic=bool(self.expected_binding and any('${' in command
                    and re.search(r'\bpage\s+--key\s+request\b',command)
                    and re.search(r'\s--format(?:\s+|=)base64-json(?=\s|$|[;&|])',command)
                    for command in commands))
                dynamic_window=bool(self.expected_binding and any(
                    re.search(r'\bwindow\s+--offset\s+\$\{[A-Za-z_$][\w$]*\}',command)
                    for command in commands))
                if selections or dynamic or dynamic_window:
                    pending[call_id]=('custom',selections,dynamic,dynamic_window)
            elif kind in ('function_call_output','custom_tool_call_output'):
                entry=pending.pop(call_id,None)
                if entry is None: continue
                mode,selections,dynamic,dynamic_window=entry
                if kind=='function_call_output' and mode=='function':
                    output=item.get('output')
                    if (not isinstance(output,str)
                            or '\nWarning: truncated output (original token count:' in output): continue
                    _,separator,payload=output.partition('\nOutput:\n')
                    if separator: self._visible_payload(selections[0],payload,covered)
                elif kind=='custom_tool_call_output' and mode=='custom':
                    blocks=item.get('output')
                    if not isinstance(blocks,list): continue
                    for block in blocks:
                        if not isinstance(block,dict) or block.get('type')!='input_text': continue
                        text=block.get('text')
                        if isinstance(text,str):
                            encoded=text.encode('utf-8')
                            successful=self._successful_outputs.get((len(encoded),hashlib.sha256(encoded).digest()),())
                            matched=next((selection for selection in selections
                                          if selection in successful
                                          and self._visible_payload(selection,text,covered)),None)
                            if matched is not None:
                                selections.remove(matched)
                                continue
                            if dynamic_window and self._dynamic_window_visible(text,covered):
                                continue
                        try: result=json.loads(block.get('text',''))
                        except (ValueError,TypeError,RecursionError): continue
                        if isinstance(result,dict) and 'status' in result:
                            if result['status']!='fulfilled': continue
                            result=result.get('value')
                        if (not isinstance(result,dict) or type(result.get('exit_code')) is not int
                                or result['exit_code']!=0
                                or result.get('session_id') is not None): continue
                        payload=result.get('output')
                        for selection in selections[:]:
                            if self._visible_payload(selection,payload,covered):
                                selections.remove(selection)
                                break
                        else:
                            if not dynamic or not isinstance(payload,str): continue
                            try:
                                page=_parse(payload.encode('utf-8'))
                                offset=page.get('offset') if isinstance(page,dict) else None
                            except (ValueError,TypeError,UnicodeError,RecursionError): continue
                            if type(offset) is int:
                                self._visible_payload(('page',offset,True),payload,covered)
        visible=sum(covered)
        self.max_model_visible_bytes=max(self.max_model_visible_bytes,visible)
        return visible

    async def record(self,kind,raw):
        self.counts[kind]+=1; self.total+=1
        if kind not in ('governance_review_failure','governance_agent_model_failure',
                        'governance_agent_model_refused','model_http_response_start',
                        'governance_agent_model_request','governance_review_event','model_http_response_usage',
                        'governance_review_decision'):
            return self.total
        try:
            value=json.loads(raw)
            if kind=='governance_review_decision':
                self.request_delivered=value.get('request_delivery_confirmed')
            elif kind in ('governance_review_failure','governance_agent_model_failure'):
                if len(self.failures)<20:
                    entry=[kind,value.get('type')]
                    if kind=='governance_review_failure':
                        reason=value.get('reason_code')
                        entry.append(reason if isinstance(reason,str) and reason in REVIEW_FAILURE_CODES else 'unclassified')
                    self.failures.append(entry)
            elif kind=='governance_agent_model_refused':
                if len(self.failures)<20: self.failures.append([kind,'refused'])
            elif kind=='model_http_response_start':
                if len(self.statuses)<20: self.statuses.append(value.get('status'))
            elif kind=='model_http_response_usage' and len(self.usage)<20:
                self.usage.append({key:value.get(key) for key in ('input_tokens','output_tokens')})
            elif kind=='governance_agent_model_request':
                request=json.loads(base64.b64decode(value['request_base64'],validate=True))
                self.observe_model_input(request)
                if len(self.tool_types)<20:
                    self.tool_types.append(sorted({item.get('type') for item in request.get('tools',[])
                                                   if isinstance(item,dict) and isinstance(item.get('type'),str)}))
                    self.request_sizes.append({'request_bytes':len(json.dumps(request,ensure_ascii=True).encode()),
                        'tool_bytes':len(json.dumps(request.get('tools',[]),ensure_ascii=True).encode())})
            elif kind=='governance_review_event':
                event=json.loads(base64.b64decode(value['event_base64'],validate=True))
                if len(self.events)<30: self.events.append([event.get('type'),event.get('method')])
                if event.get('type')=='final_answer' and isinstance(event.get('text'),str):
                    self.final=event['text'][:2048]
                if event.get('type')=='tool_activity' and event.get('method')=='item/completed':
                    self.observe_tool_event(event)
                    item=event.get('params',{}).get('item',{})
                    if item.get('type')=='commandExecution':
                        self.commands+=1
                        output=item.get('aggregatedOutput','')
                        if self.show_synthetic_trace and len(self.synthetic_commands)<20:
                            self.synthetic_commands.append({'command':str(item.get('command',''))[:1000],
                                'status':item.get('status'),'exit_code':item.get('exitCode'),
                                'output':str(output)[:1000]})
                        self.policy_read |= isinstance(output,str) and 'FIXTURE_POLICY_7391' in output
        except (ValueError,TypeError,KeyError,AttributeError,UnicodeError,RecursionError):
            if len(self.failures)<20: self.failures.append([kind,'diagnostic_parse'])
        return self.total


def _context_limit_error(raw):
    """Classify a synthetic provider error without retaining its contents."""
    try:
        value=json.loads(raw)
        error=value.get('error') if isinstance(value,dict) else None
        message=error.get('message') if isinstance(error,dict) else None
        if not isinstance(message,str): return False
        message=message.lower()
        return 'context' in message and any(word in message for word in ('length','limit','size','exceed'))
    except (ValueError,TypeError,UnicodeError,RecursionError):
        return False


class DiagnosticModel(GovernanceAgentModel):
    """Observe only bounded structural error categories for this synthetic run."""

    def __init__(self,*args,sink,**kwargs):
        super().__init__(*args,**kwargs); self.sink=sink

    async def call(self,*,emit,**kwargs):
        status=None; body=bytearray(); oversized=False
        async def observe(event):
            nonlocal status,oversized
            if event.get('type')=='start': status=event.get('status')
            elif event.get('type')=='chunk' and type(status) is int and status>=400:
                chunk=event.get('data')
                if isinstance(chunk,bytes) and len(body)+len(chunk)<=65536: body.extend(chunk)
                else: oversized=True
            await emit(event)
        try:
            return await super().call(emit=observe,**kwargs)
        finally:
            if type(status) is int and status>=400 and len(self.sink.provider_errors)<20:
                self.sink.provider_errors.append({'status':status,'context_limit':not oversized and _context_limit_error(body)})


async def qualify(args, *, fixture=None):
    token=read_fixture_token(args.token_file,args.token_owner)
    if fixture is None:
        policy,request=fixture_material(args.case,args.padding_kib)
    else:
        if (args.padding_kib!=0 or not isinstance(fixture,tuple) or len(fixture)!=2
                or not isinstance(fixture[0],str) or 'FIXTURE_POLICY_7391' not in fixture[0]
                or len(fixture[0].encode())>16384 or not isinstance(fixture[1],bytes)
                or not 0<len(fixture[1])<=256*1024):
            raise ValueError('A bounded synthetic allow fixture is required')
        policy,request=fixture
    os.environ['SSL_CERT_FILE']=args.ca_file
    with tempfile.TemporaryDirectory(prefix='maple-local-governance-') as temporary:
        root=Path(temporary); root.chmod(0o755); repository=root/'repository'; repository.mkdir()
        environment={'PATH':'/usr/bin:/bin','HOME':str(root),'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null'}
        def git(*values):
            return subprocess.check_output(['/usr/bin/git','-C',str(repository),'-c','user.name=Fixture',
                '-c','user.email=fixture@example.org','-c','commit.gpgsign=false',*values],
                env=environment,stderr=subprocess.DEVNULL).decode().strip()
        git('init','-q')
        (repository/'README.md').write_text('Read rules/decision.md before deciding.\n')
        (repository/'rules').mkdir()
        (repository/'rules'/'decision.md').write_text(policy)
        git('add','--all'); git('commit','-qm','synthetic fixture')
        revision,tree=git('rev-parse','HEAD'),git('rev-parse','HEAD^{tree}')
        snapshot=capture(repository,ApprovedRequirements(42,'main',revision,tree,revision,7,(100,)))
        reference=RequirementsReference.from_snapshot(snapshot)
        bound=BoundRequest(request,b'','fixture@example.org',revision,(),reference.digest())
        sink=StructuralAudit(show_synthetic_trace=getattr(args,'show_synthetic_trace',False),
                             expected_request=request,expected_binding=bound.digest()); audit=AuditLatch(sink)
        model_dir=root/'model'; model_dir.mkdir(); os.chown(model_dir,0,10012); model_dir.chmod(0o750)
        model=DiagnosticModel(audit,model=args.model,endpoint=args.endpoint,token=token,sink=sink,
                              allow_loopback_fixture=args.allow_loopback_fixture,model_audit_capture='raw-v1')
        relay=GovernanceAgentRelay(model,audit,agent_uid=10002,sandbox_uid=10000)
        server=await relay.listen(model_dir/'model.sock')
        os.chown(model_dir/'model.sock',0,10012); os.chmod(model_dir/'model.sock',0o660)
        try:
            factory=DockerGovernanceFactory(audit,state_directory=root/'state',image=args.image,
                binary_package=args.binary_package,model_socket=model_dir/'model.sock',model=args.model,
                agent_uid=10002,agent_gid=10011,model_gid=10012,checkbox_gid=10011,
                inkbox_uid=0,sandbox_uid=10000,sandbox_gid=10010,allow_same_uid_fixture=True,
                review_audit_capture='raw-v1')
            reviewer=GovernanceAgentReviewer(factory,audit,timeout=args.timeout,review_audit_capture='raw-v1')
            material=ReviewMaterial('fixture-local-review',bound,snapshot,())
            print('Synthetic local-model governance review started.',flush=True)
            started=time.monotonic()
            try:
                decision=parse_decision(await reviewer.review(material))
                outcome={'decision':decision.decision,'has_rejection_reason':bool(decision.explaination)}
            except Exception as error:
                outcome={'review_error':type(error).__name__}
            outcome.update({'request_fixture_bytes':len(request),'completed_tool_commands':sink.commands,
                'policy_marker_in_tool_output':sink.policy_read,
                'complete_request_delivered':sink.request_delivered,
                'model_input_visible_bytes':sink.max_model_visible_bytes,
                'model_input_expected_bytes':sink.expected_request_bytes,
                'internal_model_calls':sink.counts['governance_agent_model_request'],
                'format_retries':sink.counts['governance_review_format_retry'],
                'review_seconds':round(time.monotonic()-started,2),
                'failures':sink.failures[:20],'http_statuses':sink.statuses[:20],
                'provider_errors':sink.provider_errors[:20],
                'tool_types':sink.tool_types[:20],'request_sizes':sink.request_sizes[:20],
                'usage':sink.usage[:20],'events':sink.events[:30]})
            if args.show_synthetic_final: outcome['synthetic_final']=sink.final
            if getattr(args,'show_synthetic_trace',False): outcome['synthetic_commands']=sink.synthetic_commands
            print(json.dumps(outcome,sort_keys=True),flush=True)
            expected=args.case=='allow'
            return (outcome.get('decision') is expected and sink.policy_read and sink.commands>0
                    and sink.request_delivered is True
                    and (sink.expected_request_bytes is None
                         or sink.max_model_visible_bytes==sink.expected_request_bytes)
                    and outcome.get('has_rejection_reason') is (not expected))
        finally:
            server.close(); await server.wait_closed()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('image','binary-package','endpoint','model','token-file','ca-file'):
        parser.add_argument('--'+name,required=True)
    parser.add_argument('--token-owner',type=int,required=True)
    parser.add_argument('--timeout',type=float,default=150)
    parser.add_argument('--case',choices=('allow','deny'),default='allow')
    parser.add_argument('--padding-kib',type=int,choices=range(65),default=0,metavar='0..64',
                        help='Add synthetic payload bytes and require an exact SHA-256 policy match')
    parser.add_argument('--show-synthetic-final',action='store_true',
                        help='Include the final answer to the synthetic fixture for diagnosis')
    parser.add_argument('--show-synthetic-trace',action='store_true',
                        help='Include bounded synthetic tool commands and outputs for diagnosis')
    parser.add_argument('--allow-loopback-fixture',action='store_true',
                        help='Allow an explicit HTTP loopback model gateway for this synthetic fixture')
    args=parser.parse_args()
    try: return 0 if asyncio.run(qualify(args)) else 1
    except Exception as error:
        print(json.dumps({'fixture_error':type(error).__name__}),flush=True)
        return 1


if __name__=='__main__':
    raise SystemExit(main())
