"""Run a synthetic coding task through Codex and the pinned local model.

The in-memory fixture sink does not persist response bytes; it temporarily
holds synthetic tool-call values to summarize delivery and schema checks.
This fixture accepts ordinary requests without a separate justification. It
does not qualify production audit, approved rules, Slack, GitHub, or deployed
isolation.
"""

import argparse
import json
from pathlib import Path
import select
import subprocess
import sys
import uuid

from scripts.qualify_local_codex_roles import qualify


def compare_tool_sequences(review, backend, *, review_truncated, backend_truncated):
    """Compare observed sequences; missing or incomplete observations are unknown."""
    if review_truncated or backend_truncated or not review or not backend: return None
    return review==backend


INKBOX = r'''
import asyncio, base64, hashlib, json, os, sys
from maple.audit_latch import AuditLatch
from maple.governed_model import GovernedModel
from maple.model_relay import ModelRelay
from maple.model_response_capture import _safe_identifiers
from maple.response_classification import classify, DeclaredEvent
from maple.response_frames import ResponseFrames
from maple.rules_snapshot import RulesSnapshot
from scripts.observe_local_backend import tool_digest
async def main():
    assert os.getuid()==10001
    class MemoryAudit:
        def __init__(self):
            self.kinds=[]; self.parsers={}; self.function_item=False; self.text_event=False; self.unknown_event=False
            self.calls=[]; self.http_errors=0; self.extra_data_errors=0
            self.gap_types={key:0 for key in ('done_marker','created','in_progress','completed',
                'output_item_added','output_item_done','content_part_added','content_part_done',
                'function_arguments','output_text','reasoning','unsafe_identifiers','other')}
            self.argument_shape={key:0 for key in ('frames','classified','retained','missing_sequence','null_sequence',
                'bad_output_index','bad_item_id','bad_content','extra_fields','model_mismatch')}
            self.part_shape={key:0 for key in ('frames','classified','retained','missing_sequence','null_sequence',
                'bad_output_index','bad_content_index','bad_item_id','invalid_part','extra_fields','model_mismatch')}
            self.retained_tool_frames=0
            self.tool_frames=0; self.classified_tool_frames=0; self.tool_frames_with_model=0
            self.tool_model_matches=0; self.tool_classified_with_model=0
            self.tool_top_extra=0; self.tool_item_extra=0; self.tool_item_missing=0
            self.tool_bad_status=0; self.tool_unsafe_identifiers=0; self.probe_errors=0
            self.tool_empty_id=0; self.tool_empty_call_id=0; self.tool_empty_name=0
            self.tool_bad_arguments=0; self.tool_bad_indices=0
            self.bad_output_index=0; self.bad_sequence_number=0
            self.null_output_index=0; self.null_sequence_number=0
            self.missing_sequence_number=0; self.added_bad_sequence=0; self.done_bad_sequence=0
            self.text_frames=0; self.text_classified=0; self.text_missing_sequence=0
            self.text_missing_content_index=0; self.text_extra=0; self.message_frames=0
            self.message_classified=0; self.retained_visible=0; self.retained_text=0; self.retained_message=0
            self.message_missing_sequence=0; self.message_done_missing_sequence=0
            self.message_item_extra=0; self.message_item_missing=0; self.message_nonassistant=0
            self.message_invalid_content=0
            self.part_missing_logprobs=0; self.part_missing_annotations=0; self.part_extra=0
            self.part_bad_type=0; self.part_bad_text=0; self.part_nonempty_annotations=0; self.part_nonempty_logprobs=0
        def observe_frame(self,frame,expected_model):
            try:
                data='\n'.join(value for key,value in frame.fields if key=='data')
                if data=='[DONE]':
                    self.gap_types['done_marker']+=1
                    return
                value=json.loads(data)
                if not isinstance(value,dict): return
                name=value.get('type')
                category=classify(frame,expected_model=expected_model)
                if name in ('response.function_call_arguments.delta','response.function_call_arguments.done'):
                    shape=self.argument_shape; field='delta' if name.endswith('.delta') else 'arguments'
                    shape['frames']+=1; shape['classified']+=category is DeclaredEvent.TOOL_ARGUMENTS
                    shape['missing_sequence']+='sequence_number' not in value
                    shape['null_sequence']+='sequence_number' in value and value['sequence_number'] is None
                    shape['bad_output_index']+=type(value.get('output_index')) is not int or value['output_index']<0
                    shape['bad_item_id']+=not isinstance(value.get('item_id'),str) or not value['item_id']
                    shape['bad_content']+=not isinstance(value.get(field),str)
                    shape['extra_fields']+=bool(set(value)-{'type','item_id','output_index','sequence_number','model',field})
                    shape['model_mismatch']+='model' in value and value['model']!=expected_model
                if name in ('response.content_part.added','response.content_part.done'):
                    shape=self.part_shape; part=value.get('part')
                    shape['frames']+=1; shape['classified']+=category is DeclaredEvent.OUTPUT_PART
                    shape['missing_sequence']+='sequence_number' not in value
                    shape['null_sequence']+='sequence_number' in value and value['sequence_number'] is None
                    shape['bad_output_index']+=type(value.get('output_index')) is not int or value['output_index']<0
                    shape['bad_content_index']+=type(value.get('content_index')) is not int or value['content_index']<0
                    shape['bad_item_id']+=not isinstance(value.get('item_id'),str) or not value['item_id']
                    shape['invalid_part']+=not isinstance(part,dict) or set(part) not in (
                        {'type','text','annotations'},{'type','text','annotations','logprobs'}) or part.get('type')!='output_text' or not isinstance(part.get('text'),str) or part.get('annotations')!=[] or part.get('logprobs',[])!=[]
                    shape['extra_fields']+=bool(set(value)-{'type','part','item_id','output_index','content_index','sequence_number','model'})
                    shape['model_mismatch']+='model' in value and value['model']!=expected_model
                retained=(DeclaredEvent.OUTPUT_TEXT,DeclaredEvent.OUTPUT_PART,DeclaredEvent.OUTPUT_ITEM,
                          DeclaredEvent.TOOL_ARGUMENTS,DeclaredEvent.TOOL_ITEM)
                if category in retained and not _safe_identifiers(frame):
                    self.gap_types['unsafe_identifiers']+=1
                elif category not in retained and category is not DeclaredEvent.REASONING_TEXT:
                    names={'response.created':'created','response.in_progress':'in_progress',
                           'response.completed':'completed','response.output_item.added':'output_item_added',
                           'response.output_item.done':'output_item_done',
                           'response.content_part.added':'content_part_added',
                           'response.content_part.done':'content_part_done',
                           'response.function_call_arguments.delta':'function_arguments',
                           'response.function_call_arguments.done':'function_arguments',
                           'response.output_text.delta':'output_text','response.output_text.done':'output_text',
                           'response.reasoning_text.delta':'reasoning','response.reasoning_text.done':'reasoning'}
                    self.gap_types[names.get(name,'other')]+=1
                if name in ('response.output_text.delta','response.output_text.done'):
                    self.text_frames+=1
                    self.text_classified+=classify(frame,expected_model=expected_model) is DeclaredEvent.OUTPUT_TEXT
                    self.text_missing_sequence+='sequence_number' not in value
                    self.text_missing_content_index+='content_index' not in value
                    field='delta' if name.endswith('.delta') else 'text'
                    self.text_extra+=bool(set(value)-{'type','item_id','output_index','content_index',
                                                      'sequence_number','model','logprobs',field})
                if name not in ('response.output_item.added','response.output_item.done'): return
                item=value.get('item')
                if isinstance(item,dict) and item.get('type')=='message':
                    self.message_frames+=1
                    self.message_classified+=classify(frame,expected_model=expected_model) is DeclaredEvent.OUTPUT_ITEM
                    self.message_missing_sequence+='sequence_number' not in value
                    self.message_done_missing_sequence+=name.endswith('.done') and 'sequence_number' not in value
                    expected={'type','id','role','status','content'}
                    self.message_item_extra+=bool(set(item)-expected)
                    self.message_item_missing+=bool(expected-set(item))
                    self.message_nonassistant+=item.get('role')!='assistant'
                    self.message_invalid_content+=not isinstance(item.get('content'),list) or any(
                        not isinstance(part,dict) or set(part) not in ({'type','text','annotations'},
                                                                       {'type','text','annotations','logprobs'})
                        or part.get('type')!='output_text' or not isinstance(part.get('text'),str)
                        or part.get('annotations')!=[] or part.get('logprobs',[])!=[]
                        for part in item.get('content',[]) if isinstance(item.get('content'),list))
                    if isinstance(item.get('content'),list):
                        for part in item['content']:
                            if not isinstance(part,dict): continue
                            self.part_missing_logprobs+='logprobs' not in part
                            self.part_missing_annotations+='annotations' not in part
                            self.part_extra+=bool(set(part)-{'type','text','annotations','logprobs'})
                            self.part_bad_type+=part.get('type')!='output_text'
                            self.part_bad_text+=not isinstance(part.get('text'),str)
                            self.part_nonempty_annotations+='annotations' in part and part['annotations']!=[]
                            self.part_nonempty_logprobs+='logprobs' in part and part['logprobs']!=[]
                if not isinstance(item,dict) or item.get('type')!='function_call': return
                self.tool_frames+=1
                self.classified_tool_frames+=classify(frame) is DeclaredEvent.TOOL_ITEM
                self.tool_frames_with_model+='model' in value
                self.tool_model_matches+=value.get('model')==expected_model
                self.tool_classified_with_model+=classify(frame,expected_model=expected_model) is DeclaredEvent.TOOL_ITEM
                self.tool_top_extra+=bool(set(value)-{'type','item','output_index','sequence_number','model'})
                expected={'type','id','call_id','name','arguments','status'}
                self.tool_item_extra+=bool(set(item)-expected)
                self.tool_item_missing+=bool(expected-set(item))
                self.tool_bad_status+=item.get('status') not in ('in_progress','completed','incomplete')
                self.tool_unsafe_identifiers+=not _safe_identifiers(frame)
                self.tool_empty_id+=not isinstance(item.get('id'),str) or not item.get('id')
                self.tool_empty_call_id+=not isinstance(item.get('call_id'),str) or not item.get('call_id')
                self.tool_empty_name+=not isinstance(item.get('name'),str) or not item.get('name')
                self.tool_bad_arguments+=not isinstance(item.get('arguments'),str)
                self.tool_bad_indices+=any(type(value.get(key)) is not int or value[key]<0
                                           for key in ('output_index','sequence_number'))
                self.bad_output_index+=type(value.get('output_index')) is not int or value['output_index']<0
                self.bad_sequence_number+=type(value.get('sequence_number')) is not int or value['sequence_number']<0
                self.null_output_index+=value.get('output_index') is None
                self.null_sequence_number+=value.get('sequence_number') is None
                self.missing_sequence_number+='sequence_number' not in value
                if type(value.get('sequence_number')) is not int:
                    self.added_bad_sequence+=value['type']=='response.output_item.added'
                    self.done_bad_sequence+=value['type']=='response.output_item.done'
            except (ValueError,TypeError,UnicodeError,RecursionError): self.probe_errors+=1
        async def record(self, kind, raw):
            self.kinds.append(kind)
            if kind=='model_http_response_capture_gap': self.unknown_event=True
            if kind!='model_http_response_event': return
            value=json.loads(raw); parser=self.parsers.setdefault(value['request_id'],ResponseFrames())
            for frame in parser.feed(base64.b64decode(value['raw_base64'],validate=True)):
                data='\n'.join(value for key,value in frame.fields if key=='data')
                if data=='[DONE]': continue
                try: event=json.loads(data)
                except (ValueError,TypeError): self.unknown_event=True; continue
                name=event.get('type') if isinstance(event,dict) else None
                if name in ('response.output_item.added','response.output_item.done'):
                    item=event.get('item'); self.function_item |= isinstance(item,dict) and item.get('type')=='function_call'
                    self.retained_tool_frames+=isinstance(item,dict) and item.get('type')=='function_call'
                    self.retained_visible+=isinstance(item,dict) and item.get('type')=='message'
                    self.retained_message+=isinstance(item,dict) and item.get('type')=='message'
                    if name=='response.output_item.done' and isinstance(item,dict) and item.get('type')=='function_call':
                        self.calls.append((item.get('name'),item.get('arguments')))
                elif name in ('response.output_text.delta','response.output_text.done'):
                    self.text_event=True; self.retained_visible+=1; self.retained_text+=1
                elif name in ('response.function_call_arguments.delta','response.function_call_arguments.done'):
                    self.argument_shape['retained']+=1
                elif name in ('response.content_part.added','response.content_part.done'):
                    self.part_shape['retained']+=1
                elif not isinstance(name,str) or not name.startswith('response.'): self.unknown_event=True
    sink=MemoryAudit(); audit=AuditLatch(sink)
    class Loader:
        def __init__(self): self.audit=audit
        async def load_current(self):
            rules=b'synthetic rules'; return RulesSnapshot('a'*40,'b'*40,hashlib.sha256(rules).hexdigest(),rules)
    class Gate:
        def __init__(self):
            self.allowed=0; self.denied=0; self.unjustified=0; self.original_seen=False; self.tools_offered=False
            self.function_tools_max=0; self.custom_tools_max=0; self.other_tools_max=0
            self.fingerprints=[]; self.fingerprints_truncated=False
            self.tool_names=set(); self.result_seen=False; self.result_error=False
            self.schemas={}; self.result_unknown_tool=False; self.result_bad_arguments=False
            self.input_bad_arguments=0; self.input_extra_data=0
            self.result_running=False; self.result_exit_code=False
        async def review(self, material):
            request=json.loads(material.bound.request); body=json.loads(request['body'])
            accepted=body.get('input')!='fixture'
            if accepted:
                self.allowed+=1
                self.unjustified+=material.bound.justification==b''
                self.tools_offered |= isinstance(body.get('tools'),list) and bool(body['tools'])
                tools=body.get('tools') if isinstance(body.get('tools'),list) else []
                for tool in tools:
                    if isinstance(tool,dict) and isinstance(tool.get('name'),str):
                        self.tool_names.add(tool['name']); self.schemas[tool['name']]=tool.get('parameters')
                for item in body.get('input',[]):
                    if not isinstance(item,dict): continue
                    if item.get('type')=='function_call':
                        try: json.loads(item.get('arguments'))
                        except json.JSONDecodeError as error:
                            self.input_bad_arguments+=1
                            self.input_extra_data+=error.msg=='Extra data'
                        except (TypeError,ValueError,RecursionError): self.input_bad_arguments+=1
                    if item.get('type')!='function_call_output': continue
                    self.result_seen=True; result=item.get('output')
                    if isinstance(result,str):
                        self.result_error |= any(word in result.lower() for word in
                            ('error','not found','unknown tool','unrecognized','invalid','failed'))
                        self.result_unknown_tool |= any(word in result.lower() for word in
                            ('unknown tool','unknown function','unrecognized tool','tool not found'))
                        self.result_bad_arguments |= any(word in result.lower() for word in
                            ('invalid arguments','invalid params','missing field','failed to parse'))
                        self.result_running |= any(word in result.lower() for word in
                            ('process running','session id','session_id','still running'))
                        self.result_exit_code |= any(word in result.lower() for word in
                            ('exit code','exit_code','exited with code'))
                if tools:
                    if len(self.fingerprints)>=20: self.fingerprints_truncated=True
                    else:
                        try: self.fingerprints.append(tool_digest(tools))
                        except (TypeError,ValueError,UnicodeError,RecursionError): self.fingerprints_truncated=True
                function=sum(isinstance(item,dict) and item.get('type')=='function' for item in tools)
                custom=sum(isinstance(item,dict) and item.get('type')=='custom' for item in tools)
                self.function_tools_max=max(self.function_tools_max,function)
                self.custom_tools_max=max(self.custom_tools_max,custom)
                self.other_tools_max=max(self.other_tools_max,len(tools)-function-custom)
                self.original_seen |= any(part.get('type')=='input_text' and part.get('text')==
                    'Fix the addition bug in fixture_app.py. Run python3 -m unittest -v test_fixture_app.'
                    for item in body.get('input',[]) if isinstance(item,dict) and item.get('role')=='user'
                    for part in item.get('content',[]) if isinstance(part,dict))
            else: self.denied+=1
            return json.dumps({'decision':accepted,'explaination':'' if accepted else 'Synthetic fixture denial.','mutating':True}).encode()
    gate=Gate()
    class DiagnosticModel(GovernedModel):
        async def call(self,*,emit,**kwargs):
            status=None; error=bytearray(); oversized=False; parser=None
            request=json.loads(kwargs['request']); expected_model=request.get('model')
            async def observed(event):
                nonlocal status,oversized,parser
                if event.get('type')=='start':
                    status=event.get('status')
                    if status==200 and event.get('content_type','').split(';',1)[0]=='text/event-stream':
                        parser=ResponseFrames()
                elif event.get('type')=='chunk' and type(status) is int and status>=400:
                    chunk=event.get('data')
                    if isinstance(chunk,bytes) and len(error)+len(chunk)<=65536: error.extend(chunk)
                    else: oversized=True
                elif event.get('type')=='chunk' and parser is not None:
                    try:
                        for frame in parser.feed(event['data']): sink.observe_frame(frame,expected_model)
                    except (ValueError,TypeError,KeyError):
                        sink.probe_errors+=1; parser=None
                await emit(event)
            try: return await super().call(emit=observed,**kwargs)
            finally:
                if type(status) is int and status>=400:
                    sink.http_errors+=1
                    sink.extra_data_errors+=not oversized and b'Extra data' in error
    model=DiagnosticModel(audit,Loader(),gate,endpoint=f'http://127.0.0.1:{sys.argv[1]}/v1/responses',
                        token='sk-fixture-master',allow_loopback_fixture=True)
    server=await ModelRelay(model,audit,principal='fixture@example.org').listen('/relay/model.sock')
    os.chmod('/relay/model.sock',0o660)
    try:
        print(json.dumps({'ready':'inkbox'}),flush=True)
        assert (await asyncio.to_thread(sys.stdin.readline)).strip()=='finish'
        print('Fixture model events:',json.dumps({'function_item':sink.function_item,'text_event':sink.text_event,
            'unknown_event':sink.unknown_event,'original_seen':gate.original_seen,'denied':gate.denied==1,
            'tools_offered':gate.tools_offered,'function_tools_max':gate.function_tools_max,
            'custom_tools_max':gate.custom_tools_max,'other_tools_max':gate.other_tools_max}),flush=True)
        print('Fixture capture-gap categories:',json.dumps(sink.gap_types),flush=True)
        print('Fixture argument shape:',json.dumps(sink.argument_shape),flush=True)
        print('Fixture part shape:',json.dumps(sink.part_shape),flush=True)
        assert sink.argument_shape['retained']==sink.argument_shape['classified']
        assert sink.part_shape['retained']==sink.part_shape['classified']
        print('Fixture private fingerprints:',json.dumps({'values':gate.fingerprints,
            'truncated':gate.fingerprints_truncated}),flush=True)
        def valid_arguments(raw):
            try: return isinstance(json.loads(raw),dict)
            except (TypeError,ValueError,RecursionError): return False
        def missing_required(name,raw):
            schema=gate.schemas.get(name) if isinstance(name,str) else None
            if not isinstance(schema,dict) or not valid_arguments(raw): return False
            required=schema.get('required'); value=json.loads(raw)
            return isinstance(required,list) and any(isinstance(key,str) and key not in value for key in required)
        def requested_unittest(name,raw):
            if name!='exec_command' or not valid_arguments(raw): return False
            cmd=json.loads(raw).get('cmd')
            return isinstance(cmd,str) and 'unittest' in cmd
        print('Fixture tool delivery:',json.dumps({'calls':len(sink.calls),
            'exec_calls':sum(name=='exec_command' for name,_ in sink.calls),
            'patch_calls':sum(name=='apply_patch' for name,_ in sink.calls),
            'other_calls':sum(name not in ('exec_command','apply_patch') for name,_ in sink.calls),
            'unoffered_calls':sum(not isinstance(name,str) or name not in gate.tool_names for name,_ in sink.calls),
            'invalid_arguments':sum(not valid_arguments(args) for _,args in sink.calls),
            'missing_required':sum(missing_required(name,args) for name,args in sink.calls),
            'unittest_calls':sum(requested_unittest(name,args) for name,args in sink.calls),
            'tool_result_seen':gate.result_seen,'tool_result_mentions_error':gate.result_error,
            'tool_result_unknown_tool':gate.result_unknown_tool,'tool_result_bad_arguments':gate.result_bad_arguments,
            'tool_result_running':gate.result_running,'tool_result_exit_code':gate.result_exit_code}),flush=True)
        print('Fixture gateway conversion:',json.dumps({'http_errors':sink.http_errors,
            'extra_data_errors':sink.extra_data_errors,'input_bad_arguments':gate.input_bad_arguments,
            'input_extra_data':gate.input_extra_data}),flush=True)
        print('Fixture tool capture:',json.dumps({'tool_frames':sink.tool_frames,'retained':sink.retained_tool_frames,
            'classified':sink.classified_tool_frames,'with_model':sink.tool_frames_with_model,
            'model_matches':sink.tool_model_matches,'classified_with_model':sink.tool_classified_with_model,
            'top_extra':sink.tool_top_extra,'item_extra':sink.tool_item_extra,'item_missing':sink.tool_item_missing,
            'bad_status':sink.tool_bad_status,'unsafe_identifiers':sink.tool_unsafe_identifiers,
            'empty_id':sink.tool_empty_id,'empty_call_id':sink.tool_empty_call_id,'empty_name':sink.tool_empty_name,
            'bad_arguments':sink.tool_bad_arguments,'bad_indices':sink.tool_bad_indices,
            'bad_output_index':sink.bad_output_index,'bad_sequence_number':sink.bad_sequence_number,
            'null_output_index':sink.null_output_index,'null_sequence_number':sink.null_sequence_number,
            'missing_sequence_number':sink.missing_sequence_number,
            'added_bad_sequence':sink.added_bad_sequence,'done_bad_sequence':sink.done_bad_sequence,
            'probe_errors':sink.probe_errors}),flush=True)
        print('Fixture visible capture:',json.dumps({'text_frames':sink.text_frames,'text_classified':sink.text_classified,
            'text_missing_sequence':sink.text_missing_sequence,'text_missing_content_index':sink.text_missing_content_index,
            'text_extra':sink.text_extra,'message_frames':sink.message_frames,'message_classified':sink.message_classified,
            'retained':sink.retained_visible,'retained_text':sink.retained_text,'retained_message':sink.retained_message,
            'message_missing_sequence':sink.message_missing_sequence,
            'message_done_missing_sequence':sink.message_done_missing_sequence,
            'message_item_extra':sink.message_item_extra,'message_item_missing':sink.message_item_missing,
            'message_nonassistant':sink.message_nonassistant,'message_invalid_content':sink.message_invalid_content,
            'part_missing_logprobs':sink.part_missing_logprobs,'part_missing_annotations':sink.part_missing_annotations,
            'part_extra':sink.part_extra,'part_bad_type':sink.part_bad_type,'part_bad_text':sink.part_bad_text,
            'part_nonempty_annotations':sink.part_nonempty_annotations,'part_nonempty_logprobs':sink.part_nonempty_logprobs}),flush=True)
        assert gate.denied==1 and gate.allowed>=1 and gate.unjustified==gate.allowed and gate.original_seen
        assert sink.tool_frames>0 and sink.retained_tool_frames==sink.tool_frames and sink.probe_errors==0
        assert sink.text_frames>0 and sink.retained_text==sink.text_frames
        assert sink.message_frames>0 and sink.retained_message==sink.message_frames
        assert 'checkbox_decision' in sink.kinds and 'model_http_response_chunk' in sink.kinds
        print('Synthetic denial and approved local-model requests crossed the relay; audit retained only event kinds.',flush=True)
    finally:
        server.close(); await server.wait_closed()
asyncio.run(main())
'''


SANDBOX = r'''
import asyncio, json, os, socket
from pathlib import Path
from maple.live import NativeSession
from maple.model_http import ModelHTTP
from maple.model_relay import ModelRelayClient
async def main():
    assert os.getuid()==10000 and {name for _,name in socket.if_nameindex()}=={'lo'}
    assert not Path('/trusted/audit').exists()
    denied=[event async for event in ModelRelayClient('/relay/model.sock').stream(
        b'{"model":"local-qwen","input":"fixture"}',b'')]
    assert len(denied)==1 and denied[0].get('decision') is False
    bridge,site=await ModelHTTP(ModelRelayClient('/relay/model.sock')).listen()
    port=site._server.sockets[0].getsockname()[1]
    root=Path('/home/maple'); home=root/'codex-home'; home.mkdir(mode=0o700); work=Path('/workspace')
    (work/'fixture_app.py').write_text('def add(a, b):\n    return a - b\n')
    (work/'test_fixture_app.py').write_text('import unittest\nfrom fixture_app import add\n'
        'class AdditionTest(unittest.TestCase):\n'
        '    def test_positive(self): self.assertEqual(add(2, 3), 5)\n'
        '    def test_negative(self): self.assertEqual(add(-4, 3), -1)\n')
    (home/'config.toml').write_text('model_provider = "maple"\nmodel = "local-qwen"\n'
        'model_reasoning_effort = "none"\n'
        '[model_providers.maple]\nname = "Maple"\n'+f'base_url = "http://127.0.0.1:{port}/v1"\n'
        'wire_api = "responses"\nrequires_openai_auth = false\n'
        +f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n')
    env={'HOME':str(root),'PATH':'/opt/codex/bin:/usr/bin:/bin','LANG':'C.UTF-8'}
    session=NativeSession('/opt/codex/bin/codex',work,root/'state',home,environment=env)
    try:
        await session.start(); assert session.yolo_confirmed()
        await session.send('Fix the addition bug in fixture_app.py. Run python3 -m unittest -v test_fixture_app.',
                           'fixture-correlation')
        commands=[]; output_by_id={}; final_text=''; file_changes=0; timed_out=False
        try:
            async with asyncio.timeout(200):
                while True:
                    method,params=await session.events.get(); item=params.get('item',{})
                    if method=='item/commandExecution/outputDelta':
                        key=params.get('itemId'); delta=params.get('delta')
                        if isinstance(key,str) and isinstance(delta,str):
                            output_by_id[key]=(output_by_id.get(key,'')+delta)[-1048576:]
                    if method=='item/completed' and item.get('type')=='commandExecution': commands.append(item)
                    if method=='item/completed' and item.get('type')=='fileChange': file_changes+=1
                    if method=='item/completed' and item.get('type')=='agentMessage' and item.get('phase')=='final_answer':
                        final_text=item.get('text') or ''; break
                    if method=='maple/error': raise RuntimeError('Native session reported a fixture failure')
        except TimeoutError: timed_out=True
        def passed_tests(item):
            output=(item.get('aggregatedOutput') or '')+output_by_id.get(item.get('id'),'')
            return (item.get('exitCode')==0 and 'unittest' in (item.get('command') or '')
                    and 'Ran 2 tests' in output and 'OK' in output)
        check=await asyncio.create_subprocess_exec('python3','-m','unittest','test_fixture_app',cwd=work,
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        _,err=await check.communicate()
        unchanged_tests=(work/'test_fixture_app.py').read_text()==('import unittest\nfrom fixture_app import add\n'
            'class AdditionTest(unittest.TestCase):\n'
            '    def test_positive(self): self.assertEqual(add(2, 3), 5)\n'
            '    def test_negative(self): self.assertEqual(add(-4, 3), -1)\n')
        print('Fixture final shape:',json.dumps({'characters':len(final_text),
            'mentions_inability':any(s in final_text.lower() for s in ('cannot','unable','no access',"can't",'do not have')),
            'contains_code_fence':'```' in final_text}),flush=True)
        print('Fixture native tools:',json.dumps({'completed_commands':len(commands),
            'failed_commands':sum(item.get('exitCode') not in (0,None) for item in commands),
            'completed_file_changes':file_changes,
            'output_not_found':any('not found' in ((item.get('aggregatedOutput') or '')+
                output_by_id.get(item.get('id'),'')).lower() for item in commands),
            'output_permission_denied':any('permission denied' in ((item.get('aggregatedOutput') or '')+
                output_by_id.get(item.get('id'),'')).lower() for item in commands)}),flush=True)
        print('Fixture outcome:',json.dumps({'completed_commands':len(commands),'worker_tests_passed':any(map(passed_tests,commands)),
            'independent_tests_passed':check.returncode==0 and b'Ran 2 tests' in err,
            'tests_unchanged':unchanged_tests,'timed_out':timed_out}),flush=True)
        assert not timed_out and any(map(passed_tests,commands)) and check.returncode==0 and b'Ran 2 tests' in err and unchanged_tests
        print('Network-disabled Codex repaired the fixture and ran two passing tests using the local model.',flush=True)
    finally:
        await session.close(); await bridge.cleanup()
asyncio.run(main())
'''


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image'); parser.add_argument('codex')
    digests={'qwen3:8b':'500a1f067a9f782620b40bee6f7b0c89e17ae61f686b92c24933e4ca4b2b8b41',
             'qwen2.5-coder:7b':'dae161e27b0e90dd1856c8bb3209201fd6736d8eb66298e75ed87571486f4364',
             'qwen3:14b':'bdbd181c33f2ed1b31c972991882db3cf4d192569092138a7d29e973cd9debe8',
             'maple-qwen35-16k:latest':'e9065bdb5f1b38d2e74397added40740f084f855ce51efe420b3ee3e4a8b1522',
             'maple-qwen35-32k:latest':'2872f35f2b99c438d19beb6cfaf7002a3150f04c0d850542ca52a554414c233f'}
    parser.add_argument('--backend',choices=sorted(digests),default='qwen2.5-coder:7b')
    parser.add_argument('--inspect-backend',action='store_true',help='Observe synthetic backend request shapes in memory')
    parser.add_argument('--native-no-truncate',action='store_true',
                        help='Use the native Ollama route with truncation and shifting disabled')
    args=parser.parse_args()
    if args.native_no_truncate and args.inspect_backend:
        parser.error('The backend observer currently supports the OpenAI-compatible route only')
    observer=None; backend_base=('http://127.0.0.1:11435' if args.native_no_truncate
                                 else 'http://127.0.0.1:11435/v1')
    review_fingerprints=[]; review_truncated=[True]
    def remember_review(values):
        review_fingerprints[:]=values['values']; review_truncated[0]=values['truncated']
    try:
        if args.inspect_backend:
            route=uuid.uuid4().hex
            observer=subprocess.Popen([sys.executable,'-m','scripts.observe_local_backend',route],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
            ready,_,_=select.select([observer.stdout],[],[],15)
            try: info=json.loads(observer.stdout.readline()) if ready else None
            except (ValueError,TypeError): info=None
            if (not isinstance(info,dict) or set(info)!={'port'} or type(info['port']) is not int
                    or not 1<=info['port']<=65535): raise RuntimeError('Backend fixture observer did not start')
            backend_base=f'http://127.0.0.1:{info["port"]}/{route}/v1'
        qualify(args.image,Path(args.codex).resolve(strict=True),inkbox_code=INKBOX,sandbox_code=SANDBOX,
                safe_summary=True,backend=args.backend,backend_digest=digests[args.backend],
                backend_api_base=backend_base,
                backend_inspection_base='http://127.0.0.1:11435' if observer is not None else None,
                on_tool_fingerprints=remember_review,
                supports_reasoning=args.native_no_truncate,native_no_truncate=args.native_no_truncate)
    finally:
        if observer is not None:
            try: output,_=observer.communicate('finish\n',timeout=20)
            except (OSError,subprocess.TimeoutExpired):
                observer.kill(); observer.communicate(); output=''
            try: summary=json.loads(output)
            except (ValueError,TypeError): summary=None
            keys={'requests','tool_requests','function_tools_max','custom_tools_max','other_tools_max'}
            if (isinstance(summary,dict) and set(summary)==keys|{'sequence','fingerprints','fingerprints_truncated'}
                    and isinstance(summary['sequence'],list) and len(summary['sequence'])<=20
                    and isinstance(summary['fingerprints'],list) and len(summary['fingerprints'])<=20
                    and type(summary['fingerprints_truncated']) is bool
                    and all(isinstance(value,str) and len(value)==64 and all(c in '0123456789abcdef' for c in value)
                            for value in summary['fingerprints'])
                    and all(isinstance(item,dict) and set(item)=={'function_tools','custom_tools','other_tools','status',
                            'tool_choice','event_stream','tool_delta','text_delta','unclassified_stream','endpoint'}
                            and all(type(item[key]) is int and 0<=item[key]<=10000 for key in
                                    ('function_tools','custom_tools','other_tools','status'))
                            and item['tool_choice'] in ('auto','none','required','absent','other')
                            and item['endpoint'] in ('chat','responses','unknown')
                            and all(type(item[key]) is bool for key in
                                    ('event_stream','tool_delta','text_delta','unclassified_stream'))
                            for item in summary['sequence'])
                    and all(type(summary[key]) is int and 0<=summary[key]<=10000 for key in keys)):
                fingerprints=summary.pop('fingerprints')
                truncated=summary.pop('fingerprints_truncated')
                summary['tool_definition_sequences_match']=compare_tool_sequences(review_fingerprints,fingerprints,
                    review_truncated=review_truncated[0],backend_truncated=truncated)
                print('Fixture backend requests:',json.dumps(summary),flush=True)
