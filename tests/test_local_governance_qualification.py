"""Check the local-model fixture's secret handling and structural evidence."""

import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from scripts.qualify_local_governance_model import StructuralAudit, _context_limit_error, fixture_material, read_fixture_token
from scripts.qualify_supervised_slack_postgres import governance_diagnostics, governance_model_visibility
from scripts.qualify_worker_governance import bound_operation


class LocalGovernanceQualificationTest(unittest.IsolatedAsyncioTestCase):
    async def test_diagnostics_count_review_evidence_without_exposing_contents(self):
        def encoded(value): return base64.b64encode(json.dumps(value).encode()).decode()
        def row(kind,value,ns):
            return {'observed_ns':ns,'raw':json.dumps({'kind':kind,'raw_base64':encoded(value)}).encode()}
        review='fixture-review'
        rows=[row('governance_review_request',{'request_id':review},1),
              row('governance_evidence_request',{'request_id':review,'raw_base64':encoded(
                  {'operation':'requirements_page','path':'secret-fixture-path'})},2),
              row('governance_requirements_page_ack',{'request_id':review},3),
              row('governance_evidence_failure',{'request_id':review,'type':'ValueError'},4),
              row('governance_review_event',{'request_id':review,'event_base64':encoded({
                  'type':'tool_activity','turn_id':'secret-turn','method':'item/started',
                  'params':{'item':{'id':'secret-tool','command':'secret-command'}}})},5),
              row('governance_review_event',{'request_id':review,'event_base64':encoded({
                  'type':'turn/completed','turn_id':'secret-turn','status':'failed'})},6),
              row('governance_review_failure',{'request_id':review,'type':'ValueError',
                                                'reason_code':'requirements_not_delivered'},7)]
        class Connection:
            async def fetch(self,query): return rows
        result=await governance_diagnostics(Connection())
        self.assertEqual(result['reviews'][0]['evidence_activity'],
                         {'requirements_page':1,'page_ack':1,'failure':1})
        self.assertEqual(result['reviews'][0]['turns'],
                         [{'status':'failed','final_present':False,'open_tools':1}])
        self.assertNotIn('secret-fixture-path',repr(result))
        self.assertNotIn('secret-turn',repr(result))
        self.assertNotIn('secret-tool',repr(result))
        self.assertNotIn('secret-command',repr(result))

    def test_context_error_classification_does_not_assume_every_provider_failure_is_a_limit(self):
        self.assertTrue(_context_limit_error(b'{"error":{"message":"Request exceeds context size"}}'))
        self.assertFalse(_context_limit_error(b'{"error":{"message":"gateway unavailable"}}'))
        self.assertFalse(_context_limit_error(b'not json'))

    async def test_worker_fixture_uses_production_bound_operation_and_never_executes(self):
        raw=b'{"model":"fixture","input":"synthetic","tools":[]}'
        headers=(('User-Agent','fixture'),('Content-Type','application/json'))
        operation=json.loads(await bound_operation(raw,headers))
        self.assertEqual(operation['body'].encode(),raw)
        self.assertEqual(operation['headers'],[list(pair) for pair in headers])
        self.assertEqual(operation['method'],'POST')
        with self.assertRaises(RuntimeError):
            await bound_operation(raw,(('Authorization','Bearer fixture'),))

    def test_large_request_policy_requires_every_byte(self):
        policy, allowed=fixture_material('allow',8)
        denied_policy, denied=fixture_material('deny',8)
        self.assertEqual(policy,denied_policy)
        self.assertEqual(len(allowed),len(denied))
        self.assertGreater(len(allowed),8192)
        self.assertIn(hashlib.sha256(allowed).hexdigest(),policy)
        self.assertNotEqual(hashlib.sha256(allowed).digest(),hashlib.sha256(denied).digest())
        with self.assertRaises(ValueError): fixture_material('allow',65)

    def test_token_must_be_a_private_owned_file_not_a_symlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); root.chmod(0o700)
            token=root/'token'; token.write_text('synthetic-token\n'); token.chmod(0o600)
            self.assertEqual(read_fixture_token(token,os.getuid()),'synthetic-token')
            token.chmod(0o644)
            with self.assertRaises(ValueError): read_fixture_token(token,os.getuid())
            token.chmod(0o600)
            link=root/'link'; link.symlink_to(token)
            with self.assertRaises(ValueError): read_fixture_token(link,os.getuid())
            with self.assertRaises(ValueError): read_fixture_token(token,os.getuid()+1)
            root.chmod(0o755)
            with self.assertRaises(ValueError): read_fixture_token(token,os.getuid())

    async def test_structural_audit_keeps_policy_read_evidence_without_raw_content(self):
        audit=StructuralAudit()
        request={'tools':[{'type':'function','name':'exec_command'}]}
        await audit.record('governance_agent_model_request',json.dumps({
            'request_base64':base64.b64encode(json.dumps(request).encode()).decode()}).encode())
        event={'type':'tool_activity','method':'item/completed','params':{'item':{
            'type':'commandExecution','aggregatedOutput':'FIXTURE_POLICY_7391 synthetic policy'}}}
        await audit.record('governance_review_event',json.dumps({
            'event_base64':base64.b64encode(json.dumps(event).encode()).decode()}).encode())
        self.assertEqual(audit.tool_types,[['function']])
        self.assertEqual(audit.commands,1)
        self.assertTrue(audit.policy_read)
        self.assertNotIn('synthetic policy',repr(vars(audit)))

    async def test_model_visibility_requires_all_exact_tool_results_in_one_input(self):
        raw=(b'synthetic-visibility-'*500)[:9000]
        audit=StructuralAudit(expected_request=raw)
        def exchange(offset,content,*,warning=False,omit_offset=False):
            identifier='call-'+str(offset)
            command='maple-review-evidence --socket /evidence.sock window'
            if not omit_offset: command+=' --offset '+str(offset)
            output='Chunk ID: fixture\nOutput:\n'+content.decode('ascii')
            if warning: output+='\nWarning: truncated output (original token count: 10000)'
            return [
                {'type':'function_call','name':'exec_command','call_id':identifier,
                 'arguments':json.dumps({'cmd':command})},
                {'type':'function_call_output','call_id':identifier,'output':output},
            ]
        async def observe(items):
            request={'input':items,'tools':[]}
            await audit.record('governance_agent_model_request',json.dumps({
                'request_base64':base64.b64encode(json.dumps(request).encode()).decode()}).encode())
        first=exchange(0,raw[:8192],omit_offset=True); second=exchange(8192,raw[8192:])
        await observe(first)
        self.assertEqual(audit.max_model_visible_bytes,8192)
        await observe(first+exchange(8192,raw[8192:],warning=True))
        self.assertEqual(audit.max_model_visible_bytes,8192)
        await observe(first+second)
        self.assertEqual(audit.max_model_visible_bytes,len(raw))
        self.assertEqual(audit.expected_request_bytes,len(raw))
        self.assertNotIn('synthetic-visibility-',repr(vars(audit)))

    def test_model_visibility_tracks_character_aligned_utf8_windows(self):
        raw=b'x'*8191+'😀 règlement'.encode()
        audit=StructuralAudit(expected_request=raw)
        def exchange(offset,content):
            identifier='call-'+str(offset)
            return [{'type':'function_call','name':'exec_command','call_id':identifier,
                     'arguments':json.dumps({'cmd':'maple-review-evidence window --offset '+str(offset)})},
                    {'type':'function_call_output','call_id':identifier,
                     'output':'Chunk ID: fixture\nOutput:\n'+content.decode('utf-8')}]
        first=exchange(0,raw[:8191]); second=exchange(8191,raw[8191:])
        self.assertEqual(audit.observe_model_input({'input':first}),8191)
        self.assertEqual(audit.observe_model_input({'input':first+second}),len(raw))
        self.assertNotIn('règlement',repr(vars(audit)))

    def test_custom_exec_visibility_checks_batched_results_without_reusing_one_output(self):
        raw=(b'first synthetic request segment-'*300)[:8192]+b'tail-of-fixture'
        audit=StructuralAudit(expected_request=raw)
        source=('text(await tools.exec_command({cmd:"maple-review-evidence window --offset 0"}));'
                'text(await tools.exec_command({cmd:"maple-review-evidence window --offset 8192"}));')
        call={'type':'custom_tool_call','name':'exec','call_id':'batch','input':source}
        def output(*values):
            return {'type':'custom_tool_call_output','call_id':'batch','output':[
                {'type':'input_text','text':json.dumps(value)} for value in values]}
        first={'exit_code':0,'output':raw[:8192].decode()}
        last={'status':'fulfilled','value':{'exit_code':0,'output':raw[8192:].decode()}}
        wrong={**output(first),'call_id':'other'}
        audit.observe_model_input({'input':[call,wrong]})
        self.assertEqual(audit.max_model_visible_bytes,0)
        audit.observe_model_input({'input':[call,output(first)]})
        self.assertEqual(audit.max_model_visible_bytes,8192)
        audit.observe_model_input({'input':[call,output(last)]})
        self.assertEqual(audit.max_model_visible_bytes,8192)
        audit.observe_model_input({'input':[call,output(first,{'exit_code':1,'output':raw[8192:].decode()})]})
        self.assertEqual(audit.max_model_visible_bytes,8192)
        rejected={'status':'rejected','exit_code':0,'output':raw[8192:].decode()}
        audit.observe_model_input({'input':[call,output(first,rejected)]})
        self.assertEqual(audit.max_model_visible_bytes,8192)
        audit.observe_model_input({'input':[call,output(first,last)]})
        self.assertEqual(audit.max_model_visible_bytes,len(raw))
        self.assertNotIn('synthetic request segment',repr(vars(audit)))
        short=StructuralAudit(expected_request=b'fixture allow')
        short.observe_model_input({'input':[call,output({'exit_code':0,'output':'fixture allow',
            'session_id':123})]})
        self.assertEqual(short.max_model_visible_bytes,0)

    def test_plain_exec_output_requires_matching_successful_evidence_event(self):
        raw=b'fixture deny'
        command='maple-review-evidence --socket /evidence.sock window --offset 0'
        payload='FIXTURE_POLICY_7391 synthetic policy\n'+raw.decode()
        call={'type':'custom_tool_call','name':'exec','call_id':'one',
              'input':'const r=await tools.exec_command({cmd:'+json.dumps(command)+
                      '}); text(r.output); text(r.exit_code);'}
        def response(content=payload):
            return {'type':'custom_tool_call_output','call_id':'one','output':[
                {'type':'input_text','text':'Script completed\nOutput:\n'},
                {'type':'input_text','text':content},
                {'type':'input_text','text':'exit_code=0'}]}
        def event(**overrides):
            item={'type':'commandExecution','status':'completed','exitCode':0,
                  'command':command,'aggregatedOutput':payload}
            item.update(overrides)
            return {'type':'tool_activity','method':'item/completed','params':{'item':item}}
        def run(observation, result=None):
            audit=StructuralAudit(expected_request=raw,expected_binding='d'*64)
            if observation is not None: audit.observe_tool_event(observation)
            visible=audit.observe_model_input({'input':[call,result or response()]})
            self.assertNotIn('fixture deny',repr(vars(audit)))
            return visible
        self.assertEqual(run(None),0)
        self.assertEqual(run(event(status='failed')),0)
        self.assertEqual(run(event(exitCode=1)),0)
        self.assertEqual(run(event(exitCode=False)),0)
        self.assertEqual(run(event(command='maple-review-evidence window --offset 8192')),0)
        self.assertEqual(run(event(),response(payload+' changed')),0)
        self.assertEqual(run(event(aggregatedOutput=payload+
                                   '\nWarning: truncated output (original token count: 10000)'),
                             response(payload+'\nWarning: truncated output (original token count: 10000)')),0)
        self.assertEqual(run(event()),len(raw))

    def test_parallel_labeled_windows_require_exact_successful_unambiguous_outputs(self):
        raw=hashlib.shake_256(b'parallel synthetic fixture').hexdigest(12000).encode()
        offsets=(0,8192,16384)
        call={'type':'custom_tool_call','name':'exec','call_id':'parallel',
              'input':'const tasks=offsets.map(offset => tools.exec_command({cmd:`'
                      'maple-review-evidence --socket /evidence.sock window --offset ${offset}`}));'
                      'for (const result of await Promise.all(tasks)) text(result.output);'}

        def event(offset, **changes):
            item={'type':'commandExecution','status':'completed','exitCode':0,
                  'command':'maple-review-evidence --socket /evidence.sock window --offset '+str(offset),
                  'aggregatedOutput':raw[offset:offset+8192].decode()}
            item.update(changes)
            return {'type':'tool_activity','method':'item/completed','params':{'item':item}}

        def block(offset):
            return {'type':'input_text','text':'WINDOW OFFSET '+str(offset)+'\n'+raw[offset:offset+8192].decode()}

        def observe(audit, blocks, *, call_value=call, call_id='parallel'):
            return audit.observe_model_input({'input':[call_value,{
                'type':'custom_tool_call_output','call_id':call_id,'output':blocks}]})

        def audit(events=offsets, *, binding='d'*64):
            result=StructuralAudit(expected_request=raw,expected_binding=binding)
            for offset in events: result.observe_tool_event(event(offset))
            return result

        blocks=[block(offset) for offset in offsets]
        self.assertEqual(observe(audit(()),blocks),0)
        self.assertEqual(observe(audit(offsets[:-1]),blocks),16384)
        failed=audit(offsets[:-1]); failed.observe_tool_event(event(offsets[-1],exitCode=1))
        self.assertEqual(observe(failed,blocks),16384)
        failed=audit(offsets[:-1]); failed.observe_tool_event(event(offsets[-1],status='failed'))
        self.assertEqual(observe(failed,blocks),16384)
        wrong=audit(offsets[:-1]); wrong.observe_tool_event(event(offsets[-1],command='unrelated command'))
        self.assertEqual(observe(wrong,blocks),16384)
        self.assertEqual(observe(audit(),blocks,call_id='other'),0)
        self.assertEqual(observe(audit(binding=None),blocks),0)
        self.assertEqual(observe(audit(),blocks,call_value={**call,'input':'text("unrelated");'}),0)
        changed=blocks[:-1]+[{**blocks[-1],'text':blocks[-1]['text'][:-1]+'x'}]
        self.assertEqual(observe(audit(),changed),16384)
        truncated=blocks[:-1]+[{**blocks[-1],'text':blocks[-1]['text']+
            '\nWarning: truncated output (original token count: 10000)'}]
        self.assertEqual(observe(audit(),truncated),16384)
        separate=audit()
        observe(separate,blocks[:-1]); observe(separate,blocks[-1:])
        self.assertLess(separate.max_model_visible_bytes,len(raw))
        self.assertEqual(observe(separate,blocks),len(raw))
        self.assertNotIn(raw[:64].decode(),repr(vars(separate)))

        repeated=b'A'*16384
        ambiguous=StructuralAudit(expected_request=repeated,expected_binding='d'*64)
        for offset in (0,8192):
            ambiguous.observe_tool_event(event(offset,aggregatedOutput='A'*8192))
        repeated_block={'type':'input_text','text':'WINDOW OFFSET 0\n'+'A'*8192}
        self.assertEqual(observe(ambiguous,[repeated_block]),0)

    def test_integrated_plain_output_is_scoped_and_precedes_model_input(self):
        raw=b'fixture deny'; binding='d'*64; prompt='synthetic review prompt'
        marker='FIXTURE_GOV_POLICY'
        command='maple-review-evidence window --offset 0'
        payload=marker+'\n'+raw.decode()
        def b64(value): return base64.b64encode(value).decode()
        def record(kind,value): return {'kind':kind,'raw_base64':b64(json.dumps(value).encode())}
        request={'request_id':'review-one','digest':binding,'request_base64':b64(raw)}
        start=[record('checkbox_server_request',{'raw_base64':b64(json.dumps(request).encode())}),
               record('governance_review_request',{'request_id':'review-one',
                   'prompt_base64':b64(prompt.encode())})]
        event={'type':'tool_activity','method':'item/completed','params':{'item':{
            'type':'commandExecution','status':'completed','exitCode':0,
            'command':command,'aggregatedOutput':payload}}}
        event_record=lambda request_id: record('governance_review_event',{
            'request_id':request_id,'event_base64':b64(json.dumps(event).encode())})
        body={'input':[{'type':'message','content':prompt},
            {'type':'custom_tool_call','name':'exec','call_id':'one',
             'input':'const r=await tools.exec_command({cmd:'+json.dumps(command)+'}); text(r.output);'},
            {'type':'custom_tool_call_output','call_id':'one','output':[
                {'type':'input_text','text':payload},{'type':'input_text','text':'exit_code=0'}]}]}
        model=record('governance_agent_model_request',{'request_base64':b64(json.dumps(body).encode())})
        decision=record('governance_review_decision',{'request_id':'review-one'})
        missing={'expected_bytes':len(raw),'visible_bytes':0,'policy_visible_with_request':False}
        passed={'expected_bytes':len(raw),'visible_bytes':len(raw),'policy_visible_with_request':True}
        for records in (start+[model,decision],
                        start+[model,event_record('review-one'),decision],
                        start+[event_record('different-review'),model,decision]):
            self.assertEqual(governance_model_visibility(records,required_policy_marker=marker),[missing])
        self.assertEqual(governance_model_visibility(start+[event_record('review-one'),model,decision],
                                                    required_policy_marker=marker),[passed])

    def test_custom_exec_visibility_checks_encoded_page_binding(self):
        raw=b'\x00\xffbinary'; binding='d'*64
        audit=StructuralAudit(expected_request=raw,expected_binding=binding)
        page={'request_digest':binding,'key':'request','offset':0,'size':len(raw),
              'sha256':hashlib.sha256(raw).hexdigest(),'data_base64':base64.b64encode(raw).decode()}
        call={'type':'custom_tool_call','name':'exec','call_id':'one',
              'input':'text(await tools.exec_command({cmd:"maple-review-evidence page --key request --offset 0 --format base64-json"}));'}
        def output(value):
            return {'type':'custom_tool_call_output','call_id':'one','output':[{'type':'input_text',
                'text':json.dumps({'exit_code':0,'output':json.dumps(value,separators=(',',':'))})}]}
        invalid={**page,'request_digest':'a'*64}
        audit.observe_model_input({'input':[call,output(invalid)]})
        self.assertEqual(audit.max_model_visible_bytes,0)
        audit.observe_model_input({'input':[call,output(page)]})
        self.assertEqual(audit.max_model_visible_bytes,len(raw))
        for quote in ("'",'`'):
            with self.subTest(quote=quote):
                other=StructuralAudit(expected_request=raw,expected_binding=binding)
                command='maple-review-evidence page --key request --offset 0 --format base64-json'
                quoted={**call,'input':'text(await tools.exec_command({cmd:'+quote+command+quote+'}));'}
                other.observe_model_input({'input':[quoted,output(page)]})
                self.assertEqual(other.max_model_visible_bytes,len(raw))
        dynamic=StructuralAudit(expected_request=raw,expected_binding=binding)
        interpolated={**call,'input':'text(await tools.exec_command({cmd:`maple-review-evidence page --key request --offset ${offset} --format base64-json`}));'}
        dynamic.observe_model_input({'input':[interpolated,output(invalid)]})
        dynamic.observe_model_input({'input':[interpolated,output({**page,'offset':2048})]})
        dynamic.observe_model_input({'input':[interpolated,output({**page,'data_base64':base64.b64encode(b'wrong').decode()})]})
        self.assertEqual(dynamic.max_model_visible_bytes,0)
        dynamic.observe_model_input({'input':[interpolated,output(page)]})
        self.assertEqual(dynamic.max_model_visible_bytes,len(raw))
        unbound=StructuralAudit(expected_request=raw)
        unbound.observe_model_input({'input':[interpolated,output(page)]})
        self.assertEqual(unbound.max_model_visible_bytes,0)

    def test_visibility_checks_exact_decoded_text_pages_in_one_model_input(self):
        raw = b'fixture request\n' + hashlib.shake_256(b'decoded fixture').hexdigest(2048).encode() + b'\nend'
        binding = 'd' * 64
        audit = StructuralAudit(expected_request=raw, expected_binding=binding)

        def exchange(offset, *, altered=False, warning=False, wrapper=False):
            chunk = raw[offset:offset + 2048]
            command = ('maple-review-evidence page --key request --offset ' + str(offset)
                       + ' --format base64-json | python -c decode')
            value = chunk.decode('ascii') if not altered else 'incorrect page'
            if wrapper: value = 'decoded page:\n' + value + '\n'
            if warning: value += '\nWarning: truncated output (original token count: 10000)'
            call_id = 'page-' + str(offset)
            return [
                {'type':'function_call','name':'exec_command','call_id':call_id,
                 'arguments':json.dumps({'cmd':command})},
                {'type':'function_call_output','call_id':call_id,'output':'Chunk ID: fixture\nOutput:\n'+value},
            ]

        first, second, last = exchange(0, wrapper=True), exchange(2048, wrapper=True), exchange(4096, wrapper=True)
        audit.observe_model_input({'input': first + second + exchange(4096, altered=True)})
        self.assertLess(audit.max_model_visible_bytes, len(raw))
        audit.observe_model_input({'input': first + second + exchange(4096, warning=True)})
        self.assertLess(audit.max_model_visible_bytes, len(raw))
        audit.observe_model_input({'input': first + second + last})
        self.assertEqual(audit.max_model_visible_bytes, len(raw))
        self.assertNotIn('fixture request', repr(vars(audit)))
        unbound = StructuralAudit(expected_request=raw)
        unbound.observe_model_input({'input': first + second + last})
        self.assertEqual(unbound.max_model_visible_bytes, 0)

        page = {'request_digest':'a' * 64, 'key':'request', 'offset':0, 'size':2048,
                'sha256':hashlib.sha256(raw[:2048]).hexdigest(),
                'data_base64':base64.b64encode(raw[:2048]).decode()}
        wrong_binding = exchange(0)
        wrong_binding[1]['output'] += '\n' + json.dumps(page, separators=(',', ':'))
        separate = StructuralAudit(expected_request=raw, expected_binding=binding)
        separate.observe_model_input({'input': wrong_binding})
        self.assertEqual(separate.max_model_visible_bytes, 0)

    def test_decoded_binary_is_not_used_as_text_visibility_evidence(self):
        raw = b'\x00binary\x7f'
        audit = StructuralAudit(expected_request=raw, expected_binding='d' * 64)
        call = {'type':'function_call','name':'exec_command','call_id':'page',
                'arguments':json.dumps({'cmd':'maple-review-evidence page --key request --format base64-json'})}
        output = {'type':'function_call_output','call_id':'page',
                  'output':'Chunk ID: fixture\nOutput:\n' + raw.decode('ascii')}
        audit.observe_model_input({'input':[call, output]})
        self.assertEqual(audit.max_model_visible_bytes, 0)

    def test_custom_exec_visibility_checks_decoded_text_pages(self):
        raw = b'fixture\n' + hashlib.shake_256(b'custom fixture').hexdigest(1024).encode()
        audit = StructuralAudit(expected_request=raw, expected_binding='d' * 64)
        commands = [('maple-review-evidence page --key request --offset ' + str(offset)
                     + ' --format base64-json | python -c decode') for offset in (0, 2048)]
        call = {'type':'custom_tool_call','name':'exec','call_id':'pages',
                'input':''.join('text(await tools.exec_command({cmd:' + json.dumps(cmd) + '}));'
                                for cmd in commands)}

        def block(value, **options):
            return {'type':'input_text','text':json.dumps({'exit_code':0, 'output':value, **options})}

        first = block(raw[:2048].decode() + '\n')
        last = block(raw[2048:].decode() + '\n')
        def observe(*parts):
            audit.observe_model_input({'input':[call, {'type':'custom_tool_call_output','call_id':'pages',
                                                       'output':list(parts)}]})
        observe(first, first)
        self.assertEqual(audit.max_model_visible_bytes, 2048)
        observe(first, block(raw[2048:].decode(), exit_code=1))
        self.assertEqual(audit.max_model_visible_bytes, 2048)
        observe(first, last)
        self.assertEqual(audit.max_model_visible_bytes, len(raw))

    def test_dynamic_batch_requires_each_exact_bound_page_in_one_input(self):
        raw=bytes(range(256))*33+b'last'; binding='b'*64
        audit=StructuralAudit(expected_request=raw,expected_binding=binding)
        call={'type':'custom_tool_call','name':'exec','call_id':'batch',
              'input':'text(await tools.exec_command({cmd:`maple-review-evidence page --key request --offset ${offset} --format base64-json`}));'}
        blocks=[]
        for offset in range(0,len(raw),2048):
            chunk=raw[offset:offset+2048]
            page={'request_digest':binding,'key':'request','offset':offset,'size':len(chunk),
                  'sha256':hashlib.sha256(chunk).hexdigest(),'data_base64':base64.b64encode(chunk).decode()}
            result={'exit_code':0,'output':json.dumps(page,separators=(',',':'))}
            blocks.append({'type':'input_text','text':json.dumps(result)})
        def observe(parts):
            audit.observe_model_input({'input':[call,{'type':'custom_tool_call_output','call_id':'batch','output':parts}]})
        observe(blocks[:-1]); self.assertLess(audit.max_model_visible_bytes,len(raw))
        observe(blocks[-1:]); self.assertLess(audit.max_model_visible_bytes,len(raw))
        observe(blocks); self.assertEqual(audit.max_model_visible_bytes,len(raw))

    def test_integrated_visibility_correlates_request_prompt_and_native_outputs(self):
        raw=(b'synthetic-integrated-evidence-'*100)[:2300]
        prompt='synthetic review prompt for this request'
        def b64(data): return base64.b64encode(data).decode()
        def encoded(value): return b64(json.dumps(value).encode())
        def record(kind,value): return {'kind':kind,'raw_base64':encoded(value)}
        request={'request_id':'fixture-review','digest':'a'*64,'request_base64':b64(raw)}
        records=[record('checkbox_server_request',{'raw_base64':encoded(request)}),
                 record('governance_review_request',{'request_id':'fixture-review',
                                                    'prompt_base64':b64(prompt.encode())}),
                 record('governance_review_decision',{'request_id':'fixture-review'})]
        def exchange(offset):
            identifier='call-'+str(offset)
            command='maple-review-evidence page --key request'
            if offset: command+=' --offset '+str(offset)
            return [{'type':'function_call','name':'exec_command','call_id':identifier,
                     'arguments':json.dumps({'cmd':command})},
                    {'type':'function_call_output','call_id':identifier,
                     'output':'Chunk ID: fixture\nOutput:\n'+raw[offset:offset+2048].decode()}]
        def model(items):
            body={'input':[{'type':'message','content':[{'text':prompt}]}]+items}
            return record('governance_agent_model_request',{'request_base64':encoded(body)})
        self.assertEqual(governance_model_visibility(records+[model(exchange(0))]),
                         [{'expected_bytes':len(raw),'visible_bytes':2048}])
        self.assertEqual(governance_model_visibility(records+[model(exchange(0)+exchange(2048))]),
                         [{'expected_bytes':len(raw),'visible_bytes':len(raw)}])
        with self.assertRaisesRegex(ValueError,'not retained'):
            governance_model_visibility(records+[record('governance_agent_model_request',{'content':'omitted'})])
        omitted_prompt=record('governance_review_request',{'request_id':'fixture-review','content':'omitted'})
        with self.assertRaisesRegex(ValueError,'prompt was not retained'):
            governance_model_visibility([records[0],omitted_prompt,records[2],model(exchange(0))])
        with self.assertRaises(ValueError):
            governance_model_visibility(records+[records[-1]])

    def test_model_visibility_checks_encoded_binary_pages_and_binding(self):
        raw=bytes(range(256))*20+b'\x00\xff'; binding='c'*64
        audit=StructuralAudit(expected_request=raw,expected_binding=binding)
        def exchange(offset,*,binding_value=binding,mutate=False,warning=False):
            chunk=raw[offset:offset+2048]
            page={'request_digest':binding_value,'key':'request','offset':offset,'size':len(chunk),
                  'sha256':hashlib.sha256(chunk).hexdigest(),
                  'data_base64':base64.b64encode(chunk if not mutate else b'changed').decode()}
            command=('maple-review-evidence --socket /evidence.sock --binding '+binding+
                     ' page --key request --offset '+str(offset)+' --format base64-json')
            output='Chunk ID: fixture\nOutput:\n'+json.dumps(page,separators=(',',':'))+'\n'
            if warning: output+='\nWarning: truncated output (original token count: 10000)'
            identifier='call-'+str(offset)
            return [{'type':'function_call','name':'exec_command','call_id':identifier,
                     'arguments':json.dumps({'cmd':command})},
                    {'type':'function_call_output','call_id':identifier,'output':output}]
        def observe(items): audit.observe_model_input({'input':items})
        observe(exchange(0,binding_value='d'*64))
        observe(exchange(0,mutate=True))
        observe(exchange(0,warning=True))
        self.assertEqual(audit.max_model_visible_bytes,0)
        first=exchange(0); remaining=exchange(2048)+exchange(4096)
        observe(first); self.assertEqual(audit.max_model_visible_bytes,2048)
        observe(remaining); self.assertLess(audit.max_model_visible_bytes,len(raw))
        observe(first+remaining); self.assertEqual(audit.max_model_visible_bytes,len(raw))
        self.assertNotIn(base64.b64encode(raw[:32]).decode(),repr(vars(audit)))
        mixed=exchange(0)
        requirement={'request_digest':binding,'path':'policy.md','text':'fixture policy'}
        mixed[1]['output']=mixed[1]['output'].replace('Output:\n',
            'Output:\n'+json.dumps(requirement,separators=(',',':'))+'\n')
        mixed_audit=StructuralAudit(expected_request=raw,expected_binding=binding)
        mixed_audit.observe_model_input({'input':mixed+remaining})
        self.assertEqual(mixed_audit.max_model_visible_bytes,len(raw))
        mixed[1]['output']+=mixed[1]['output'].split('Output:\n',1)[1].splitlines()[-1]+'\n'
        ambiguous=StructuralAudit(expected_request=raw,expected_binding=binding)
        ambiguous.observe_model_input({'input':mixed+remaining})
        self.assertLess(ambiguous.max_model_visible_bytes,len(raw))

    async def test_completed_response_usage_is_reported_without_response_content(self):
        audit=StructuralAudit()
        await audit.record('model_http_response_usage',json.dumps({
            'source':'provider_reported','input_tokens':123,'output_tokens':17}).encode())
        self.assertEqual(audit.usage,[{'input_tokens':123,'output_tokens':17}])

    async def test_structural_audit_reports_only_known_failure_codes(self):
        audit=StructuralAudit()
        await audit.record('governance_review_failure',json.dumps(
            {'type':'ValueError','reason_code':'command_failed'}).encode())
        await audit.record('governance_review_failure',json.dumps(
            {'type':'ValueError','reason_code':'private external detail'}).encode())
        self.assertEqual(audit.failures,[["governance_review_failure","ValueError","command_failed"],
                                        ["governance_review_failure","ValueError","unclassified"]])
        self.assertNotIn('private external detail',repr(vars(audit)))


if __name__=='__main__':
    unittest.main()
