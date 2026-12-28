"""Exercise real Codex via a synthetic governed relay.

Linux Docker host only. Requires Ollama 0.40.13 and a digest-pinned local model
on loopback, plus the pinned LiteLLM image. InkBox and LiteLLM use host
networking solely for this qualification; Sandbox has none. A fixture proxy
requires an explicitly selected upstream for version and digest checks; the
caller must establish that the proxy actually forwards to that upstream. The
rules, CheckBox decision and justification are fixtures, not production. The
optional plan route uses a trusted loopback gateway instead of Ollama.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import stat
import tempfile
import time
import re
import shutil
import urllib.error
import urllib.request
from urllib.parse import urlsplit
import uuid

from maple.sandbox import BoundaryVolumes, boundary_sandbox_command, checkbox_command, inkbox_command
from maple.governance_docker_factory import _DOCKER, _ENV
from scripts.qualify_litellm import IMAGE
from scripts.qualify_local_governance_model import read_fixture_token
from scripts.qualify_role_journey import cleanup
from scripts.verify_trusted_containers import INITIALIZE, run


INKBOX = r'''
import asyncio, hashlib, json, os, sys
from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.governed_model import GovernedModel
from maple.model_relay import ModelRelay
from maple.rules_snapshot import RulesSnapshot
async def main():
    journal=AuditJournal('/trusted/audit'); audit=AuditLatch(journal)
    class Loader:
        def __init__(self): self.audit=audit
        async def load_current(self):
            rules=b'synthetic rules'; return RulesSnapshot('a'*40,'b'*40,hashlib.sha256(rules).hexdigest(),rules)
    class Gate:
        def __init__(self): self.material=[]
        async def review(self, material):
            self.material.append(material)
            assert material.bound.justification==b'fixture justification supplied by test'
            return b'{"decision":true,"explaination":"fixture approval","mutating":true}'
    gate=Gate()
    model=GovernedModel(audit,Loader(),gate,endpoint=f'http://127.0.0.1:{sys.argv[1]}/v1/responses',
                        token='sk-fixture-master',allow_loopback_fixture=True)
    server=await ModelRelay(model,audit,principal='fixture@example.org').listen('/relay/model.sock')
    assert os.getuid()==10001; os.chmod('/relay/model.sock',0o660)
    try:
        print(json.dumps({'ready':'inkbox'}),flush=True)
        assert (await asyncio.to_thread(sys.stdin.readline)).strip()=='finish'
        kinds=[row[0] for row in journal.db.execute('SELECT kind FROM observations ORDER BY sequence')]
        assert gate.material and 'checkbox_decision' in kinds and 'model_http_response_chunk' in kinds
        print('InkBox mediated and audited the synthetic approval and local model stream.',flush=True)
    finally:
        server.close(); await server.wait_closed(); await journal.close()
asyncio.run(main())
'''

SANDBOX = r'''
import asyncio, json, socket
from pathlib import Path
from maple.live import NativeSession
from maple.model_http import ModelHTTP
from maple.model_relay import ModelRelayClient
async def main():
    assert {name for _,name in socket.if_nameindex()}=={'lo'}
    assert not Path('/trusted/audit').exists()
    bridge,site=await ModelHTTP(ModelRelayClient('/relay/model.sock')).listen()
    port=site._server.sockets[0].getsockname()[1]
    root=Path('/home/maple'); home=root/'codex-home'; home.mkdir(mode=0o700)
    work=Path('/workspace')
    (home/'config.toml').write_text('model_provider = "maple"\nmodel = "local-qwen"\n'
        'model_reasoning_effort = "none"\n'
        '[model_providers.maple]\nname = "Maple"\n'+f'base_url = "http://127.0.0.1:{port}/v1"\n'
        'wire_api = "responses"\nrequires_openai_auth = false\n'
        '[model_providers.maple.http_headers]\n"X-Maple-Justification" = "fixture justification supplied by test"\n'
        +f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n')
    env={'HOME':str(root),'PATH':'/opt/codex/bin:/usr/bin:/bin','LANG':'C.UTF-8'}
    session=NativeSession('/opt/codex/bin/codex',work,root/'state',home,environment=env)
    try:
        await session.start(); await session.send('Reply with the single word READY.','fixture-correlation')
        async with asyncio.timeout(180):
            while True:
                method,params=await session.events.get()
                if (method=='item/completed' and params.get('item',{}).get('type')=='agentMessage'
                        and params['item'].get('phase')=='final_answer'):
                    assert 'READY' in params['item'].get('text','').upper()
                    break
                if method=='maple/error': raise RuntimeError('Native session reported a failure')
        async with asyncio.timeout(20):
            while session.busy: await asyncio.sleep(.05)
        print('Network-disabled Codex received a visible response from the local model through the relay.',flush=True)
    finally:
        await session.close(); await bridge.cleanup()
asyncio.run(main())
'''


def print_fixture_summary(output, on_tool_fingerprints=None):
    """Print only the synthetic fixture's bounded, content-free summaries."""
    shapes={'Fixture final shape: ': {'characters':int,'mentions_inability':bool,'contains_code_fence':bool},
            'Fixture outcome: ': {'completed_commands':int,'worker_tests_passed':bool,
                                   'independent_tests_passed':bool,'tests_unchanged':bool,'timed_out':bool},
            'Fixture model events: ': {'function_item':bool,'text_event':bool,'unknown_event':bool,
                                       'original_seen':bool,'denied':bool,'tools_offered':bool,
                                       'function_tools_max':int,'custom_tools_max':int,'other_tools_max':int},
            'Fixture capture-gap categories: ': {'done_marker':int,'created':int,'in_progress':int,
                'completed':int,'output_item_added':int,'output_item_done':int,'content_part_added':int,
                'content_part_done':int,'function_arguments':int,'output_text':int,'reasoning':int,
                'unsafe_identifiers':int,'other':int},
            'Fixture argument shape: ': {'frames':int,'classified':int,'retained':int,'missing_sequence':int,'null_sequence':int,
                'bad_output_index':int,'bad_item_id':int,'bad_content':int,'extra_fields':int,'model_mismatch':int},
            'Fixture part shape: ': {'frames':int,'classified':int,'retained':int,'missing_sequence':int,'null_sequence':int,
                'bad_output_index':int,'bad_content_index':int,'bad_item_id':int,'invalid_part':int,
                'extra_fields':int,'model_mismatch':int},
            'Fixture tool delivery: ': {'calls':int,'exec_calls':int,'patch_calls':int,'other_calls':int,
                                        'unoffered_calls':int,'invalid_arguments':int,'missing_required':int,
                                        'unittest_calls':int,'tool_result_seen':bool,'tool_result_mentions_error':bool,
                                        'tool_result_unknown_tool':bool,'tool_result_bad_arguments':bool,
                                        'tool_result_running':bool,'tool_result_exit_code':bool},
            'Fixture native tools: ': {'completed_commands':int,'failed_commands':int,'completed_file_changes':int,
                                      'output_not_found':bool,'output_permission_denied':bool},
            'Fixture gateway conversion: ': {'http_errors':int,'extra_data_errors':int,
                                             'input_bad_arguments':int,'input_extra_data':int},
            'Fixture tool capture: ': {'tool_frames':int,'retained':int,'classified':int,'with_model':int,'model_matches':int,
                                       'classified_with_model':int,'top_extra':int,
                                       'item_extra':int,'item_missing':int,'bad_status':int,
                                       'unsafe_identifiers':int,'empty_id':int,'empty_call_id':int,
                                       'empty_name':int,'bad_arguments':int,'bad_indices':int,'probe_errors':int,
                                       'bad_output_index':int,'bad_sequence_number':int,
                                       'null_output_index':int,'null_sequence_number':int,
                                       'missing_sequence_number':int,'added_bad_sequence':int,'done_bad_sequence':int},
            'Fixture visible capture: ': {'text_frames':int,'text_classified':int,'text_missing_sequence':int,
                                         'text_missing_content_index':int,'text_extra':int,'message_frames':int,
                                         'message_classified':int,'retained':int,'retained_text':int,'retained_message':int,
                                         'message_missing_sequence':int,'message_done_missing_sequence':int,
                                         'message_item_extra':int,'message_item_missing':int,
                                         'message_nonassistant':int,'message_invalid_content':int,
                                         'part_missing_logprobs':int,'part_missing_annotations':int,'part_extra':int,
                                         'part_bad_type':int,'part_bad_text':int,
                                         'part_nonempty_annotations':int,'part_nonempty_logprobs':int}}
    for line in output.splitlines():
        if line.startswith('Fixture private fingerprints: ') and on_tool_fingerprints is not None:
            try: values=json.loads(line.removeprefix('Fixture private fingerprints: '))
            except (ValueError,TypeError): continue
            if (isinstance(values,dict) and set(values)=={'values','truncated'}
                    and type(values['truncated']) is bool and isinstance(values['values'],list)
                    and len(values['values'])<=20 and all(isinstance(value,str)
                    and re.fullmatch(r'[0-9a-f]{64}',value) for value in values['values'])):
                on_tool_fingerprints(values)
            continue
        for prefix, fields in shapes.items():
            if not line.startswith(prefix): continue
            try: value=json.loads(line.removeprefix(prefix))
            except (ValueError,TypeError): continue
            if (isinstance(value,dict) and set(value)==set(fields)
                    and all(type(value[key]) is kind for key,kind in fields.items())):
                print(prefix+json.dumps(value),flush=True)


def require_local_fixture_docker():
    """Keep fixture orchestration on the daemon used by the governance factory."""
    if (any(key.startswith('DOCKER_') for key in os.environ)
            or os.path.realpath(shutil.which('docker') or '')!=os.path.realpath(_DOCKER[0])):
        raise ValueError('The governance fixture requires the local default Docker client')
    try:
        context=subprocess.check_output([_DOCKER[0],'context','show'],text=True,timeout=15).strip()
        endpoint=subprocess.check_output([_DOCKER[0],'context','inspect','default','--format',
                                          '{{.Endpoints.docker.Host}}'],text=True,timeout=15).strip()
    except (OSError,subprocess.SubprocessError):
        raise ValueError('The local Docker context could not be verified') from None
    if context!='default' or endpoint!='unix:///var/run/docker.sock':
        raise ValueError('The governance fixture requires the local default Docker context')


def cleanup_fixture_governance(root):
    """Remove only review containers bound to this fixture's private state."""
    root=Path(root).resolve(strict=True)
    info=root.lstat()
    if (root.parent!=Path('/tmp') or not root.name.startswith('maple-local-model-config-')
            or not stat.S_ISDIR(info.st_mode) or info.st_uid!=0):
        raise ValueError('Fixture governance root is not owned')
    result=subprocess.run([*_DOCKER,'ps','--all','--quiet','--no-trunc','--filter',
                           'label=maple.governance.review'],env=_ENV,check=True,capture_output=True,text=True,timeout=15)
    for identifier in result.stdout.split():
        if not re.fullmatch(r'[0-9a-f]{64}',identifier): raise ValueError('Ambiguous review container identity')
        info=json.loads(subprocess.check_output([*_DOCKER,'inspect',identifier],env=_ENV,timeout=15))[0]
        mounts=[item for item in info.get('Mounts',[]) if item.get('Destination')=='/channel']
        if len(mounts)!=1: continue
        source=Path(mounts[0].get('Source',''))
        if source.parent!=root/'g'/'channels': continue
        key=(info.get('Config',{}).get('Labels') or {}).get('maple.governance.review')
        if (not isinstance(key,str) or re.fullmatch(r'[0-9a-f]{32}',key) is None or source.name!=key
                or info.get('Id')!=identifier or info.get('Name')!='/maple-governance-review-'+key):
            raise RuntimeError('Fixture governance container ownership is ambiguous')
        subprocess.run([*_DOCKER,'rm','--force',identifier],env=_ENV,check=True,capture_output=True,timeout=20)


def plan_route(gateway, key_file, model, *, native_no_truncate, governance_agent):
    """Validate the opt-in trusted plan route without exposing its credential."""
    if gateway is key_file is model is None:
        return None
    if not all(isinstance(value,str) and value for value in (gateway,key_file,model)):
        raise ValueError('Plan gateway, key file and model are required together')
    url=urlsplit(gateway)
    if (url.scheme!='http' or url.hostname!='127.0.0.1' or url.port is None or url.username is not None
            or url.password is not None or url.path!='/v1' or url.query or url.fragment
            or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}',model) is None
            or type(governance_agent) is not bool or type(native_no_truncate) is not bool
            or native_no_truncate):
        raise ValueError('Plan qualification requires a loopback gateway without Ollama options')
    read_fixture_token(key_file,os.geteuid())
    return gateway,key_file,model


def qualify(image, codex, *, supports_reasoning=False, checkbox_code=None, audit_code=None, initialize_extra=None,
            inkbox_code=INKBOX, sandbox_code=SANDBOX, safe_summary=False, backend='qwen3:8b',
            backend_digest='500a1f067a9f782620b40bee6f7b0c89e17ae61f686b92c24933e4ca4b2b8b41',
            backend_api_base='http://127.0.0.1:11435/v1',backend_inspection_base=None,on_tool_fingerprints=None,
            persona_volume=None,persona_revision=None,native_no_truncate=False,governance_agent=False,
            sandbox_timeout=240,gh_binary=None,plan_gateway=None,plan_key_file=None,plan_model=None,
            governance_plan_model=None):
    plan=plan_route(plan_gateway,plan_key_file,plan_model,native_no_truncate=native_no_truncate,
                    governance_agent=governance_agent)
    if governance_plan_model is not None:
        if not plan or not governance_agent:
            raise ValueError('A separate governance model requires the plan route and governance agent')
        plan_route(plan_gateway,plan_key_file,governance_plan_model,native_no_truncate=native_no_truncate,
                   governance_agent=governance_agent)
    if plan and (backend_api_base!='http://127.0.0.1:11435/v1' or backend_inspection_base is not None):
        raise ValueError('Plan and Ollama fixture routes cannot be combined')
    if initialize_extra is not None and not isinstance(initialize_extra, str):
        raise ValueError('Fixture initialization must be Python source')
    if audit_code is not None and (not isinstance(audit_code,str) or checkbox_code is None):
        raise ValueError('Audit fixture source requires the separate CheckBox fixture')
    if ((persona_volume is None)!=(persona_revision is None) or persona_volume is not None and
            (not isinstance(persona_volume,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}',persona_volume)
             or not isinstance(persona_revision,str) or not re.fullmatch(r'[0-9a-f]{40}',persona_revision))):
        raise ValueError('A Docker persona volume and full Git revision are required together')
    if type(native_no_truncate) is not bool: raise ValueError('Invalid native Ollama route setting')
    if type(sandbox_timeout) is not int or not 240<=sandbox_timeout<=600:
        raise ValueError('Fixture sandbox timeout must be between 240 and 600 seconds')
    if (type(governance_agent) is not bool or governance_agent and
            (os.geteuid()!=0 or checkbox_code is None or audit_code is None
             or not (native_no_truncate or plan) or re.fullmatch(r'sha256:[0-9a-f]{64}',image) is None)):
        raise ValueError('The synthetic governance agent needs an immutable image and isolated roles')
    if governance_agent: require_local_fixture_docker()
    if persona_volume is not None and subprocess.run(['docker','volume','inspect',persona_volume],
                                                       capture_output=True).returncode:
        raise ValueError('The read-only persona volume must already exist')
    if gh_binary is not None:
        gh_binary=Path(gh_binary).resolve(strict=True)
        if (not gh_binary.is_file() or any(char in str(gh_binary) for char in ',\n\r\0')
                or audit_code is None or checkbox_code is None or governance_agent):
            raise ValueError('An isolated stage-one fixture and trusted gh binary are required')
        with gh_binary.open('rb') as source_file:
            gh_digest=hashlib.file_digest(source_file,'sha256').hexdigest()
        if gh_digest!='2fd925d68889746976958342fb749bf102bc7dc8bcba3abfa533a80ad7791673':
            raise ValueError('The native gh fixture requires the pinned gh 2.45.0 binary')
    url=urlsplit(backend_api_base)
    if (url.scheme!='http' or url.hostname!='127.0.0.1' or url.port is None or url.username is not None
            or url.password is not None or url.query or url.fragment
            or (url.path!='' if native_no_truncate else not re.fullmatch(r'/(?:[0-9a-f]{32}/)?v1',url.path))):
        raise ValueError('Local fixture backend must be a loopback endpoint')
    proxy=not native_no_truncate and url.path!='/v1'
    if proxy and backend_inspection_base is None:
        raise ValueError('The fixture proxy requires an explicit upstream inspection endpoint')
    backend_root=f'http://127.0.0.1:{url.port}'
    if backend_inspection_base is not None:
        inspection=urlsplit(backend_inspection_base)
        if (inspection.scheme!='http' or inspection.hostname!='127.0.0.1' or inspection.port is None
                or inspection.username is not None or inspection.password is not None
                or inspection.path or inspection.query or inspection.fragment
                or not proxy and inspection.port!=url.port):
            raise ValueError('The fixture inspection endpoint must match the loopback backend')
        backend_root=f'http://127.0.0.1:{inspection.port}'
    suffix=uuid.uuid4().hex
    labels=['workspace','home','tmp','inkbox','rules','checkbox','relay','channel','gateway','worker']
    names=[f'maple-local-model-{label}-{suffix}' for label in labels]; volumes=BoundaryVolumes(*names)
    gh_labels=['gh-control','gh-relay'] if gh_binary is not None else []
    gh_names=[f'maple-local-model-{label}-{suffix}' for label in gh_labels]
    inkbox_name, init_name, proxy_name, checkbox_name, audit_name=(f'maple-local-model-{role}-{suffix}'
                                                       for role in ('inkbox','init','proxy','checkbox','audit'))
    executor_name=f'maple-local-model-gh-executor-{suffix}'
    source=Path(__file__).resolve().parents[1]
    # Supply fixture helpers without replacing the runtime under test in the image.
    mounts=['--label',f'maple.test.owner={suffix}','--mount',
            f'type=bind,source={source / "scripts"},target=/opt/maple/scripts,readonly','--mount',
            f'type=bind,source={codex},target=/opt/codex,readonly','--env','PYTHONPATH=/opt/maple']
    created=[]; process=checkbox_process=audit_process=executor_process=None
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    if not plan:
        with opener.open(backend_root+'/api/version',timeout=5) as response:
            if json.load(response).get('version')!='0.40.13': raise RuntimeError('Expected Ollama 0.40.13')
        with opener.open(backend_root+'/api/tags',timeout=5) as response:
            models=json.load(response).get('models',[])
            if not any(item.get('name')==backend and item.get('digest')==backend_digest for item in models):
                raise RuntimeError('Expected the configured local model digest')
    with tempfile.TemporaryDirectory(prefix='maple-local-model-config-',dir='/tmp' if governance_agent else None) as temporary:
        Path(temporary).chmod(0o755)
        config=Path(temporary)/'config.json'
        params=({'model':'ollama_chat/'+backend,'api_base':backend_api_base,
                 'extra_body':{'truncate':False,'shift':False},'temperature':0,'reasoning_effort':'none'}
                if native_no_truncate else
                {'model':'openai/'+backend,'api_base':backend_api_base,'api_key':'ollama','reasoning_effort':'none'})
        proxy_environment=[]
        if plan:
            gateway,key_file,model=plan
            secret=read_fixture_token(key_file,os.geteuid())
            env_file=Path(temporary)/'provider.env'
            descriptor=os.open(env_file,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(descriptor,'w') as target: target.write('MAPLE_FIXTURE_PLAN_KEY='+secret+'\n')
            proxy_environment=['--env-file',str(env_file)]
            params={'model':'openai/'+model,'api_base':gateway,'api_key':'os.environ/MAPLE_FIXTURE_PLAN_KEY'}
        entry={'model_name':'local-qwen','litellm_params':params}
        if supports_reasoning: entry['model_info']={'supports_reasoning':True}
        entries=[entry]
        if governance_plan_model is not None:
            entries.append({'model_name':'governance-fixture',
                'litellm_params':{**params,'model':'openai/'+governance_plan_model}})
        config.write_text(json.dumps({'model_list':entries})); config.chmod(0o644)
        if governance_agent:
            docker_socket=Path('/var/run/docker.sock'); docker_binary=Path('/usr/bin/docker')
            socket_info=docker_socket.lstat()
            if (not stat.S_ISSOCK(socket_info.st_mode) or not docker_binary.is_file()
                    or any(char in str(path) for path in (Path(temporary),codex) for char in ',\n\r\0')):
                raise ValueError('Trusted fixture Docker paths are required')
            governance_state=Path(temporary)/'g'; governance_state.mkdir(mode=0o700)
            os.chown(governance_state,10002,10002)
            governance_model=Path(temporary)/'m'; governance_model.mkdir(mode=0o700)
            os.chown(governance_model,10001,10012); governance_model.chmod(0o2770)
            def role_options(role):
                common=['--mount',f'type=bind,source={temporary},target={temporary}',
                        '--group-add','10012','--env',f'MAPLE_FIXTURE_GOV_ROOT={temporary}']
                if governance_plan_model is not None:
                    common+=['--env','MAPLE_FIXTURE_GOV_MODEL=governance-fixture']
                if role=='checkbox':
                    common+=['--mount',f'type=bind,source={docker_binary},target={docker_binary},readonly',
                             '--mount',f'type=bind,source={docker_socket},target={docker_socket}',
                             '--mount',f'type=bind,source={codex},target={codex},readonly',
                             '--group-add',str(socket_info.st_gid),'--env',f'MAPLE_FIXTURE_GOV_IMAGE={image}',
                             '--env',f'MAPLE_FIXTURE_GOV_CODEX={codex}']
                return common
        else:
            def role_options(role): return []
        with socket.socket() as probe:
            probe.bind(('127.0.0.1',0)); port=probe.getsockname()[1]
        try:
            for volume in names+gh_names:
                if subprocess.run(['docker','volume','inspect',volume],capture_output=True).returncode==0:
                    raise RuntimeError('Fixture volume name already exists')
                assert run(['docker','volume','create','--label',f'maple.test.owner={suffix}',volume])==volume
                created.append(volume)
                info=json.loads(run(['docker','volume','inspect',volume]))[0]
                if (info.get('Labels') or {}).get('maple.test.owner')!=suffix:
                    raise RuntimeError('Fixture volume ownership could not be verified')
            init=[]
            for name,label in zip(names+gh_names,labels+gh_labels):
                init+=['--mount',f'type=volume,source={name},target=/vol/{label}']
            gh_initialize=("\nos.chown('/vol/gh-control',10003,10011); os.chmod('/vol/gh-control',0o2770)"
                           "\nos.chown('/vol/gh-relay',10001,10013); os.chmod('/vol/gh-relay',0o2770)"
                           if gh_binary is not None else '')
            run(['docker','run','--rm','--name',init_name,'--label',f'maple.test.owner={suffix}',
                 '--network','none','--user','0:0',*init,image,'python3','-c',
                 INITIALIZE + gh_initialize + ('\n' + initialize_extra if initialize_extra else '')])
            run(['docker','run','-d','--name',proxy_name,'--label',f'maple.test.owner={suffix}',
                 '--log-driver','none','--network','host',
                 '--env','LITELLM_MASTER_KEY=sk-fixture-master',*proxy_environment,'--mount',
                 f'type=bind,source={config},target=/config.json,readonly',IMAGE,
                 '--config','/config.json','--host','127.0.0.1','--port',str(port)])
            for _ in range(120):
                try:
                    with opener.open(f'http://127.0.0.1:{port}/health/liveliness',timeout=1) as response:
                        if response.status==200: break
                except (OSError,urllib.error.URLError): pass
                time.sleep(.5)
            else: raise RuntimeError('LiteLLM fixture did not start')
            def add_mounts(command, *, trusted_audit=False):
                index=command.index(image)
                extra=['--group-add','10011'] if trusted_audit else []
                return [*command[:index],'--log-driver','none',*extra,*mounts,*command[index:]]
            if audit_code is not None:
                audit=checkbox_command(image,volumes,['python3','-c',audit_code])
                audit[audit.index('--network')+1]='host'; command=add_mounts(audit,trusted_audit=True)
                if command.count('--rm')!=1: raise RuntimeError('Unexpected audit cleanup configuration')
                command.remove('--rm')
                audit_process=subprocess.Popen([*command[:2],'-i','--name',audit_name,*command[2:]],
                    stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
                ready,_,_=select.select([audit_process.stdout],[],[],40)
                line=audit_process.stdout.readline() if ready else ''
                try: started=bool(line) and json.loads(line).get('ready')=='audit'
                except (ValueError,AttributeError): started=False
                if not started: raise RuntimeError('Audit fixture did not start')
            inkbox=inkbox_command(image,volumes,['python3','-c',inkbox_code,str(port)])
            inkbox[inkbox.index('--network')+1]='host'; command=add_mounts(inkbox,trusted_audit=audit_code is not None)
            index=command.index(image); command=command[:index]+role_options('inkbox')+command[index:]
            if gh_binary is not None:
                index=command.index(image); command=command[:index]+['--group-add','10013',
                    '--mount',f'type=volume,source={gh_names[0]},target=/gh-control,readonly,volume-nocopy',
                    '--mount',f'type=volume,source={gh_names[1]},target=/gh-relay,volume-nocopy']+command[index:]
            if command.count('--rm')!=1: raise RuntimeError('Unexpected InkBox cleanup configuration')
            command.remove('--rm')
            process=subprocess.Popen([*command[:2],'-i','--name',inkbox_name,*command[2:]],stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            ready,_,_=select.select([process.stdout],[],[],40); line=process.stdout.readline() if ready else ''
            try: started=bool(line) and json.loads(line).get('ready')=='inkbox'
            except (ValueError,AttributeError): started=False
            if not started: raise RuntimeError('InkBox fixture did not start')
            if checkbox_code is not None:
                command=add_mounts(checkbox_command(image,volumes,['python3','-c',checkbox_code]),
                                   trusted_audit=audit_code is not None)
                index=command.index(image); command=command[:index]+role_options('checkbox')+command[index:]
                if command.count('--rm')!=1: raise RuntimeError('Unexpected CheckBox cleanup configuration')
                command.remove('--rm')
                checkbox_process=subprocess.Popen([*command[:2],'-i','--name',checkbox_name,*command[2:]],
                    stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
                ready,_,_=select.select([checkbox_process.stdout],[],[],40)
                line=checkbox_process.stdout.readline() if ready else ''
                try: started=bool(line) and json.loads(line).get('ready')=='checkbox'
                except (ValueError,AttributeError): started=False
                if not started: raise RuntimeError('CheckBox fixture did not start')
            if gh_binary is not None:
                command=['docker','run','-i','--name',executor_name,'--network','none','--read-only',
                    '--cap-drop','ALL','--security-opt','no-new-privileges','--user','10003:10003',
                    '--group-add','10011','--group-add','10013',
                    '--tmpfs','/tmp:rw,nosuid,nodev,noexec,uid=10003,gid=10003,mode=0700',
                    '--mount',f'type=volume,source={gh_names[0]},target=/gh-control,volume-nocopy',
                    '--mount',f'type=volume,source={gh_names[1]},target=/gh-relay,readonly,volume-nocopy',
                    '--mount',f'type=bind,source={gh_binary},target=/opt/gh,readonly',
                    *mounts,image,'python3','-m','scripts.fixture_gh_executor',gh_digest]
                executor_process=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                                   stderr=subprocess.PIPE,text=True)
                ready,_,_=select.select([executor_process.stdout],[],[],40)
                line=executor_process.stdout.readline() if ready else ''
                try: started=bool(line) and json.loads(line).get('ready')=='executor'
                except (ValueError,AttributeError): started=False
                if not started:
                    if executor_process.poll() is not None:
                        _,error=executor_process.communicate()
                        raise RuntimeError('Native gh executor fixture did not start: '+error.strip())
                    raise RuntimeError('Native gh executor fixture did not start')
            sandbox_name=f'maple-local-model-sandbox-{suffix}'
            command=add_mounts(boundary_sandbox_command(image,volumes,['python3','-c',sandbox_code]))
            if gh_binary is not None:
                index=command.index(image)
                command=command[:index]+['--mount',f'type=bind,source={source / "templates/deployment-workspace"},'
                                         'target=/opt/maple/templates/deployment-workspace,readonly']+command[index:]
            if persona_volume is not None:
                index=command.index(image)
                command=command[:index]+['--mount',f'type=volume,source={persona_volume},'
                                         'target=/qualification-persona,readonly,volume-nocopy',
                                         '--env',f'MAPLE_TEST_PERSONA_REVISION={persona_revision}']+command[index:]
            if command.count('--rm')!=1: raise RuntimeError('Unexpected Sandbox cleanup configuration')
            command.remove('--rm')
            try:
                result=subprocess.run([*command[:2],'--name',sandbox_name,*command[2:]],
                                      check=True,capture_output=True,text=True,timeout=sandbox_timeout)
            except subprocess.CalledProcessError as error:
                if safe_summary:
                    print_fixture_summary(error.stdout)
                    try:
                        output,_=process.communicate('finish\n',timeout=30)
                        print_fixture_summary(output,on_tool_fingerprints)
                    except (OSError,subprocess.TimeoutExpired): pass
                    raise RuntimeError('Sandbox fixture failed') from None
                raise RuntimeError('Sandbox fixture failed: '+error.stderr.strip()) from None
            if safe_summary: print_fixture_summary(result.stdout)
            else: print(result.stdout.strip())
            if executor_process is not None:
                executor_output,executor_error=executor_process.communicate('finish\n',timeout=30)
                if executor_process.returncode: raise RuntimeError('Native gh executor fixture failed: '+executor_error.strip())
                print(executor_output.strip())
            if checkbox_process is not None:
                checkbox_output,checkbox_error=checkbox_process.communicate('finish\n',timeout=30)
                if checkbox_process.returncode: raise RuntimeError('CheckBox fixture failed: '+checkbox_error.strip())
                print(checkbox_output.strip())
            output,error=process.communicate('finish\n',timeout=30)
            if process.returncode:
                raise RuntimeError('InkBox fixture failed' if safe_summary else 'InkBox fixture failed: '+error.strip())
            if safe_summary:
                print_fixture_summary(output,on_tool_fingerprints)
                print('InkBox fixture checks passed.')
            else: print(output.strip())
            if audit_process is not None:
                audit_output,audit_error=audit_process.communicate('finish\n',timeout=30)
                if audit_process.returncode:
                    raise RuntimeError('Audit fixture failed' if safe_summary else 'Audit fixture failed: '+audit_error.strip())
                if safe_summary: print('Audit fixture checks passed.')
                else: print(audit_output.strip())
            print('Synthetic fixture inputs and policy; no production rules or deployed isolation were tested.')
        finally:
            containers=[f'maple-local-model-sandbox-{suffix}']
            if gh_binary is not None: containers.append(executor_name)
            if checkbox_code is not None: containers.append(checkbox_name)
            containers.append(inkbox_name)
            if audit_code is not None: containers.append(audit_name)
            containers.extend((proxy_name,init_name))
            try:
                try: cleanup(containers,created,suffix)
                finally:
                    if governance_agent: cleanup_fixture_governance(temporary)
            finally:
                for child in (executor_process,checkbox_process,process,audit_process):
                    if child is not None and child.poll() is None:
                        try: child.wait(timeout=15)
                        except subprocess.TimeoutExpired: child.kill(); child.wait(timeout=15)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('image'); parser.add_argument('codex')
    args=parser.parse_args(); qualify(args.image,Path(args.codex).resolve(strict=True))
