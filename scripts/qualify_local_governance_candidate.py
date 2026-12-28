"""Run a synthetic governance review against a pinned local Ollama model.

Creates a temporary loopback-only LiteLLM gateway with fixture credentials and
removes that owned gateway after the check. The policy and request are synthetic;
this does not qualify a live policy, live Slack or production audit.
"""

import argparse
import asyncio
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time
import urllib.request
import uuid

from scripts.qualify_litellm import IMAGE
from scripts.qualify_local_governance_model import qualify


def verify_backend(backend,digest):
    if (os.geteuid()!=0 or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}',backend)
            or 'cloud' in backend.lower() or not re.fullmatch(r'[0-9a-f]{64}',digest)):
        raise ValueError('Root and a pinned local model are required')
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open('http://127.0.0.1:11435/api/tags',timeout=5) as response:
        models=json.load(response).get('models',[])
    if not any(item.get('name')==backend and item.get('digest')==digest for item in models):
        raise ValueError('The local model digest does not match')


@contextmanager
def candidate_gateway(params):
    """Create and remove only this synthetic loopback gateway."""
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    suffix=uuid.uuid4().hex; name='maple-local-gov-candidate-'+suffix; container=None
    with tempfile.TemporaryDirectory(prefix='maple-gov-candidate-config-') as temporary:
        root=Path(temporary); root.chmod(0o755)
        config=root/'config.json'
        config.write_text(json.dumps({'model_list':[{'model_name':'maple-candidate',
            'litellm_params':params,
            'model_info':{'supports_reasoning':True}}]}))
        config.chmod(0o644)
        secret=root/'secret'; secret.mkdir(mode=0o700)
        token=secret/'token'; token.write_text('sk-fixture-master'); token.chmod(0o600)
        with socket.socket() as probe:
            probe.bind(('127.0.0.1',0)); port=probe.getsockname()[1]
        try:
            result=subprocess.run(['docker','run','-d','--name',name,'--label','maple.test.owner='+suffix,
                '--log-driver','none','--network','host','--env','LITELLM_MASTER_KEY=sk-fixture-master',
                '--mount',f'type=bind,source={config},target=/config.json,readonly',IMAGE,
                '--config','/config.json','--host','127.0.0.1','--port',str(port)],
                check=True,capture_output=True,text=True)
            container=result.stdout.strip()
            if not re.fullmatch('[0-9a-f]{64}',container):
                raise RuntimeError('Candidate gateway identity is invalid')
            for _ in range(90):
                try:
                    with opener.open(f'http://127.0.0.1:{port}/health/liveliness',timeout=1) as response:
                        if response.status==200: break
                except OSError:
                    time.sleep(1)
            else: raise RuntimeError('Candidate gateway did not start')
            yield f'http://127.0.0.1:{port}/v1/responses',str(token)
        finally:
            if container:
                info=subprocess.run(['docker','inspect','--format','{{index .Config.Labels "maple.test.owner"}}',
                                     container],capture_output=True,text=True)
                if info.returncode!=0 or info.stdout.strip()!=suffix:
                    raise RuntimeError('Candidate gateway ownership could not be confirmed')
                subprocess.run(['docker','rm','--force',container],check=True,stdout=subprocess.DEVNULL)


def run(args):
    verify_backend(args.backend,args.backend_digest)
    params=({'model':'ollama_chat/'+args.backend,'api_base':'http://127.0.0.1:11435',
             'extra_body':{'truncate':False,'shift':False},'reasoning_effort':'none'}
            if args.native_no_truncate else
            {'model':'openai/'+args.backend,'api_base':'http://127.0.0.1:11435/v1',
             'api_key':'ollama','reasoning_effort':'none'})
    with candidate_gateway(params) as (endpoint,token):
        candidate=argparse.Namespace(image=args.image,binary_package=args.binary_package,
            endpoint=endpoint,model='maple-candidate',token_file=token,
            token_owner=0,ca_file='/etc/ssl/certs/ca-certificates.crt',timeout=args.timeout,
            case=args.case,padding_kib=args.padding_kib,
            show_synthetic_final=args.show_synthetic_final,allow_loopback_fixture=True)
        return asyncio.run(qualify(candidate))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('image','binary-package','backend','backend-digest'):
        parser.add_argument('--'+name,required=True)
    parser.add_argument('--timeout',type=float,default=150)
    parser.add_argument('--case',choices=('allow','deny'),default='allow')
    parser.add_argument('--padding-kib',type=int,choices=range(65),default=0,metavar='0..64')
    parser.add_argument('--native-no-truncate',action='store_true',
                        help='Use the native Ollama route with truncation and shifting disabled')
    parser.add_argument('--show-synthetic-final',action='store_true')
    args=parser.parse_args()
    try: return 0 if run(args) else 1
    except Exception as error:
        print(json.dumps({'fixture_error':type(error).__name__}),flush=True)
        return 1


if __name__=='__main__':
    raise SystemExit(main())
