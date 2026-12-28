"""Run a native governance agent inside a pre-provisioned isolated container."""

import argparse
import asyncio
import json
import os
from pathlib import Path
import re
import signal
import sys

from maple.governance_agent_service import require_readonly_workspace, serve
from maple.live import NativeSession
from maple.private_storage import private_directory


async def run(args):
    if (os.getuid()==0 or args.inkbox_uid==os.getuid() or args.checkbox_uid==os.getuid()
            or not isinstance(args.model,str) or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:/-]{0,255}',args.model) is None):
        raise ValueError('A distinct unprivileged agent UID and valid model are required')
    worktree=require_readonly_workspace(args.worktree)
    binary=Path(args.binary)
    if not binary.is_absolute() or '..' in binary.parts: raise ValueError('An absolute binary is required')
    state=private_directory(args.state_directory,require_absolute=True)
    if state==worktree or worktree in state.parents: raise ValueError('Agent state must be outside requirements')
    home=private_directory(state/'home'); native_home=private_directory(state/'native-home')
    def session_factory(port):
        config=('web_search = "disabled"\nmodel_provider = "maple"\nmodel = '+json.dumps(args.model)+'\n'
            '[model_providers.maple]\nname = "Maple"\nbase_url = '+json.dumps(f'http://127.0.0.1:{port}/v1')+'\n'
            'wire_api = "responses"\nrequires_openai_auth = false\n'
            'request_max_retries = 1\nstream_max_retries = 1\n'
            +f'[projects.{json.dumps(str(worktree))}]\ntrust_level = "trusted"\n')
        config_path=native_home/'config.toml'
        descriptor=os.open(config_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        with os.fdopen(descriptor,'w',encoding='utf-8') as output: output.write(config)
        return NativeSession(binary,worktree,state/'session',native_home,environment={
            'HOME':str(home),'PATH':f'{binary.parent}:/usr/bin:/bin','LANG':'C.UTF-8'})
    stop=asyncio.Event(); loop=asyncio.get_running_loop()
    for item in (signal.SIGINT,signal.SIGTERM): loop.add_signal_handler(item,stop.set)
    try:
        await serve(session_factory,model_socket=args.model_socket,inkbox_uid=args.inkbox_uid,
            worker_socket=args.worker_socket,event_socket=args.event_socket,socket_state_directory=state/'sockets',
            checkbox_uid=args.checkbox_uid,checkbox_gid=args.checkbox_gid,stop=stop)
    finally:
        for item in (signal.SIGINT,signal.SIGTERM): loop.remove_signal_handler(item)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('binary','worktree','state-directory','model','model-socket','worker-socket','event-socket'):
        parser.add_argument('--'+name,required=True)
    for name in ('inkbox-uid','checkbox-uid','checkbox-gid'):
        parser.add_argument('--'+name,type=int,required=True)
    try: asyncio.run(run(parser.parse_args()))
    except KeyboardInterrupt: return 130
    except Exception as error:
        print(f'Governance agent service stopped: {type(error).__name__}',file=sys.stderr); return 1
    return 0


if __name__=='__main__': raise SystemExit(main())
