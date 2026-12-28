"""Disposable actual NativeSession isolation in ordinary and mapped workers.

No credentials, live volumes, human approval claims or external network access.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import uuid

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('image',help='Exact local qualification image ID with this fixture baked in')
parser.add_argument('package',type=Path,help='Verified opt-in approved-skill fixture package')
args=parser.parse_args()
if not re.fullmatch(r'sha256:[0-9a-f]{64}',args.image): parser.error('Pass an exact image ID')
package=args.package.resolve(strict=True)
if not (package/'maple-fixture-build.json').is_file(): parser.error('Verified package manifest is missing')
prefix='maple-1207-native-'+uuid.uuid4().hex[:10]
label='maple.fixture='+prefix
volumes=[]; containers=[]
probe='/opt/maple/tests/fixtures/mapped_worker/approved_skills_probe.py'

def docker(*arguments,check=True,timeout=240):
    result=subprocess.run(['docker',*arguments],capture_output=True,text=True,timeout=timeout)
    if check and result.returncode: raise RuntimeError(result.stderr[-6000:]+'\n'+result.stdout[-6000:])
    return result

def volume(suffix):
    name=prefix+'-'+suffix; docker('volume','create','--label',label,name); volumes.append(name)
    return name

try:
    approved=volume('approved'); runtime=volume('codex')
    docker('run','--rm','--network','none','--user','0:0',
        '--mount',f'type=bind,source={package},target=/package,readonly',
        '--mount',f'type=volume,source={runtime},target=/runtime',args.image,
        '/usr/bin/python3','-c',
        'import os,shutil; from pathlib import Path; shutil.copytree("/package","/runtime",dirs_exist_ok=True); '
        '[os.chmod(p,0o755 if p.is_dir() or os.access(p,os.X_OK) else 0o644) for p in Path("/runtime").rglob("*")]; os.chmod("/runtime",0o755)')
    initialized=docker('run','--rm','--network','none','--user','0:0',
        '--mount',f'type=volume,source={approved},target=/approved-output',
        '--env','PYTHONPATH=/opt/maple',args.image,'/usr/bin/python3',probe,'initialize')
    digests=json.loads(initialized.stdout)
    for mapped in (False,True):
        mode='mapped' if mapped else 'ordinary'; name=prefix+'-'+mode; containers.append(name)
        home=volume(mode+'-home')
        docker('run','--rm','--network','none','--user','0:0',
            '--mount',f'type=volume,source={home},target=/home/maple',args.image,
            '/usr/bin/python3','-c','import os; os.chown("/home/maple",10000 if '+str(mapped)+' else 1000,10000 if '+str(mapped)+' else 1000)')
        command=['run','--rm','--name',name,'--label',label,'--network','none','--read-only',
            '--cap-drop','ALL','--security-opt','no-new-privileges','--user','0:0' if mapped else '1000:1000',
            '--tmpfs','/tmp:rw,exec,nosuid,size=1073741824,mode=1777',
            '--mount',f'type=volume,source={approved},target=/approved-skills,readonly',
            '--mount',f'type=volume,source={home},target=/home/maple',
            '--mount',f'type=volume,source={runtime},target=/codex,readonly',
            '--env','HOME=/home/maple','--env','PYTHONPATH=/opt/maple','--env','TMPDIR=/tmp',
            '--env','MAPLE_APPROVED_FIXTURE=1','--env','MAPLE_FIXTURE_PRODUCER_UID='+('65534' if mapped else '0'),
            '--env','MAPLE_FIXTURE_DIGESTS='+json.dumps(digests)]
        if mapped:
            system=volume('system')
            for capability in ('SETUID','SETGID','SYS_ADMIN','SYS_CHROOT','DAC_OVERRIDE','CHOWN','FOWNER'):
                command.extend(['--cap-add',capability])
            command.extend(['--mount',f'type=volume,source={system},target=/system',args.image,
                '/usr/bin/python3','-I','/opt/maple/scripts/run_mapped_worker.py',
                '--uid','10000','--gid','10000','--socket-gid','10010','--subid-base','1073741824',
                '--image',args.image,'--','/usr/bin/python3',probe])
        else: command.extend([args.image,'/usr/bin/python3',probe])
        writable=[value.replace('target=/approved-skills,readonly','target=/approved-skills') for value in command]
        index=writable.index(args.image); writable[index:index]=['--env','MAPLE_FIXTURE_WRITABLE=1']
        refusal=docker(*writable)
        print(mode+': '+refusal.stdout.strip(),flush=True)
        result=docker(*command)
        print(mode+': '+result.stdout.strip(),flush=True)
finally:
    for name in containers:
        result=docker('inspect',name,check=False)
        if result.returncode==0:
            item=json.loads(result.stdout)[0]
            if item['Config'].get('Labels',{}).get('maple.fixture')!=prefix:
                raise ValueError('Unexpected container owner')
            docker('rm','--force',name)
    for name in reversed(volumes):
        item=json.loads(docker('volume','inspect',name).stdout)[0]
        if item.get('Labels',{}).get('maple.fixture')!=prefix: raise ValueError('Unexpected volume owner')
        docker('volume','rm',name)
    print('Task-owned containers and volumes removed',flush=True)
