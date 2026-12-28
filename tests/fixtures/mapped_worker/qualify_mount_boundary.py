"""Disposable mapped-worker experiment: drop mount authority before cron starts."""
import argparse
import json
import re
from pathlib import Path
import subprocess
import tempfile
import uuid

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('image',help='Exact local qualification image ID')
args=parser.parse_args()
if not re.fullmatch(r'sha256:[0-9a-f]{64}',args.image):
    parser.error('Pass an exact local qualification image ID')
IMAGE=args.image
SOURCE=Path(__file__).resolve().parents[3]/'scripts/run_mapped_worker.py'
PREFIX='maple-1207-supervisor-'+uuid.uuid4().hex[:10]
LABEL='maple.fixture='+PREFIX
volumes=[]

def docker(*args,check=True,timeout=150):
    result=subprocess.run(['docker',*args],capture_output=True,text=True,timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(result.stderr[-2000:]+'\n'+result.stdout[-2000:])
    return result

def volume(suffix):
    name=PREFIX+'-'+suffix
    docker('volume','create','--label',LABEL,name)
    volumes.append(name)
    return name

payload=r'''import json,os,subprocess,time
from pathlib import Path

def run(*args):
    return subprocess.run(args,text=True,capture_output=True)
def status():
    return {line.split(':',1)[0]:line.split(':',1)[1].strip() for line in Path('/proc/self/status').read_text().splitlines() if ':' in line}

home=Path('/home/maple')
replacement=home/'replacement'; replacement.mkdir(); (replacement/'marker').write_text('draft')
job=home/'mount-job.sh'
job.write_text('#!/bin/sh\n/usr/bin/mount --bind /home/maple/replacement /persona > /home/maple/job-mount.log 2>&1\nprintf "%s\\n" "$?" > /home/maple/job-exit\ncat /proc/self/status > /home/maple/job-status\ncat /persona/marker > /home/maple/job-marker\n')
job.chmod(0o700)
mount=run('/usr/bin/mount','--bind',str(replacement),'/persona')
unshare=run('/usr/bin/unshare','--user','--map-root-user','--mount','/usr/bin/true')
package=home/'package'; (package/'DEBIAN').mkdir(parents=True); (package/'usr/share/maple-cap-fixture').mkdir(parents=True)
(package/'DEBIAN/control').write_text('Package: maple-cap-fixture\nVersion: 1.0\nArchitecture: all\nMaintainer: Synthetic Fixture <fixture@example.invalid>\nDescription: disposable offline capability test\n')
(package/'usr/share/maple-cap-fixture/marker').write_text('installed')
build=run('/usr/bin/dpkg-deb','--build',str(package),str(home/'fixture.deb'))
install=run('/usr/bin/dpkg','--install',str(home/'fixture.deb'))
cron=subprocess.run(['/usr/bin/crontab','-'],input='* * * * * /home/maple/mount-job.sh\n',capture_output=True,text=True)
deadline=time.monotonic()+85
while not (home/'job-marker').exists() and time.monotonic()<deadline: time.sleep(.25)
if not (home/'job-marker').exists(): raise RuntimeError('Real cron occurrence not observed: '+cron.stderr)
job_status={line.split(':',1)[0]:line.split(':',1)[1].strip() for line in (home/'job-status').read_text().splitlines() if ':' in line}
result={'worker_caps':{k:status()[k] for k in ('CapEff','CapPrm','CapInh','CapAmb','CapBnd','NoNewPrivs')},'cron_caps':{k:job_status[k] for k in ('CapEff','CapPrm','CapInh','CapAmb','CapBnd','NoNewPrivs')},'worker_mount_exit':mount.returncode,'cron_mount_exit':int((home/'job-exit').read_text()),'unshare_exit':unshare.returncode,'approved_marker':Path('/persona/marker').read_text(),'cron_marker':(home/'job-marker').read_text().strip(),'package_build_exit':build.returncode,'package_install_exit':install.returncode,'package_marker':Path('/usr/share/maple-cap-fixture/marker').read_text() if install.returncode==0 else install.stderr[-1000:]}
run('/usr/bin/crontab','-r')
print(json.dumps(result),flush=True)
assert result['worker_mount_exit']!=0 and result['cron_mount_exit']!=0 and result['unshare_exit']!=0
for caps in (result['worker_caps'],result['cron_caps']):
    assert caps['NoNewPrivs']=='1'
    for field in ('CapEff','CapPrm','CapInh','CapAmb','CapBnd'):
        assert int(caps[field],16)&((1<<19)|(1<<21))==0
assert result['approved_marker']=='approved' and result['cron_marker']=='approved'
assert result['package_build_exit']==0 and result['package_install_exit']==0 and result['package_marker']=='installed'
'''

try:
    system,home,persona=volume('system'),volume('home'),volume('persona')
    init="""import os; from pathlib import Path
home=Path('/home/maple'); os.chown(home,10000,10000)
(home/'probe.py').write_text(%r); os.chown(home/'probe.py',10000,10000)
(Path('/persona')/'marker').write_text('approved')
""" % payload
    docker('run','--rm','--network','none','--user','0:0','--mount',f'type=volume,source={home},target=/home/maple',
           '--mount',f'type=volume,source={persona},target=/persona',IMAGE,'/usr/bin/python3','-c',init)
    with tempfile.TemporaryDirectory(prefix=PREFIX+'-') as directory:
        modified=Path(directory)/'supervisor.py'
        source=SOURCE.read_text()
        needle="    _prepare_cron(Path('/etc/group'),Path('/var/spool/cron/crontabs'),socket_gid)\n"
        assert source.count(needle)==1
        if 'def _drop_mount_authority():' not in source:
            raise ValueError('The production supervisor boundary is missing')
        modified.write_text(source); modified.chmod(0o644)
        result=docker('run','--rm','--name',PREFIX,'--label',LABEL,'--network','none','--read-only',
            '--cap-drop','ALL','--cap-add','SETUID','--cap-add','SETGID','--cap-add','SYS_ADMIN',
            '--cap-add','SYS_CHROOT','--cap-add','DAC_OVERRIDE','--cap-add','CHOWN','--cap-add','FOWNER',
            '--security-opt','no-new-privileges','--user','0:0',
            '--tmpfs','/tmp:rw,exec,nosuid,size=1073741824,mode=1777',
            '--mount',f'type=volume,source={system},target=/system',
            '--mount',f'type=volume,source={home},target=/home/maple',
            '--mount',f'type=volume,source={persona},target=/persona,readonly',
            '--mount',f'type=bind,source={modified},target=/fixture-supervisor.py,readonly',
            '--env','HOME=/home/maple','--env','TMPDIR=/tmp',IMAGE,
            '/usr/bin/python3','-I','/fixture-supervisor.py',
            '--uid','10000','--gid','10000','--socket-gid','10010','--subid-base','1073741824',
            '--image',IMAGE,'--','/usr/bin/python3','-I','/home/maple/probe.py')
        print(result.stdout.strip())
finally:
    inspected=docker('inspect',PREFIX,check=False)
    if inspected.returncode==0:
        item=json.loads(inspected.stdout)[0]
        if item['Config'].get('Labels',{}).get('maple.fixture')!=PREFIX: raise ValueError('Unexpected container owner')
        docker('rm','--force',PREFIX)
    for name in reversed(volumes):
        item=json.loads(docker('volume','inspect',name).stdout)[0]
        if item.get('Labels',{}).get('maple.fixture')!=PREFIX: raise ValueError('Unexpected volume owner')
        docker('volume','rm',name)
    print('Task-owned container and volumes removed')
