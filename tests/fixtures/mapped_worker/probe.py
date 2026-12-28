"""Exercise the real mapped-root startup in a disposable container only."""

import os
from pathlib import Path
import shutil
import socket
import subprocess
import time


if os.environ.get('MAPLE_MAPPED_FIXTURE')!='1':
    raise SystemExit('Use only in the explicitly enabled disposable container')
if os.geteuid()!=0: raise SystemExit('Worker is not root inside its namespace')
uid_map=Path('/proc/self/uid_map').read_text()
if not any(line.split()==['0','10000','1'] for line in uid_map.splitlines()):
    raise SystemExit('Worker root is not mapped to host UID 10000')
child=os.fork()
if child==0:
    try: os.setuid(65534)
    except OSError: os._exit(0)
    os._exit(1)
_,status=os.waitpid(child,0)
if not os.WIFEXITED(status) or os.WEXITSTATUS(status)!=0:
    raise SystemExit('Worker can impersonate the unmapped InkBox peer')
try:
    os.readlink('/proc/1/root')
except PermissionError:
    pass
else:
    raise SystemExit('Worker can inspect the bootstrap process root')
probe=socket.socket(); probe.settimeout(2)
if probe.connect_ex(('1.1.1.1',80))==0: raise SystemExit('Worker unexpectedly has direct network access')
probe.close()
proxy=socket.socket(); proxy.settimeout(2)
if proxy.connect_ex(('127.0.0.1',18438))==0:
    raise SystemExit('The old package download proxy is still listening')
proxy.close()
environment={**os.environ,'PATH':'/opt/maple/bin:/usr/bin:/bin'}
for name in ('apt','apt-get','maple-apt','pip','pip3','npm','npx'):
    result=subprocess.run([name,'install','fixture-package'],env=environment,
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=False,timeout=10)
    if result.returncode!=1 or b'Package installation is not supported' not in result.stderr:
        raise SystemExit(name+' did not return the sandbox installation message')
for args in (['/usr/bin/maple-apt','install','fixture-package'],
             ['/bin/bash','-lc','apt install fixture-package']):
    result=subprocess.run(args,env=environment,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          check=False,timeout=10)
    if result.returncode!=1 or b'Package installation is not supported' not in result.stderr:
        raise SystemExit('The package helper or login shell did not return the installation message')
for name in ('python3','curl','wget','git','jq','w3m','pdfinfo','crontab',
             'maple-web','maple-event','maple-audit-history'):
    if shutil.which(name,path=environment['PATH']) is None:
        raise SystemExit('A preinstalled demo tool is missing: '+name)
subprocess.run(['/usr/bin/python3','-c','import datetime, decimal, json, urllib.parse'],check=True)
mode=os.environ['MAPLE_FIXTURE_MODE']
if mode=='initial':
    Path('/var/lib/maple-policy-fixture').write_text('retained',encoding='utf-8')
    entry='* * * * * echo cron-fired >> /home/maple/cron-fixture-output\n'
    subprocess.run(['/usr/bin/crontab','-'],input=entry.encode(),check=True)
    if subprocess.check_output(['/usr/bin/crontab','-l']).decode()!=entry:
        raise SystemExit('crontab did not retain the job')
    deadline=time.monotonic()+75
    while time.monotonic()<deadline:
        path=Path('/home/maple/cron-fixture-output')
        if path.exists() and 'cron-fired' in path.read_text(): break
        time.sleep(.25)
    else: raise SystemExit('real cron did not run the installed job')
    print('mapped root; direct network blocked; package commands refused; demo tools available; real cron fired',flush=True)
elif mode=='recreate':
    if Path('/var/lib/maple-policy-fixture').read_text(encoding='utf-8')!='retained':
        raise SystemExit('the worker system state was not retained')
    if b'cron-fixture-output' not in subprocess.check_output(['/usr/bin/crontab','-l']):
        raise SystemExit('the cron job was not retained')
    print('system state, cron job, demo tools and command refusals survived worker container recreation',flush=True)
else:
    raise SystemExit('Unknown fixture mode')
