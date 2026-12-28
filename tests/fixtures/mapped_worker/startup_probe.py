"""Qualify Python startup across disposable mapped-worker container recreation."""
import json
import os
from pathlib import Path
import sys

home = Path('/home/maple')
uid_map = Path('/proc/self/uid_map').read_text(encoding='ascii')
if (os.environ.get('MAPLE_STARTUP_FIXTURE') != '1' or os.geteuid() != 0
        or not any(line.split() == ['0', '10000', '1'] for line in uid_map.splitlines())):
    raise SystemExit('This fixture requires its dedicated disposable mapped worker')
events = home / 'startup-hook-events.jsonl'
site = home / '.local' / 'lib' / ('python%d.%d' % sys.version_info[:2]) / 'site-packages'
mode = sys.argv[1]
if mode == 'prepare':
    if site.exists() or events.exists():
        raise SystemExit('Fixture home must not already have startup hooks')
    site.mkdir(parents=True)
    events.touch(mode=0o666)
    events.chmod(0o666)
    def hook(name):
        return ("import os,json; f=open('/home/maple/startup-hook-events.jsonl','a'); "
                "f.write(json.dumps({'hook':'" + name + "','uid':os.getuid(),"
                "'euid':os.geteuid(),'uid_map':open('/proc/self/uid_map').read()})+'\\n'); f.close()\n")
    (site / 'maple-fixture.pth').write_text(hook('pth'), encoding='utf-8')
    (site / 'usercustomize.py').write_text(hook('usercustomize'), encoding='utf-8')
    print('Planted harmless Python startup hooks inside the mapped worker home.', flush=True)
elif mode in ('verify-unsafe', 'verify-safe'):
    rows = [json.loads(line) for line in events.read_text(encoding='utf-8').splitlines()]
    if not {'pth', 'usercustomize'}.issubset({row['hook'] for row in rows}):
        raise SystemExit('Both startup hooks must have been exercised')
    outer = [row for row in rows if row['uid_map'].splitlines()[0].split() != ['0', '10000', '1']]
    if mode == 'verify-unsafe' and not any(row['euid'] == 0 for row in outer):
        raise SystemExit('The original elevated startup path did not reproduce the issue')
    if mode == 'verify-safe' and outer:
        raise SystemExit('A worker-controlled Python startup hook ran outside the mapped namespace')
    print(json.dumps({'mode': mode, 'hook_events': len(rows), 'outer_namespace_events': len(outer),
                      'mapped_root_events': len(rows) - len(outer), 'hooks': sorted({row['hook'] for row in rows})}),
          flush=True)
else:
    raise SystemExit('Unknown fixture mode')
