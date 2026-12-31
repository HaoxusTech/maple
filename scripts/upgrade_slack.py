"""Operator cron for switching to a deployment-prepared local Slack container."""

import argparse
import fcntl
import json
import re
import subprocess
import time
from pathlib import Path


def docker(*args):
    return subprocess.run(['docker', *args], check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=100, text=True).stdout.strip()


def inspect(name):
    return json.loads(docker('container','inspect',name))[0]


def settings(container):
    """Compare mounted state and execution settings without printing credentials."""
    config, host = container['Config'], container['HostConfig']
    image = container['Image']
    args = config['Cmd'].copy()
    index = args.index('--sandbox-image') + 1
    # Allow migration from a previous single-image release only as the current service.
    sandbox = config['Labels'].get('maple.sandbox-image', image)
    if args[index] != sandbox or host['AutoRemove'] or host['Privileged']:
        raise ValueError('Expected a retained service with a pinned Sandbox image')
    args[index] = None
    env = dict(item.split('=', 1) for item in config['Env'])
    if env.pop('MAPLE_REVISION') != config['Labels']['org.opencontainers.image.revision']:
        raise ValueError('Inconsistent build identity')
    return (args, {k:None if v == image else v for k,v in env.items()},
            {k:config[k] for k in ('User','Entrypoint','WorkingDir')},
            sorted((m['Destination'],m['Source'],m['RW']) for m in container['Mounts']),
            {k:host.get(k) for k in ('NetworkMode','ReadonlyRootfs','GroupAdd','CapAdd','CapDrop',
                                    'SecurityOpt','Tmpfs','Memory','RestartPolicy','PidMode','IpcMode')})


def prepare(current, candidate, job):
    if (candidate['State']['Running'] or candidate['State']['Status'] != 'created'
            or settings(current) != settings(candidate)):
        raise ValueError('Replacement does not preserve deployment settings')
    image = candidate['Image']
    sandbox = candidate['Config']['Labels'].get('maple.sandbox-image')
    if (not sandbox or sandbox == image or
            docker('image','inspect','--format','{{index .Config.Labels "maple.role"}} '
                   '{{index .Config.Labels "org.opencontainers.image.revision"}}',sandbox)
            != 'sandbox ' + job['target']):
        raise ValueError('Wrong Sandbox image')
    if candidate['Config']['Labels']['org.opencontainers.image.revision'] != job['target']:
        raise ValueError('Wrong release')
    if docker('run','--rm','--network','none','--entrypoint','git',image,
              '-C','/opt/maple-source','rev-parse','HEAD') != job['target']:
        raise ValueError('Source does not match release')
    docker('run','--rm','--network','none','--entrypoint','python3',image,
           '-m','scripts.run_shared_slack_service','--help')


def update(service, candidate, socket):
    current = inspect(service)
    uid = current['Config']['User'].split(':')[0]
    def control(operation, event='-'):
        raw = docker('exec',service,'python3','-m','maple.slack_pause_control',
                     '--socket',socket,'--peer-uid',uid,'--event',event,operation)
        if operation.startswith('upgrade-'):
            return json.loads(raw)

    job = control('upgrade-check')
    if job['status'] == 'none' or job['paused'] or not job['connected']:
        return 'no change'
    event = job['event']
    if job['running'] == job['target']:
        # A transient failure before claiming the notification leaves it pending.
        if control('upgrade-verify',event) != {'status':'verified','running':job['target']}:
            return 'origin not verified'
        return control('upgrade-finish',event)['status']
    if job['running'] != job['previous']:
        raise RuntimeError('Service changed outside this upgrade')
    if not job['idle']:
        return 'waiting for active work'
    try:
        if control('upgrade-verify',event) != {'status':'verified','running':job['previous']}:
            return 'origin not verified'
        if not job['selected']:
            raise ValueError('Release selection changed')
        replacement = inspect(candidate)
        prepare(current, replacement, job)
    except (ValueError, KeyError, subprocess.SubprocessError):
        return control('upgrade-finish',event)['status']

    def verify(revision):
        for _ in range(30):
            try:
                result = control('upgrade-verify',event)
                if result == {'status':'verified','running':revision}:
                    return
            except subprocess.SubprocessError:
                pass
            if not inspect(service)['State']['Running']:
                break
            time.sleep(1)
        raise RuntimeError('Slack did not verify the replacement')

    old, new = current['Id'], replacement['Id']
    control('pause')
    try:
        check = control('upgrade-check')
    except Exception:
        if inspect(service)['Id'] == old:
            control('resume')
        raise
    if inspect(service)['Id'] != old:
        raise RuntimeError('Service changed while pausing')
    if check != {**job,'paused':True}:
        control('resume')
        return 'waiting for active work'
    try:
        docker('stop','--time','60',old)
        docker('rename',old,service+'-previous-'+old[:12])
        docker('rename',new,service)
        docker('start',new)
        verify(job['target'])
    except Exception:
        # Restore by immutable container ID even if a rename failed halfway.
        if inspect(new)['Name'] == '/'+service:
            if inspect(new)['State']['Running']:
                docker('stop','--time','60',new)
            docker('rename',new,candidate)
        if inspect(old)['Name'] != '/'+service:
            docker('rename',old,service)
        if not inspect(old)['State']['Running']:
            docker('start',old)
        verify(job['previous'])
    control('resume')
    # A lost notification acknowledgement must never trigger another switch.
    return control('upgrade-finish',event)['status']


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('service')
    parser.add_argument('candidate')
    parser.add_argument('socket')
    args = parser.parse_args()
    if not all(re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]*', v) for v in (args.service,args.candidate)):
        parser.error('Expected local container names')
    with (Path('/run/lock') / ('maple-upgrade-'+args.service)).open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        print(update(args.service, args.candidate, args.socket))
