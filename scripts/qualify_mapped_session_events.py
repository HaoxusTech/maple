"""Run a real-agent cron and local-Slack fixture in task-owned Docker resources."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import time
import uuid

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--image',required=True,help='Locally built worker image')
parser.add_argument('--checkout',type=Path,default=Path(__file__).resolve().parents[1])
parser.add_argument('--model-secret-dir',required=True,type=Path,help='Local gateway token and CA directory')
parser.add_argument('--model-endpoint',required=True,help='Local HTTPS model gateway /v1/responses URL')
parser.add_argument('--worker-package',required=True,type=Path,help='Pinned Codex package directory')
parser.add_argument('--output',required=True,type=Path,help='New transcript file in an owner-only directory')
args=parser.parse_args()
image=args.image
prefix = 'maple-agent-cron-fixture-' + uuid.uuid4().hex[:10]
checkout=args.checkout.resolve(strict=True)
base=checkout/'tests/fixtures/session_event'
model_secret=args.model_secret_dir.resolve(strict=True)
worker_package=args.worker_package.resolve(strict=True)
output=args.output
if (not (model_secret/'gateway-token').is_file() or not (model_secret/'ca-bundle.pem').is_file()
        or not (worker_package/'bin/codex').is_file()):
    raise ValueError('The local model credentials and pinned worker binary are required')
if (not output.is_absolute() or '..' in output.parts or output.parent.resolve(strict=True)!=output.parent
        or output.parent.stat().st_uid!=os.getuid() or output.parent.stat().st_mode & 0o077
        or output==checkout or checkout in output.parents):
    raise ValueError('Output must be a new file in an owner-only directory outside the checkout')
for path in (checkout,base,model_secret,worker_package):
    if any(char in str(path) for char in (',','\n','\r')):
        raise ValueError('Docker mount paths cannot contain commas or newlines')
output_fd=os.open(output,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
os.write(output_fd,b'{"status":"starting"}\n')
volumes = []
containers = []
result_code = 1


def docker(*args, check=True, timeout=90):
    result = subprocess.run(['/usr/bin/docker', *args], text=True, capture_output=True, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError('Docker fixture ' + args[0] + ' failed: ' + result.stderr[-1000:])
    return result.stdout.strip()


def volume(suffix):
    name = prefix + '-' + suffix
    docker('volume', 'create', '--label', 'maple.fixture=' + prefix, name)
    volumes.append(name)
    return name


try:
    image_id = docker('image', 'inspect', '--format', '{{.Id}}', image)
    relay, system, home = volume('relay'), volume('system'), volume('home')
    docker('run', '--rm', '--network', 'none', '--user', '0:0',
           '--mount', f'type=volume,source={relay},target=/relay', image,
           'chown', '10001:10010', '/relay')
    docker('run', '--rm', '--network', 'none', '--user', '0:0',
           '--mount', f'type=volume,source={relay},target=/relay', image, 'chmod', '0750', '/relay')
    docker('run', '--rm', '--network', 'none', '--user', '0:0',
           '--mount', f'type=volume,source={home},target=/home/maple',
           '--mount', f'type=bind,source={base}/worker.py,target=/fixture-worker.py,readonly',
           '--mount', f'type=bind,source={checkout}/templates/deployment-workspace/AGENTS.md,target=/fixture-guidance.md,readonly',
           '--mount', f'type=bind,source={checkout}/tests,target=/fixture-tests,readonly',
           image, '/bin/sh', '-c',
           'chown 10000:10000 /home/maple && cp /fixture-worker.py /home/maple/fixture-worker.py && '
           'cp /fixture-guidance.md /home/maple/fixture-guidance.md && '
           'mkdir /home/maple/fixture-tests && '
           'cp /fixture-tests/test_mediation.py /fixture-tests/test_sandbox_event_staging.py /home/maple/fixture-tests/ && '
           'chown 10000:10000 /home/maple/fixture-worker.py /home/maple/fixture-guidance.md '
           '/home/maple/fixture-tests /home/maple/fixture-tests/test_mediation.py '
           '/home/maple/fixture-tests/test_sandbox_event_staging.py')
    inkbox = prefix + '-inkbox'
    containers.append(inkbox)
    docker('run', '-d', '--name', inkbox, '--label', 'maple.fixture=' + prefix,
           '--network', 'host', '--read-only', '--user', '10001:10010',
           '--tmpfs', '/tmp:rw,nosuid,size=268435456,mode=1777',
           '--mount', f'type=volume,source={relay},target=/relay',
           '--mount', f'type=bind,source={base}/inkbox.py,target=/fixture-inkbox.py,readonly',
           '--mount', f'type=bind,source={checkout}/tests,target=/opt/maple/tests,readonly',
           '--mount', f'type=bind,source={model_secret},target=/model-secret,readonly',
           '--env', 'MAPLE_AGENT_CRON_FIXTURE=1', '--env', 'PYTHONPATH=/opt/maple',
           '--env', 'MAPLE_FIXTURE_MODEL_ENDPOINT='+args.model_endpoint,
           '--env', 'PYTHONDONTWRITEBYTECODE=1', '--env', 'SSL_CERT_FILE=/model-secret/ca-bundle.pem',
           image, '/opt/maple-venv/bin/python3', '/fixture-inkbox.py')
    for _ in range(30):
        logs = docker('logs', inkbox, check=False)
        if 'AGENT_CRON_INKBOX_READY' in logs:
            break
        if not docker('inspect', '--format', '{{.State.Running}}', inkbox, check=False) == 'true':
            raise RuntimeError('The isolated InkBox exited before becoming ready: ' + logs[-1000:])
        time.sleep(1)
    else:
        raise RuntimeError('The isolated InkBox did not become ready')
    worker = prefix + '-worker'
    containers.append(worker)
    print('Starting a real agent with synthetic input and a local Slack fixture.', flush=True)
    result_code = subprocess.call([
        '/usr/bin/docker', 'run', '--rm', '--name', worker, '--label', 'maple.fixture=' + prefix,
        '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--cap-add', 'SETUID',
        '--cap-add', 'SETGID', '--cap-add', 'SYS_ADMIN', '--cap-add', 'SYS_CHROOT',
        '--cap-add', 'DAC_OVERRIDE', '--cap-add', 'CHOWN', '--cap-add', 'FOWNER',
        '--security-opt', 'no-new-privileges', '--user', '0:0',
        '--tmpfs', '/tmp:rw,exec,nosuid,size=1073741824,mode=1777',
        '--mount', f'type=volume,source={relay},target=/relay,readonly',
        '--mount', f'type=volume,source={system},target=/system',
        '--mount', f'type=volume,source={home},target=/home/maple',
        '--mount', f'type=bind,source={worker_package},target=/codex,readonly',
        '--env', 'MAPLE_AGENT_CRON_FIXTURE=1', '--env', 'PYTHONDONTWRITEBYTECODE=1',
        '--env', 'HOME=/home/maple', '--env', 'TMPDIR=/tmp', image,
        '/usr/bin/python3', '-I', '/opt/maple/scripts/run_mapped_worker.py',
        '--uid', '10000', '--gid', '10000', '--socket-gid', '10010',
        '--subid-base', '1073741824', '--image', image_id, '--',
        '/opt/maple-venv/bin/python3', '-I', '/home/maple/fixture-worker.py'])
    transcript = docker('run', '--rm', '--network', 'none', '--user', '0:0',
                        '--mount', f'type=volume,source={home},target=/home/maple,readonly',
                        image, 'cat', '/home/maple/fixture-transcript.json', check=False)
    if transcript:
        parsed = json.loads(transcript)
        os.lseek(output_fd,0,os.SEEK_SET); os.ftruncate(output_fd,0)
        os.write(output_fd,json.dumps(parsed,ensure_ascii=False,indent=2).encode('utf-8'))
        os.fsync(output_fd)
        print('Private fixture transcript saved:', output, flush=True)
        print('Fixture status:', parsed.get('status'), flush=True)
    if result_code:
        raise RuntimeError('The natural-agent fixture did not pass')
finally:
    for name in reversed(containers):
        raw = docker('inspect', name, check=False)
        inspected = json.loads(raw) if raw else []
        if inspected:
            if (inspected[0]['Config'].get('Labels') or {}).get('maple.fixture') != prefix:
                raise RuntimeError('Refusing to remove a container owned by someone else')
            if name.endswith('-inkbox') and inspected[0]['State']['Running']:
                docker('stop', '--time', '10', name, check=False)
                print('Fixture InkBox summary:', docker('logs', name, check=False)[-2000:], flush=True)
            docker('rm', '--force', name, check=False)
    for name in reversed(volumes):
        raw = docker('volume', 'inspect', name, check=False)
        inspected = json.loads(raw) if raw else []
        if inspected:
            if (inspected[0].get('Labels') or {}).get('maple.fixture') != prefix:
                raise RuntimeError('Refusing to remove a volume owned by someone else')
            docker('volume', 'rm', name)
    os.close(output_fd)
