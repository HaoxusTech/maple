"""Exercise separate local Sandbox, InkBox and CheckBox mount namespaces."""

import argparse
import json
from pathlib import Path
import select
import subprocess
import uuid

from maple.sandbox import BoundaryVolumes, boundary_sandbox_command, checkbox_command, inkbox_command


INITIALIZE = r'''
import os
from pathlib import Path
for name in ('workspace','home','tmp','inkbox','rules','checkbox','relay','channel','gateway','worker'):
    root = Path('/vol') / name
    os.chown(root, 10000, 10000)
    os.chmod(root, 0o700)
for name in ('workspace', 'home', 'tmp'):
    root = Path('/vol') / name
    os.chmod(root, 0o755)
    (root / '.fixture-seed').touch()
os.chown(Path('/vol/inkbox'), 10001, 10001)
for name in ('rules', 'checkbox'):
    os.chown(Path('/vol') / name, 10002, 10010)
for name, owner in (('channel', 10002), ('gateway', 10001), ('relay', 10001), ('worker', 10000)):
    os.chown(Path('/vol') / name, owner, 10010)
    os.chmod(Path('/vol') / name, 0o2770)
(Path('/vol/rules') / 'fixture-rule').write_text('fixture only')
'''

SANDBOX = r'''
import errno, os, socket
from pathlib import Path
assert os.getuid() == 10000
for root in ('/workspace', '/home/maple', '/tmp'):
    shared = Path(root) / 'boundary-input'
    shared.write_text('sandbox data')
    shared.chmod(0o644)
    private = Path(root) / 'private-input'
    private.write_text('owner only')
    private.chmod(0o600)
assert {name for _, name in socket.if_nameindex()} == {'lo'}
assert not Path('/trusted/inkbox-private').exists()
assert not Path('/trusted/checkbox-private').exists()
assert not Path('/rules/fixture-rule').exists()
assert not Path('/var/run/docker.sock').exists()
assert not Path('/check-channel/check.sock').exists()
assert not Path('/governor-gateway/model.sock').exists()
relay = Path('/relay/inkbox.sock')
if relay.exists():
    import asyncio
    from maple.worker_transport import WorkerServer
    async def exercise():
        done = asyncio.Event()
        class Worker:
            async def send(self, text, correlation):
                assert text == 'original fixture Ω\nsecond line' and correlation == 'fixture-id'
                return {'accepted': True}
        service = WorkerServer(Worker()); original = service.handle
        async def tracked(reader, writer):
            try: await original(reader, writer)
            finally: done.set()
        service.handle = tracked
        server = await service.listen('/worker/worker.sock')
        os.chmod('/worker/worker.sock', 0o660)
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.connect(str(relay)); connection.sendall(b'sandbox fixture'); assert connection.recv(32) == b'inkbox fixture'
            try: relay.unlink()
            except OSError as error: assert error.errno == errno.EROFS
            else: raise AssertionError('Sandbox can replace the InkBox socket')
            await asyncio.wait_for(done.wait(), 20)
        finally: server.close(); await server.wait_closed()
    asyncio.run(exercise())
print('sandbox isolation confirmed')
'''

INKBOX = r'''
import errno, json, socket, sys
from pathlib import Path
import os
assert os.getuid() == 10001 and 10010 in os.getgroups()
for root in ('/sandbox/workspace','/sandbox/home/maple','/sandbox/tmp'):
    path = Path(root) / 'boundary-input'
    assert path.read_text() == 'sandbox data'
    try: path.write_text('unexpected')
    except OSError as error: assert error.errno == errno.EROFS
    else: raise AssertionError('Sandbox mount is writable in InkBox')
    try: (Path(root) / 'private-input').read_text()
    except PermissionError: pass
    else: raise AssertionError('InkBox unexpectedly read owner-only Sandbox data')
try: (Path('/trusted') / 'inkbox-private').write_text('private fixture')
except PermissionError as error:
    info = Path('/trusted').stat()
    raise RuntimeError(f'trusted directory uid={info.st_uid} mode={info.st_mode:o}') from error
assert not Path('/rules/fixture-rule').exists()
assert 'eth0' in {name for _, name in socket.if_nameindex()}
gateway = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
gateway.bind('/governor-gateway/model.sock'); Path('/governor-gateway/model.sock').chmod(0o660); gateway.listen(1)
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
    connection.connect('/check-channel/check.sock'); connection.sendall(b'inkbox fixture'); assert connection.recv(32) == b'checkbox fixture'
try: Path('/check-channel/check.sock').unlink()
except OSError as error: assert error.errno == errno.EROFS
else: raise AssertionError('InkBox can replace the CheckBox socket')
connection, _ = gateway.accept()
with connection:
    assert connection.recv(32) == b'checkbox model fixture'; connection.sendall(b'gateway fixture')
gateway.close()
listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
listener.bind('/relay/inkbox.sock'); Path('/relay/inkbox.sock').chmod(0o660); listener.listen(1)
print(json.dumps({'ready': 'inkbox'}), flush=True)
connection, _ = listener.accept()
with connection:
    assert connection.recv(32) == b'sandbox fixture'; connection.sendall(b'inkbox fixture')
listener.close()
import asyncio
from maple.worker_transport import WorkerClient
class Audit:
    def __init__(self): self.kinds = []
    async def record(self, kind, raw): self.kinds.append(kind)
async def exercise():
    audit = Audit()
    assert await WorkerClient('/worker/worker.sock', audit).send('original fixture Ω\nsecond line', 'fixture-id') == {'accepted': True}
    assert audit.kinds == ['worker_transport_request', 'worker_transport_response']
asyncio.run(exercise())
try: Path('/worker/worker.sock').unlink()
except OSError as error: assert error.errno == errno.EROFS
else: raise AssertionError('InkBox can replace the Sandbox worker socket')
assert sys.stdin.readline().strip() == 'done'
'''

CHECKBOX = r'''
import errno, json, socket, sys
from pathlib import Path
import os
assert os.getuid() == 10002
rule = Path('/rules/fixture-rule')
assert rule.read_text() == 'fixture only'
try: rule.write_text('unexpected')
except OSError as error: assert error.errno == errno.EROFS
else: raise AssertionError('rules mount is writable')
(Path('/trusted') / 'checkbox-private').write_text('private fixture')
assert not Path('/trusted/inkbox-private').exists()
assert not Path('/sandbox/workspace/boundary-input').exists()
assert not Path('/worker/worker.sock').exists()
assert {name for _, name in socket.if_nameindex()} == {'lo'}
listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
listener.bind('/check-channel/check.sock'); Path('/check-channel/check.sock').chmod(0o660); listener.listen(1)
print(json.dumps({'ready': 'checkbox'}), flush=True)
connection, _ = listener.accept()
with connection:
    assert connection.recv(32) == b'inkbox fixture'; connection.sendall(b'checkbox fixture')
listener.close()
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
    connection.connect('/governor-gateway/model.sock'); connection.sendall(b'checkbox model fixture'); assert connection.recv(32) == b'gateway fixture'
try: Path('/governor-gateway/model.sock').unlink()
except OSError as error: assert error.errno == errno.EROFS
else: raise AssertionError('CheckBox can replace the InkBox gateway socket')
assert sys.stdin.readline().strip() == 'done'
'''


def run(command):
    try:
        return subprocess.run(command, check=True, text=True, capture_output=True, timeout=40).stdout.strip()
    except subprocess.CalledProcessError as error:
        raise RuntimeError(f"Docker command failed ({error.returncode}): {error.stderr.strip()}") from error


def start(command, name, role):
    process = subprocess.Popen([*command[:2], "-i", "--name", name, *command[2:]],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    ready, _, _ = select.select([process.stdout], [], [], 40)
    line = process.stdout.readline() if ready else ""
    try:
        matched = bool(line) and json.loads(line).get("ready") == role
    except (ValueError, AttributeError):
        matched = False
    if not matched:
        if process.poll() is None:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True, text=True)
        _, error = process.communicate(timeout=10)
        raise RuntimeError(f"{role} did not start: {error.strip()}")
    return process


def verify(image):
    suffix = uuid.uuid4().hex
    names = [f"maple-trusted-{name}-{suffix}" for name in
             ("workspace", "home", "tmp", "inkbox", "rules", "checkbox", "relay", "channel", "gateway", "worker")]
    volumes = BoundaryVolumes(*names)
    created, running = [], []
    def with_source(command):
        index = command.index(image)
        return [*command[:index], '--mount', f'type=bind,source={Path(__file__).resolve().parents[1]},target=/opt/maple,readonly',
                '--env', 'PYTHONPATH=/opt/maple', *command[index:]]
    try:
        for name in names:
            existing = subprocess.run(["docker", "volume", "inspect", name], capture_output=True, text=True)
            if existing.returncode == 0:
                raise RuntimeError("A test volume name already exists")
            if run(["docker", "volume", "create", "--label", f"maple.test.owner={suffix}", name]) != name:
                raise RuntimeError("Docker created an unexpected volume")
            info = json.loads(run(["docker", "volume", "inspect", name]))[0]
            if (info.get("Labels") or {}).get("maple.test.owner") != suffix:
                raise RuntimeError("A test volume has an unexpected owner label")
            created.append(name)
        mounts = []
        for name, target in zip(names, ("workspace", "home", "tmp", "inkbox", "rules", "checkbox", "relay", "channel", "gateway", "worker")):
            mounts.extend(("--mount", f"type=volume,source={name},target=/vol/{target}"))
        run(["docker", "run", "--rm", "--network", "none", "--user", "0:0", *mounts,
             image, "python3", "-c", INITIALIZE])
        run(with_source(boundary_sandbox_command(image, volumes, ["python3", "-c", SANDBOX])))
        for role, command in (("checkbox", checkbox_command(image, volumes, ["python3", "-c", CHECKBOX])),
                              ("inkbox", inkbox_command(image, volumes, ["python3", "-c", INKBOX]))):
            name = f"maple-trusted-{role}-{suffix}"
            running.append((name, start(with_source(command), name, role)))
        run(with_source(boundary_sandbox_command(image, volumes, ["python3", "-c", SANDBOX])))
        for name, process in running:
            _, error = process.communicate("done\n", timeout=40)
            if process.returncode:
                raise RuntimeError(f"Trusted container {name} failed: {error.strip()}")
        print("Separate local containers passed private-volume isolation and actual worker transport checks.")
        print("This does not implement a governed relay, approval, audit, or a deployed network boundary.")
    finally:
        for name, process in running:
            if process.poll() is None:
                subprocess.run(["docker", "rm", "-f", name], capture_output=True, text=True)
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=10)
        failures = []
        for name in reversed(created):
            inspected = subprocess.run(["docker", "volume", "inspect", name], capture_output=True, text=True)
            if inspected.returncode or (json.loads(inspected.stdout)[0].get("Labels") or {}).get("maple.test.owner") != suffix:
                failures.append(f"{name}: ownership could not be verified")
                continue
            result = subprocess.run(["docker", "volume", "rm", name], capture_output=True, text=True)
            if result.returncode:
                failures.append(f"{name}: {result.stderr.strip()}")
        if failures:
            raise RuntimeError("Could not remove test volumes: " + "; ".join(failures))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    verify(parser.parse_args().image)
