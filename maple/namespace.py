"""Process-lifetime fencing for a native app-server's PID namespace.

Bubblewrap's sync FD can close before a killed namespace init drains children.
A successor therefore requires the recorded init's positive death as well as
its application flock. The launch gate prevents unrecorded app-server work.
"""

import asyncio
import fcntl
import json
import os
from pathlib import Path
import select
import sys
import time


def boot_id():
    return Path('/proc/sys/kernel/random/boot_id').read_text().strip()


def start_time(pid):
    return Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[19]


def drained(directory, timeout=0):
    """Check the previous namespace init, never a cached child count or FD."""
    record = Path(directory) / 'namespace.json'
    if not record.exists():
        return True
    item = json.loads(record.read_text())
    if (item.get('version') != 1 or item.get('phase') != 'bound'
            or not isinstance(item.get('pid'), int) or item['pid'] <= 1
            or not isinstance(item.get('start_time'), str) or not item['start_time'].isdigit()
            or not isinstance(item.get('boot_id'), str) or not item['boot_id']):
        raise RuntimeError('Native namespace identity is incomplete; reconcile it before restarting.')
    if item['boot_id'] != boot_id():
        return True
    try:
        descriptor = os.pidfd_open(item['pid'])
    except ProcessLookupError:
        return True
    try:
        try:
            if start_time(item['pid']) != item['start_time']:
                return True  # The recorded process exited before this PID was reused.
        except FileNotFoundError:
            return True
        poller = select.poll()
        poller.register(descriptor, select.POLLIN)
        return any(events & select.POLLIN for _, events in poller.poll(int(timeout * 1000)))
    finally:
        os.close(descriptor)


def claim(directory, timeout=5):
    """Acquire the one runtime owner only after its previous namespace drained."""
    descriptor = os.open(Path(directory) / 'service.lock', os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if not drained(directory, timeout):
            raise RuntimeError('The previous native namespace is still draining; no successor was started.')
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def save(directory, item):
    path = Path(directory) / 'namespace.json'
    temporary = path.with_suffix('.next')
    descriptor = os.open(temporary, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(descriptor, 'w') as stream:
            json.dump(item, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


class Launch:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.info_read, self.info_write = os.pipe2(os.O_NONBLOCK)
        self.gate_read, self.gate_write = os.pipe()
        save(directory, {'version': 1, 'phase': 'starting'})

    @property
    def fds(self):
        return (self.info_write, self.gate_read)

    def command(self, command, lease):
        return ['bwrap', '--unshare-pid', '--die-with-parent', '--dev-bind', '/', '/',
                '--proc', '/proc', '--sync-fd', str(lease), '--info-fd', str(self.info_write),
                '--', sys.executable, str(Path(__file__).resolve()), str(self.gate_read), *command]

    async def bind(self):
        # Only the sandbox retains these ends after subprocess creation.
        os.close(self.info_write)
        self.info_write = None
        os.close(self.gate_read)
        self.gate_read = None
        data = b''
        deadline = time.monotonic() + 5
        while True:
            try:
                chunk = os.read(self.info_read, 4096)
            except BlockingIOError:
                chunk = None
            if chunk == b'':
                break
            if chunk:
                data += chunk
                if len(data) > 4096:
                    raise RuntimeError('Native namespace identity exceeded its limit.')
            if time.monotonic() >= deadline:
                raise RuntimeError('Native namespace identity was not confirmed.')
            await asyncio.sleep(.01)
        pid = json.loads(data)['child-pid']
        save(self.directory, {'version': 1, 'phase': 'bound', 'pid': pid,
                             'start_time': start_time(pid), 'boot_id': boot_id()})
        os.write(self.gate_write, b'G')
        self.close()

    def close(self):
        for name in ('info_read', 'info_write', 'gate_read', 'gate_write'):
            descriptor = getattr(self, name)
            if descriptor is not None:
                os.close(descriptor)
                setattr(self, name, None)


if __name__ == '__main__':
    # EOF is refusal, unlike Bubblewrap --block-fd (which also releases on EOF).
    descriptor = int(sys.argv[1])
    allowed = os.read(descriptor, 1) == b'G'
    os.close(descriptor)
    if not allowed:
        raise SystemExit('Native launch was not recorded; no app-server was started.')
    os.execvpe(sys.argv[2], sys.argv[2:], os.environ)
