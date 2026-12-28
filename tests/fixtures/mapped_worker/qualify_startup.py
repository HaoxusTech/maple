"""Exercise Python startup isolation across disposable mapped-worker containers.

Run with Docker access against the built qualification image, for example:
    python3 qualify_startup.py sha256:<qualification-image-id>
"""
import re
import subprocess
import sys
import uuid


def main():
    if len(sys.argv) != 2 or not re.fullmatch(r'sha256:[0-9a-f]{64}', sys.argv[1]):
        raise SystemExit('Pass the exact qualification image ID')
    image = sys.argv[1]
    prefix = 'maple-startup-fixture-' + uuid.uuid4().hex
    volumes = [prefix + '-' + name for name in ('relay', 'system', 'home')]
    created = []
    def docker(*args):
        return subprocess.run(['docker', *args], check=True)
    try:
        for volume in volumes:
            docker('volume', 'create', '--label', 'maple.fixture=startup-regression', volume)
            created.append(volume)
        relay, system, home = volumes
        docker('run', '--rm', '--network', 'none', '--user', '0:0',
               '--mount', f'type=volume,source={home},target=/home/maple',
               image, 'chown', '10000:10000', '/home/maple')
        def worker(mode):
            docker('run', '--rm', '--network', 'none', '--read-only', '--cap-drop', 'ALL',
                   '--cap-add', 'SETUID', '--cap-add', 'SETGID', '--cap-add', 'SYS_ADMIN',
                   '--cap-add', 'SYS_CHROOT', '--cap-add', 'DAC_OVERRIDE', '--cap-add', 'CHOWN',
                   '--cap-add', 'FOWNER', '--security-opt', 'no-new-privileges', '--user', '0:0',
                   '--tmpfs', '/tmp:rw,exec,nosuid,size=1073741824,mode=1777',
                   '--mount', f'type=volume,source={relay},target=/relay,readonly',
                   '--mount', f'type=volume,source={system},target=/system',
                   '--mount', f'type=volume,source={home},target=/home/maple',
                   '--env', 'HOME=/home/maple', '--env', 'TMPDIR=/tmp',
                   '--env', 'MAPLE_STARTUP_FIXTURE=1', '--env', 'PYTHONDONTWRITEBYTECODE=1',
                   image, '/usr/bin/python3', '-I', '/opt/maple/scripts/run_mapped_worker.py',
                   '--uid', '10000', '--gid', '10000', '--socket-gid', '10010',
                   '--subid-base', '1073741824', '--image', image, '--',
                   '/usr/bin/python3', '-I', '/opt/maple/tests/fixtures/mapped_worker/startup_probe.py', mode)
        worker('prepare')
        worker('verify-safe')
    finally:
        for volume in reversed(created):
            subprocess.run(['docker', 'volume', 'rm', volume], check=False)


if __name__ == '__main__':
    main()
