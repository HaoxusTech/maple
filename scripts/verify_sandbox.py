"""Exercise local Docker network isolation and read-only shared volumes."""

import argparse
import json
import select
import subprocess
import uuid

from maple.sandbox import inkbox_mounts, sandbox_command


SANDBOX_PROBE = r'''
import errno, json, os, socket
from pathlib import Path

for root in ("/workspace", "/home/maple", "/tmp"):
    (Path(root) / "maple-boundary-check").write_text("sandbox data")
(Path('/workspace') / 'inside-link').symlink_to('maple-boundary-check')
(Path('/workspace') / 'outside-link').symlink_to('/etc/passwd')

assert os.getuid() == 10000
assert not Path("/var/run/docker.sock").exists()
status = Path("/proc/self/status").read_text()
assert "CapEff:\t0000000000000000" in status
assert "NoNewPrivs:\t1" in status
try:
    (Path("/opt/maple") / "maple-boundary-check").write_text("unexpected")
except OSError as error:
    assert error.errno == errno.EROFS
else:
    raise AssertionError("container root unexpectedly writable")
assert {name for _, name in socket.if_nameindex()} == {"lo"}
results = {}
for name, family, address in (
    ("internet-v4", socket.AF_INET, ("1.1.1.1", 443)),
    ("metadata", socket.AF_INET, ("169.254.169.254", 80)),
    ("host-bridge", socket.AF_INET, ("172.17.0.1", 443)),
    ("internet-v6", socket.AF_INET6, ("2606:4700:4700::1111", 443)),
):
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(2)
        try:
            result = sock.connect_ex(address)
        except OSError as error:
            result = error.errno
        assert result != 0, name + " unexpectedly connected"
        results[name] = result
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns:
    try:
        dns.connect(("1.1.1.1", 53))
    except OSError as error:
        results["direct-dns"] = error.errno
    else:
        raise AssertionError("direct DNS unexpectedly had a route")
try:
    socket.getaddrinfo("example.com", 443)
except socket.gaierror:
    results["resolver"] = "failed as expected"
else:
    raise AssertionError("external name resolution unexpectedly succeeded")
print(json.dumps(results))
'''

INKBOX_PROBE = r'''
import errno, hashlib, json, sys, tempfile
from pathlib import Path
from maple.inkbox_files import capture_file

results = {}
for root in ("/sandbox/workspace", "/sandbox/home/maple", "/sandbox/tmp"):
    path = Path(root) / "maple-boundary-check"
    assert path.read_text() == "sandbox data"
    try:
        path.write_text("changed")
    except OSError as error:
        assert error.errno == errno.EROFS, (root, error)
        results[root] = "readable, read-only"
    else:
        raise AssertionError(root + " unexpectedly writable")
private = Path(tempfile.mkdtemp(dir='/tmp'))
for path in ('/home/maple/maple-boundary-check', '/tmp/maple-boundary-check'):
    with capture_file('/sandbox', path, private) as shared:
        assert shared.stream.read() == b'sandbox data'
    results[path] = 'captured'
with capture_file('/sandbox', '/workspace/inside-link', private) as linked:
    assert linked.stream.read() == b'sandbox data'
try:
    capture_file('/sandbox', '/workspace/outside-link', private)
except OSError:
    results['outside-link'] = 'refused'
else:
    raise AssertionError('outside link unexpectedly resolved')
with capture_file('/sandbox', '/workspace/maple-boundary-check', private) as snapshot:
    reviewed = snapshot.stream.read()
    assert reviewed == b'sandbox data'
    print(json.dumps({'phase': 'captured'}), flush=True)
    assert sys.stdin.readline().strip() == 'changed'
    assert (Path('/sandbox/workspace') / 'maple-boundary-check').read_text() == 'changed by sandbox'
    snapshot.stream.seek(0)
    used = snapshot.stream.read()
    assert used == reviewed and snapshot.sha256 == hashlib.sha256(used).hexdigest()
    results['snapshot'] = 'reviewed bytes retained after Sandbox edit'
print(json.dumps(results), flush=True)
'''


def run(command):
    try:
        return subprocess.run(command, check=True, text=True, capture_output=True, timeout=40).stdout.strip()
    except subprocess.CalledProcessError as error:
        raise RuntimeError(f"Docker command failed ({error.returncode}): {error.stderr.strip()}") from error


def verify(image):
    suffix = uuid.uuid4().hex
    volumes = [f"maple-boundary-{name}-{suffix}" for name in ("workspace", "home", "tmp")]
    created = []
    try:
        # A separate network-enabled control proves this DNS server can answer
        # before the no-network Sandbox tests its route to the same server.
        run(["docker", "run", "--rm", "--dns", "1.1.1.1", image, "python3", "-c",
             "import socket; assert socket.getaddrinfo('example.com', 443)"])
        for volume in volumes:
            if run(["docker", "volume", "create", volume]) != volume:
                raise RuntimeError("Docker created an unexpected volume")
            created.append(volume)
        sandbox = run(sandbox_command(image, *volumes, ["python3", "-c", SANDBOX_PROBE]))
        reader_name = f"maple-boundary-reader-{suffix}"
        reader = subprocess.Popen(["docker", "run", "-i", "--rm", "--name", reader_name,
                                   "--network", "none", "--read-only", "--tmpfs",
                                   "/tmp:uid=10000,gid=10000,mode=0700", "--user", "10000:10000",
                                   *inkbox_mounts(*volumes), image, "python3", "-c", INKBOX_PROBE],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  text=True)
        try:
            ready, _, _ = select.select([reader.stdout], [], [], 40)
            line = reader.stdout.readline() if ready else ""
            if not line and reader.poll() is not None:
                _, error = reader.communicate(timeout=10)
                raise RuntimeError(f"Trusted reader exited before capture: {error.strip()}")
            if not line or json.loads(line).get("phase") != "captured":
                raise RuntimeError("Trusted reader did not capture the file")
            run(sandbox_command(image, *volumes, ["python3", "-c",
                "from pathlib import Path; Path('/workspace/maple-boundary-check').write_text('changed by sandbox')"]))
            output, error = reader.communicate("changed\n", timeout=40)
            if reader.returncode:
                raise RuntimeError(f"Trusted reader failed ({reader.returncode}): {error.strip()}")
            reader_result = json.loads(output)
        finally:
            if reader.poll() is None:
                subprocess.run(["docker", "rm", "-f", reader_name], capture_output=True, text=True)
                try:
                    reader.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    reader.kill()
                    reader.wait(timeout=10)
        print("Network-enabled control: example.com resolved through 1.1.1.1")
        print("Sandbox network:", json.dumps(json.loads(sandbox), sort_keys=True))
        print("Trusted reader mounts and snapshot:", json.dumps(reader_result, sort_keys=True))
    finally:
        cleanup_errors = []
        for volume in reversed(created):
            result = subprocess.run(["docker", "volume", "rm", volume], capture_output=True, text=True)
            if result.returncode:
                cleanup_errors.append(f"{volume}: {result.stderr.strip()}")
        if cleanup_errors:
            raise RuntimeError("Could not remove test volumes: " + "; ".join(cleanup_errors))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", help="locally built Maple development image")
    verify(parser.parse_args().image)
