"""Exercise a disposable tmux/Codex cgroup after its fixture manager is killed.

Run as root in a new network namespace with a non-root fixture UID and GID.
This creates one uniquely named cgroup and kills only that group. It is not a
runtime supervisor, deployment isolation test, or durable recovery owner.
"""

import argparse
import asyncio
import ctypes
import errno
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import select
import socket as unix_socket
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import time
import uuid

import pyte

from maple.live import COMPOSER, OVERLAY_HINTS
from scripts.qualify_terminal_multiplexer import qualify


def no_new_privileges():
    if ctypes.CDLL(None,use_errno=True).prctl(38,1,0,0,0)!=0:
        os._exit(125)


async def child(binary, placement_fd, report_fd):
    async def report(pane_pid,server_pid,socket,followup):
        raw=json.dumps({'pane_pid':pane_pid,'server_pid':server_pid,'socket':socket,'followup':followup}).encode()+b'\n'
        if os.write(report_fd,raw)!=len(raw): raise RuntimeError('Fixture report was incomplete')
        os.close(report_fd)
        await asyncio.Event().wait()  # The external fixture owner kills this manager.
    await qualify(binary,placement_fd=placement_fd,on_active=report)


def read_file(directory,name):
    descriptor=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=directory)
    try: return os.read(descriptor,65536).decode('ascii')
    finally: os.close(descriptor)


def read_report(manager,report_fd,timeout=60):
    """Drain stderr while waiting, retaining only its bounded diagnostic tail."""
    stderr_fd=manager.stderr.fileno(); os.set_blocking(stderr_fd,False)
    tail=b''; raw=b''; readers={report_fd,stderr_fd}; deadline=time.monotonic()+timeout
    try:
        while True:
            remaining=deadline-time.monotonic()
            if remaining<=0: raise RuntimeError('Fixture manager did not report an active multiplexer')
            ready,_,_=select.select(readers,[],[],remaining)
            if not ready: raise RuntimeError('Fixture manager did not report an active multiplexer')
            if stderr_fd in ready:
                chunk=os.read(stderr_fd,65536)
                if chunk: tail=(tail+chunk)[-8192:]
                else: readers.remove(stderr_fd)
            if report_fd in ready:
                chunk=os.read(report_fd,4096)
                if not chunk: raise RuntimeError('Fixture manager report was incomplete')
                raw+=chunk
                if len(raw)>4096: raise RuntimeError('Fixture manager report was too large')
                if b'\n' in raw:
                    if not raw.endswith(b'\n') or raw.count(b'\n')!=1:
                        raise RuntimeError('Fixture manager report was invalid')
                    return raw
    except Exception as error:
        for _ in range(8):
            if stderr_fd not in readers: break
            try: chunk=os.read(stderr_fd,65536)
            except BlockingIOError: break
            if not chunk: break
            tail=(tail+chunk)[-8192:]
        if tail: error.add_note('Fixture stderr (last 8192 bytes):\n'+tail.decode('utf-8',errors='replace'))
        raise


def require_confined(pid,uid,gid):
    status=dict(line.split(':',1) for line in Path(f'/proc/{pid}/status').read_text().splitlines() if ':' in line)
    if (status.get('Uid','').split()!=[str(uid)]*4 or status.get('Gid','').split()!=[str(gid)]*4
            or status.get('Groups','').split() or status.get('CapEff','').strip()!='0000000000000000'
            or status.get('CapPrm','').strip()!='0000000000000000' or status.get('NoNewPrivs','').strip()!='1'):
        raise RuntimeError('Fixture process credentials were not confined')


def draft_visible(lines,followup):
    rows=[line.rstrip() for line in lines if line.strip()]
    return (len(rows)>=2 and rows[-2].strip()==COMPOSER+' '+followup
            and not any(hint in rows[-1] for hint in OVERLAY_HINTS))


def observe_reattachment(socket,uid,gid,env,followup):
    """Attach a fixture terminal and edit the draft without submitting it."""
    master,slave=pty.openpty(); process=None
    try:
        os.fchown(slave,uid,gid)
        fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack('HHHH',24,80,0,0))
        def setup():
            os.setsid(); fcntl.ioctl(slave,termios.TIOCSCTTY,0); no_new_privileges()
        process=subprocess.Popen(['/usr/bin/tmux','-S',str(socket),'attach-session','-t','fixture'],
            user=uid,group=gid,extra_groups=(),preexec_fn=setup,env={**env,'TERM':'xterm-256color'},
            stdin=slave,stdout=slave,stderr=slave)
        screen=pyte.Screen(80,24); stream=pyte.ByteStream(screen); deadline=time.monotonic()+5
        edited=followup[:-1]+'X'+followup[-1]; sent=False
        while time.monotonic()<deadline:
            if sent and draft_visible(screen.display,edited): return True
            if not sent and draft_visible(screen.display,followup):
                keys=b'\x1b[DX'
                if os.write(master,keys)!=len(keys): raise RuntimeError('Fixture terminal input was incomplete')
                sent=True
            ready,_,_=select.select([master],[],[],min(.1,max(0,deadline-time.monotonic())))
            if ready:
                try: raw=os.read(master,65536)
                except OSError: break
                if not raw: break
                stream.feed(raw)
            if process.poll() is not None: break
        return False
    finally:
        os.close(master); os.close(slave)
        if process is not None:
            try: process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill(); process.wait(timeout=5)


def observe_proxy_reconnection(tmux_socket,group_fd,uid,gid,pane_pid):
    """Observe a fixture TUI's reconnect attempt without restoring the proxy."""
    state=tmux_socket.parent/'state'
    if state.resolve(strict=True)!=state or state.stat().st_uid!=uid:
        raise RuntimeError('Invalid fixture observer directory')
    directory=os.open(state,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    listener=None; created=None; name=None
    try:
        names=[item for item in os.listdir(directory) if re.fullmatch(r'obs-[0-9a-f]{12}\.sock',item)]
        if len(names)!=1: raise RuntimeError('Expected one fixture observer socket')
        name=names[0]; original=os.stat(name,dir_fd=directory,follow_symlinks=False)
        if not stat.S_ISSOCK(original.st_mode) or original.st_uid!=uid:
            raise RuntimeError('Invalid fixture observer socket')
        path=f'/proc/self/fd/{directory}/{name}'
        check=unix_socket.socket(unix_socket.AF_UNIX,unix_socket.SOCK_STREAM)
        try:
            check.settimeout(.5)
            if check.connect_ex(path)!=errno.ECONNREFUSED:
                raise RuntimeError('Fixture observer socket is not stale')
        finally: check.close()
        current=os.stat(name,dir_fd=directory,follow_symlinks=False)
        if (current.st_dev,current.st_ino)!=(original.st_dev,original.st_ino):
            raise RuntimeError('Fixture observer socket changed')
        os.unlink(name,dir_fd=directory)
        listener=unix_socket.socket(unix_socket.AF_UNIX,unix_socket.SOCK_STREAM)
        mask=os.umask(0o077)
        try: listener.bind(path)
        finally: os.umask(mask)
        created=os.stat(name,dir_fd=directory,follow_symlinks=False)
        os.chown(name,uid,gid,dir_fd=directory,follow_symlinks=False)
        listener.listen(1)
        ready,_,_=select.select([listener],[],[],10)
        if not ready: raise RuntimeError('Fixture TUI did not reconnect to the observer socket')
        connection,_=listener.accept()
        try:
            peer,peer_uid,_=struct.unpack('3i',connection.getsockopt(
                unix_socket.SOL_SOCKET,unix_socket.SO_PEERCRED,struct.calcsize('3i')))
            members={int(value) for value in read_file(group_fd,'cgroup.procs').split()}
            if peer!=pane_pid or peer_uid!=uid or peer not in members:
                raise RuntimeError('Unexpected fixture observer peer')
            connection.settimeout(2); raw=b''
            while b'\r\n\r\n' not in raw and len(raw)<8192:
                chunk=connection.recv(8192-len(raw))
                if not chunk: break
                raw+=chunk
            if not raw.startswith(b'GET ') or b'upgrade: websocket' not in raw.lower():
                raise RuntimeError('Fixture observer did not receive a WebSocket upgrade')
        finally: connection.close()
    finally:
        try:
            if listener is not None: listener.close()
            if created is not None:
                current=os.stat(name,dir_fd=directory,follow_symlinks=False)
                if (current.st_dev,current.st_ino)!=(created.st_dev,created.st_ino):
                    raise RuntimeError('Fixture observer socket identity changed')
                os.unlink(name,dir_fd=directory)
        finally:
            os.close(directory)


def kill_and_drain(group,directory,identity):
    info=group.stat(); opened=os.fstat(directory)
    if ((info.st_dev,info.st_ino)!=identity or (opened.st_dev,opened.st_ino)!=identity
            or group.resolve(strict=True)!=group or group.parent!=Path('/sys/fs/cgroup')
            or re.fullmatch(r'maple-terminal-fixture-[0-9a-f]{32}',group.name) is None
            or opened.st_uid!=0 or opened.st_mode & 0o077):
        raise RuntimeError('Fixture cgroup identity changed; refusing cleanup')
    if 'populated 0' not in read_file(directory,'cgroup.events'):
        descriptor=os.open('cgroup.kill',os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=directory)
        try:
            if os.write(descriptor,b'1')!=1: raise RuntimeError('Fixture cgroup kill was incomplete')
        finally: os.close(descriptor)
    deadline=time.monotonic()+10
    while 'populated 0' not in read_file(directory,'cgroup.events'):
        if time.monotonic()>=deadline: raise RuntimeError('Fixture cgroup did not drain')
        time.sleep(.05)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary')
    parser.add_argument('--uid',type=int)
    parser.add_argument('--gid',type=int)
    parser.add_argument('--child-placement',type=int,help=argparse.SUPPRESS)
    parser.add_argument('--child-report',type=int,help=argparse.SUPPRESS)
    args=parser.parse_args()
    if args.child_placement is not None or args.child_report is not None:
        if (os.geteuid()==0 or args.uid is not None or args.gid is not None
                or type(args.child_placement) is not int or args.child_placement<3
                or type(args.child_report) is not int or args.child_report<3):
            raise ValueError('An unprivileged fixture child and two descriptors are required')
        asyncio.run(child(args.binary,args.child_placement,args.child_report))
        return
    if os.geteuid()!=0 or type(args.uid) is not int or args.uid<=0 or type(args.gid) is not int or args.gid<=0:
        raise ValueError('Root and an unprivileged fixture UID and GID are required')
    if subprocess.check_output(['/usr/bin/tmux','-V'],timeout=5).decode().strip()!='tmux 3.4':
        raise ValueError('The fixture requires tmux 3.4')
    interfaces={line.split(':',1)[0].strip() for line in Path('/proc/net/dev').read_text().splitlines()[2:] if ':' in line}
    if os.stat('/proc/self/ns/net').st_ino==os.stat('/proc/1/ns/net').st_ino or interfaces!={'lo'}:
        raise ValueError('A new network namespace with only loopback is required')
    subprocess.run(['/usr/sbin/ip','link','set','lo','up'],check=True)
    root=Path('/sys/fs/cgroup').resolve(strict=True)
    if root!=Path('/sys/fs/cgroup') or not (root/'cgroup.controllers').is_file():
        raise ValueError('A writable cgroup v2 root is required')
    group=root/('maple-terminal-fixture-'+uuid.uuid4().hex)
    group.mkdir(mode=0o700)
    directory=placement=read_fd=write_fd=None; manager=temporary=None
    try:
        directory=os.open(group,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        info=os.fstat(directory); identity=(info.st_dev,info.st_ino)
        if 'populated 0' not in read_file(directory,'cgroup.events'):
            raise RuntimeError('Fixture cgroup was not empty')
        placement=os.open('cgroup.procs',os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=directory)
        read_fd,write_fd=os.pipe2(os.O_CLOEXEC)
        temporary=tempfile.TemporaryDirectory(prefix='maple-terminal-cgroup-')
        home=temporary.name
        os.chown(home,args.uid,args.gid); os.chmod(home,0o700)
        repository=Path(__file__).resolve().parents[1]
        env={'HOME':home,'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','PYTHONPATH':str(repository)}
        manager=subprocess.Popen([sys.executable,'-m','scripts.qualify_terminal_multiplexer_cgroup',args.binary,
            '--child-placement',str(placement),'--child-report',str(write_fd)],cwd=repository,env=env,
            user=args.uid,group=args.gid,extra_groups=(),pass_fds=(placement,write_fd),
            preexec_fn=no_new_privileges,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        os.close(write_fd); write_fd=None
        raw=read_report(manager,read_fd)
        report=json.loads(raw)
        if (not isinstance(report,dict) or set(report)!={'pane_pid','server_pid','socket','followup'}
                or any(type(report[key]) is not int or report[key]<=0 for key in ('pane_pid','server_pid'))
                or report['pane_pid']==report['server_pid']
                or report['followup']!='unsent follow-up fixture' or not isinstance(report['socket'],str)):
            raise RuntimeError('Invalid fixture manager report')
        socket=Path(report['socket'])
        if (not socket.is_absolute() or not socket.is_relative_to(Path(home))
                or socket.resolve(strict=True)!=socket or socket.stat().st_uid!=args.uid
                or not stat.S_ISSOCK(socket.stat().st_mode)):
            raise RuntimeError('Invalid fixture multiplexer socket')
        for pid in (manager.pid,report['pane_pid'],report['server_pid']): require_confined(pid,args.uid,args.gid)
        members={int(value) for value in read_file(directory,'cgroup.procs').split()}
        if not {report['pane_pid'],report['server_pid']}<=members or manager.pid in members:
            raise RuntimeError('Fixture processes were not placed in the intended cgroup')
        manager.kill(); manager.wait(timeout=10)
        if 'populated 1' not in read_file(directory,'cgroup.events'):
            raise RuntimeError('Fixture cgroup did not survive manager termination')
        observations=[]; previous=0.0
        for delay in (.5,2.0,5.0):
            time.sleep(delay-previous); previous=delay
            pane=subprocess.run(['/usr/bin/tmux','-S',str(socket),'capture-pane','-p','-t','fixture:0.0'],
                user=args.uid,group=args.gid,extra_groups=(),preexec_fn=no_new_privileges,env=env,
                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=5)
            if len(pane.stdout)>65536: raise RuntimeError('Fixture pane output was too large')
            outcome=('unavailable' if pane.returncode else
                     'visible' if draft_visible(pane.stdout.decode('utf-8',errors='replace').splitlines(),
                                                report['followup']) else 'not visible')
            observations.append((delay,outcome))
        print('Unsent fixture follow-up after manager exit:',observations)
        reattached=observe_reattachment(socket,args.uid,args.gid,env,report['followup'])
        print('Fresh terminal displayed and edited the follow-up after manager exit:',reattached)
        if not reattached or any(outcome!='visible' for _,outcome in observations):
            raise RuntimeError('Fixture follow-up was not consistently visible after manager exit')
        observe_proxy_reconnection(socket,directory,args.uid,args.gid,report['pane_pid'])
        print('The same fixture Codex pane attempted a WebSocket observer reconnection.')
        kill_and_drain(group,directory,identity)
        print('The active unprivileged fixture manager was killed; the external owner drained its native cgroup.')
        print('Fixture only: no durable recovery owner, deployment isolation, audit bridge or Slack identity was tested.')
    finally:
        if manager is not None and manager.poll() is None:
            manager.kill(); manager.wait(timeout=10)
        if manager is not None and manager.stderr is not None: manager.stderr.close()
        for descriptor in (placement,read_fd,write_fd):
            if descriptor is not None: os.close(descriptor)
        if directory is not None:
            try: kill_and_drain(group,directory,identity)
            finally: os.close(directory)
        group.rmdir()
        if temporary is not None: temporary.cleanup()


if __name__=='__main__':
    main()
