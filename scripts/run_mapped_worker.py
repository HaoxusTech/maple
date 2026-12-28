"""Start a worker as root in a private Linux user and mount namespace.

This entry point is for the trusted Docker provisioner. The parent maps worker
root to the existing host worker UID and exits if either the native worker or
its cron helper stops. The persistent system volume is per user.
"""

import argparse
import ctypes
import fcntl
import grp
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time
import uuid


_NEWUSER=0x10000000
_NEWNS=0x00020000
_UNMAPPED=65534
_EXCLUDES=(
    'etc/shadow','etc/shadow-','etc/gshadow','etc/gshadow-','etc/.pwd.lock',
    'etc/security/opasswd','etc/ssl/private','var/cache/apt/archives/lock',
    'var/cache/apt/archives/partial','var/cache/ldconfig','var/cache/debconf/passwords.dat',
    'var/log/apt/term.log','var/log/btmp','var/lib/dpkg/lock','var/lib/dpkg/lock-frontend',
    'var/lib/dpkg/triggers/Lock',
    'etc/credstore','etc/credstore.encrypted','var/cache/private','var/log/private',
    'var/lib/private','var/spool/cron/crontabs','opt/maple','opt/maple-venv',
)


def _run(*argv):
    subprocess.run(argv,check=True,stdin=subprocess.DEVNULL)


def _directory(path):
    info=path.lstat()
    if not stat.S_ISDIR(info.st_mode) or path.is_symlink() or info.st_uid!=os.geteuid():
        raise ValueError('Worker system directory has unsafe ownership or type')


def _require_unprivileged_bootstrap(uid, gid):
    """Verify the outer supervisor cannot retain host-root capabilities."""
    status={}
    for line in Path('/proc/self/status').read_text(encoding='ascii').splitlines():
        key,separator,value=line.partition(':')
        if separator: status[key]=value.strip()
    if (os.getuid()!=uid or os.geteuid()!=uid or os.getgid()!=gid or os.getegid()!=gid
            or os.getgroups() or status.get('NoNewPrivs')!='1'
            or any(int(status.get(name,'1'),16)!=0 for name in ('CapEff','CapPrm','CapAmb'))):
        raise ValueError('Mapped worker bootstrap retained outer privileges')


def _initial_root(volume, system_base):
    """Create a complete root before publishing it, and refuse base changes."""
    root=volume/'rootfs'
    if root.exists():
        _directory(root)
        marker=root/'.maple-system-base'
        if marker.is_symlink() or marker.read_text(encoding='ascii').strip()!=system_base:
            raise ValueError('Worker system base changed; preserve and migrate the installed packages')
        return root
    if os.path.lexists(root): raise ValueError('Worker root is not a directory')
    stage=volume/('.initializing-'+uuid.uuid4().hex)
    stage.mkdir(mode=0o700)
    sources=[name for name in ('bin','sbin','lib','lib64','usr','etc','var','opt')
             if os.path.lexists('/'+name)]
    command=['/usr/bin/tar','-c','-C','/']+['--exclude='+name for name in _EXCLUDES]+sources
    with tempfile.TemporaryFile() as error_file:
        producer=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=error_file)
        try:
            extractor=subprocess.run(['/usr/bin/tar','-x','--no-same-owner','-C',str(stage)],
                stdin=producer.stdout,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,check=False)
            producer.stdout.close(); code=producer.wait()
            error_file.seek(0); errors=error_file.read()
        except BaseException:
            producer.kill(); producer.wait()
            raise
    if code or extractor.returncode:
        raise RuntimeError('Worker system image could not be copied completely: '+
                           (errors+extractor.stderr).decode('utf-8','replace')[-1000:])
    for name in ('proc','dev','sys','tmp','run','relay','worker','codex','persona','workspace',
                 'home/maple','approved-skills','opt/maple','opt/maple-venv','etc/ssl/private',
                 'var/cache/apt/archives/partial','var/cache/ldconfig','etc/credstore',
                 'etc/credstore.encrypted','var/cache/private','var/log/private','var/lib/private',
                 'var/spool/cron/crontabs'):
        (stage/name).mkdir(parents=True,exist_ok=True)
    os.chmod(stage/'tmp',0o1777)
    os.chmod(stage/'etc/ssl/private',0o700)
    cron_gid=grp.getgrnam('crontab').gr_gid
    if not 0<cron_gid<_UNMAPPED: raise ValueError('The cron group is not mapped')
    os.chown(stage/'var/spool/cron/crontabs',-1,cron_gid)
    os.chmod(stage/'var/spool/cron/crontabs',0o1730)
    (stage/'etc/shadow').write_text('root:*:19000:0:99999:7:::\n',encoding='ascii')
    os.chmod(stage/'etc/shadow',0o600)
    (stage/'etc/gshadow').write_text('root:*::\n',encoding='ascii')
    os.chmod(stage/'etc/gshadow',0o600)
    (stage/'.maple-system-base').write_text(system_base+'\n',encoding='ascii')
    os.rename(stage,root)
    descriptor=os.open(volume,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    try: os.fsync(descriptor)
    finally: os.close(descriptor)
    return root


def _target(root, name):
    target=root/name.lstrip('/')
    _directory(target)
    if target.resolve(strict=True)!=target or not target.is_relative_to(root):
        raise ValueError('Worker mount destination is unsafe')
    return target


def _mounts(root):
    _run('/usr/bin/mount','--make-rprivate','/')
    for name in ('proc','dev','sys'):
        _run('/usr/bin/mount','--rbind','/'+name,str(_target(root,name)))
    for name in ('tmp','home/maple','workspace','relay','worker','codex','persona',
                 'opt/maple','opt/maple-venv','local-git-relay','approved-skills'):
        source=Path('/')/name
        if not source.exists(): continue
        target=root/name
        if name in ('local-git-relay','approved-skills') and not target.exists(): target.mkdir(mode=0o700)
        _run('/usr/bin/mount','--bind',str(source),str(_target(root,name)))
    _run('/usr/bin/mount','-t','tmpfs','-o','rw,nosuid,nodev,mode=0755','tmpfs',str(_target(root,'run')))


def _mount_conversation(root):
    conversation=Path('/conversation')
    _directory(conversation)
    if stat.S_IMODE(conversation.stat().st_mode)!=0o700:
        raise ValueError('Conversation volume must be private')
    target=root/'conversation'
    target.mkdir(mode=0o700,exist_ok=True)
    _run('/usr/bin/mount','--bind',str(conversation),str(_target(root,'conversation')))



def _prepare_cron(group_path, spool, socket_gid):
    """Make cron's root jobs retain the already-authorized InkBox group."""
    info=group_path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_nlink!=1
            or info.st_mode&0o022 or info.st_size>1024*1024):
        raise ValueError('Worker group configuration is unsafe')
    text=group_path.read_text(encoding='utf-8')
    lines=text.splitlines()
    matches=[]; names=set()
    for index,line in enumerate(lines):
        parts=line.split(':')
        if len(parts)!=4 or not parts[2].isdigit():
            raise ValueError('Worker group configuration is invalid')
        names.add(parts[0])
        if int(parts[2])==socket_gid: matches.append(index)
    if len(matches)>1: raise ValueError('Worker socket group is ambiguous')
    changed=False
    if matches:
        index=matches[0]; parts=lines[index].split(':'); members=parts[3].split(',') if parts[3] else []
        if 'root' not in members:
            members.append('root'); parts[3]=','.join(members); lines[index]=':'.join(parts); changed=True
    else:
        name='maple-socket-'+str(socket_gid)
        if name in names: raise ValueError('Worker socket group name is already in use')
        lines.append(f'{name}:x:{socket_gid}:root'); changed=True
    if changed:
        fd,temp=tempfile.mkstemp(prefix='.maple-group-',dir=group_path.parent)
        try:
            os.fchmod(fd,stat.S_IMODE(info.st_mode))
            with os.fdopen(fd,'w',encoding='utf-8') as stream:
                stream.write('\n'.join(lines)+'\n'); stream.flush(); os.fsync(stream.fileno())
            os.replace(temp,group_path)
        finally:
            if os.path.exists(temp): os.unlink(temp)
    _directory(spool)
    # Debian cron compares the spool mtime in whole seconds. A crontab
    # installed in the same second as its first scan otherwise goes unnoticed.
    current=spool.stat()
    older=max(1,time.time_ns()-5_000_000_000)
    os.utime(spool,ns=(current.st_atime_ns,older),follow_symlinks=False)


def _drop_mount_authority():
    """Constrain the complete worker/cron process tree after trusted mounts.

    Removing only the worker child's capabilities leaves cron able to replace
    a read-only view. Drop from the supervisor before either child exists.
    """
    libc=ctypes.CDLL(None,use_errno=True)

    class Header(ctypes.Structure):
        _fields_=[('version',ctypes.c_uint32),('pid',ctypes.c_int)]

    class Data(ctypes.Structure):
        _fields_=[('effective',ctypes.c_uint32),('permitted',ctypes.c_uint32),('inheritable',ctypes.c_uint32)]

    header=Header(0x20080522,0)
    data=(Data*2)()
    if libc.capget(ctypes.byref(header),ctypes.byref(data))!=0:
        raise OSError(ctypes.get_errno(),'Cannot inspect worker capabilities')
    capabilities=(19,21)  # CAP_SYS_PTRACE and CAP_SYS_ADMIN
    for capability in capabilities:
        if libc.prctl(24,capability,0,0,0)!=0:  # PR_CAPBSET_DROP
            raise OSError(ctypes.get_errno(),'Cannot drop worker capability bounding set')
        index,bit=divmod(capability,32)
        for field in ('effective','permitted','inheritable'):
            setattr(data[index],field,getattr(data[index],field)&~(1<<bit))
    if libc.capset(ctypes.byref(header),ctypes.byref(data))!=0:
        raise OSError(ctypes.get_errno(),'Cannot drop worker capabilities')
    if libc.prctl(38,1,0,0,0)!=0:  # PR_SET_NO_NEW_PRIVS
        raise OSError(ctypes.get_errno(),'Cannot prevent worker privilege regain')
    status=dict(line.split(':',1) for line in Path('/proc/self/status').read_text(encoding='ascii').splitlines()
                if ':' in line)
    if (status.get('NoNewPrivs','').strip()!='1' or any(
            int(status.get(field,'ffffffffffffffff'),16)&(1<<capability)
            for field in ('CapEff','CapPrm','CapInh','CapAmb','CapBnd') for capability in capabilities)):
        raise ValueError('Worker mount and process-inspection authority remains available')


def _supervise(command, *, conversation):
    """Keep the per-user cron daemon tied to the legacy worker."""
    _drop_mount_authority()
    if conversation:
        os.execvpe(command[0],command,os.environ)
    env=dict(os.environ)
    processes=[]
    def forward(signum,_frame):
        for process in processes:
            if process.poll() is None:
                try: process.send_signal(signum)
                except ProcessLookupError: pass
    for sig in (signal.SIGTERM,signal.SIGINT): signal.signal(sig,forward)
    try:
        processes.append(subprocess.Popen(['/usr/sbin/cron','-f','-L','15'],env=env))
        processes.append(subprocess.Popen(command,env=env))
        while True:
            pid,status=os.wait()
            if any(process.pid==pid for process in processes):
                for process in processes:
                    if process.pid!=pid and process.poll() is None: process.terminate()
                for process in processes:
                    if process.pid!=pid: process.wait()
                return os.waitstatus_to_exitcode(status)
    finally:
        for process in processes:
            if process.poll() is None:
                process.kill(); process.wait()


def _child(args, ready, proceed):
    os.setgroups([args.socket_gid]); os.setgid(args.gid); os.setuid(args.uid)
    libc=ctypes.CDLL(None,use_errno=True)
    if libc.unshare(_NEWUSER|_NEWNS)!=0: raise OSError(ctypes.get_errno(),'unshare failed')
    os.write(ready,b'R')
    if os.read(proceed,1)!=b'G': raise RuntimeError('Namespace mapping was not confirmed')
    volume=Path('/system')
    _directory(volume)
    if stat.S_IMODE(volume.stat().st_mode)!=0o700: raise ValueError('Worker system volume must be private')
    manifest=Path('/opt/maple-system-base.sha256')
    if manifest.is_symlink(): raise ValueError('Worker system base manifest is unsafe')
    system_base=manifest.read_text(encoding='ascii').strip()
    if not re.fullmatch(r'[0-9a-f]{64}',system_base): raise ValueError('Worker system base manifest is invalid')
    lock=os.open(volume,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX)
        root=_initial_root(volume,system_base)
        _mounts(root)
        if args.conversation:
            _mount_conversation(root)
        else:
            _prepare_cron(root/'etc/group',root/'var/spool/cron/crontabs',args.socket_gid)
    finally:
        os.close(lock)
    os.chroot(root); os.chdir('/opt/maple')
    return _supervise(args.command,conversation=args.conversation)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('uid','gid','socket-gid','subid-base'):
        parser.add_argument('--'+name,type=int,required=True)
    parser.add_argument('--image',required=True)
    parser.add_argument('--conversation',action='store_true')
    parser.add_argument('command',nargs=argparse.REMAINDER)
    args=parser.parse_args()
    if args.command and args.command[0]=='--': args.command=args.command[1:]
    if (os.geteuid()!=0 or not args.command or args.uid<=0 or args.gid<=0
            or not 1<=args.socket_gid<65534 or args.socket_gid==args.gid
            or not 65536<=args.subid_base<=2**32-65535
            or any(args.subid_base<=value<args.subid_base+65533 for value in (args.uid,args.gid,args.socket_gid))
            or not re.fullmatch(r'sha256:[0-9a-f]{64}',args.image)):
        parser.error('Trusted namespace identities, image and command are required')
    volume=Path('/system')
    lock=os.open(volume,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX)
        info=os.fstat(lock)
        if info.st_uid==0 and not any(volume.iterdir()):
            os.fchown(lock,args.uid,args.gid); os.fchmod(lock,0o700)
        elif info.st_uid!=args.uid or info.st_gid!=args.gid or stat.S_IMODE(info.st_mode)!=0o700:
            raise ValueError('System volume is not owned by this worker')
    finally:
        os.close(lock)
    ready_r,ready_w=os.pipe(); go_r,go_w=os.pipe()
    pid=os.fork()
    if pid==0:
        os.close(ready_r); os.close(go_w)
        try: os._exit(_child(args,ready_w,go_r))
        except BaseException as error:
            print('Mapped worker startup failed:',type(error).__name__,str(error),file=sys.stderr,flush=True)
            os._exit(1)
    os.close(ready_w); os.close(go_r)
    try:
        if os.read(ready_r,1)!=b'R': raise RuntimeError('Mapped worker did not start')
        with open(f'/proc/{pid}/uid_map','w',encoding='ascii') as stream:
            stream.write(f'0 {args.uid} 1\n1 {args.subid_base} 65533\n')
        before=args.socket_gid-1; after=65533-args.socket_gid
        with open(f'/proc/{pid}/gid_map','w',encoding='ascii') as stream:
            stream.write(f'0 {args.gid} 1\n')
            if before: stream.write(f'1 {args.subid_base} {before}\n')
            stream.write(f'{args.socket_gid} {args.socket_gid} 1\n')
            if after: stream.write(f'{args.socket_gid+1} {args.subid_base+before} {after}\n')
        os.write(go_w,b'G'); os.close(go_w)
        # The trusted bootstrap no longer needs host-root privileges.
        os.setgroups([]); os.setgid(args.gid); os.setuid(args.uid)
        _require_unprivileged_bootstrap(args.uid,args.gid)
        libc=ctypes.CDLL(None,use_errno=True)
        if libc.prctl(4,0,0,0,0)!=0: raise OSError(ctypes.get_errno(),'cannot make bootstrap private')
        def forward(signum,_frame):
            try: os.kill(pid,signum)
            except ProcessLookupError: pass
        for sig in (signal.SIGTERM,signal.SIGINT): signal.signal(sig,forward)
        _,status=os.waitpid(pid,0)
        return os.waitstatus_to_exitcode(status)
    except BaseException:
        try: os.close(go_w)
        except OSError: pass
        try: os.kill(pid,signal.SIGKILL)
        except ProcessLookupError: pass
        os.waitpid(pid,0)
        raise


if __name__=='__main__': raise SystemExit(main())
