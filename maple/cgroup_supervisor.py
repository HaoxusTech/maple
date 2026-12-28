"""Provision and hand off one native cgroup for a pinned Sandbox container.

This one-shot host operation retains state and refuses reuse. It does not
freeze native processes or authorize workspace synchronization.
"""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import uuid

from .audit_latch import AuditLatch
from .cgroup_handoff import _alive, _no_acl, _path, _process_group, _record, _restricted, serve_once
from .namespace import boot_id, start_time
from .private_storage import private_directory


_CONTAINER=re.compile(r'[0-9a-f]{64}\Z')
_IMAGE=re.compile(r'sha256:[0-9a-f]{64}\Z')
_SESSION=re.compile(r'[0-9a-f]{32}\Z')
_FIELDS=('Id','Image','State.Pid','State.Running','State.Paused','State.Restarting','State.StartedAt',
         'HostConfig.NetworkMode','HostConfig.Privileged','HostConfig.ReadonlyRootfs','HostConfig.CapDrop',
         'HostConfig.CapAdd','HostConfig.PidMode','HostConfig.CgroupnsMode','HostConfig.SecurityOpt',
         'HostConfig.Tmpfs','Config.Env','Mounts')
_FORMAT='\n'.join('{{json .'+field+'}}' for field in _FIELDS)
_PROTECTED=tuple(Path(value) for value in
                 ('/opt/maple','/opt/maple-venv','/usr','/bin','/sbin','/lib','/lib64','/etc','/proc','/sys','/dev'))


def _inspect(container):
    result=subprocess.run(['/usr/bin/docker','--host','unix:///var/run/docker.sock','inspect','--type','container',
                           '--format',_FORMAT,container],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL,timeout=15,check=False)
    if result.returncode or len(result.stdout)>65536:
        raise ValueError('Container identity could not be inspected')
    try: values=[json.loads(line) for line in result.stdout.splitlines()]
    except (ValueError,UnicodeError): raise ValueError('Container inspection was invalid') from None
    if len(values)!=len(_FIELDS): raise ValueError('Container inspection was incomplete')
    result=dict(zip(_FIELDS,values))
    if isinstance(result['Mounts'],list):
        result['Mounts']=sorted(result['Mounts'],key=lambda item:json.dumps(item,sort_keys=True,separators=(',',':')))
    return result


def _worker_status(pid, uid):
    fields={}
    for line in Path(f'/proc/{pid}/status').read_text().splitlines():
        key,sep,value=line.partition(':')
        if sep and key in ('Uid','CapEff','CapPrm','NoNewPrivs'): fields[key]=value.strip()
    if (fields.get('Uid','').split()!=[str(uid)]*4 or fields.get('CapEff')!='0000000000000000'
            or fields.get('CapPrm')!='0000000000000000' or fields.get('NoNewPrivs')!='1'):
        raise ValueError('Sandbox process identity or privileges are unsafe')
    mounts=[]
    for line in Path(f'/proc/{pid}/mountinfo').read_text().splitlines():
        left,sep,right=line.partition(' - ')
        if not sep: raise ValueError('Sandbox mount information is invalid')
        before=left.split(); after=right.split()
        if len(before)<6 or len(after)<1: raise ValueError('Sandbox mount information is incomplete')
        if after[0]=='cgroup2': mounts.append((before[4],before[5].split(',')))
    if (not any(path=='/sys/fs/cgroup' and 'ro' in options for path,options in mounts)
            or any('rw' in options for _,options in mounts)):
        raise ValueError('Sandbox cgroup mounts are not read-only')


def _option(args, name):
    hits=[]
    for index,value in enumerate(args):
        if value==name:
            if index+1>=len(args): raise ValueError('Sandbox placement argument is incomplete')
            hits.append(args[index+1])
        elif value.startswith(name+'='): hits.append(value[len(name)+1:])
    if len(hits)!=1: raise ValueError('Sandbox placement argument is missing or ambiguous')
    return hits[0]


def _placement_args(args, sandbox_socket, host_uid):
    names=('--native-cgroup-socket','--native-cgroup-host-uid','--native-cgroup-fd')
    for value in args:
        if value.startswith('--'):
            option=value.split('=',1)[0]
            if any(name.startswith(option) for name in names) and option not in names:
                raise ValueError('Abbreviated placement options are not allowed')
            if option=='--native-cgroup-fd': raise ValueError('Direct placement descriptors are not allowed')
    return (_option(args,names[0])==str(sandbox_socket) and _option(args,names[1])==str(host_uid))


def _mount_manifest(value):
    if not isinstance(value,list) or not 1<=len(value)<=64:
        raise ValueError('A bounded approved mount manifest is required')
    normalized=[]; destinations=set()
    for item in value:
        if (not isinstance(item,dict) or set(item)!={'type','source','destination','read_only','propagation','name'}
                or item['type'] not in ('bind','volume') or type(item['read_only']) is not bool
                or not isinstance(item['source'],str) or not isinstance(item['destination'],str)
                or not isinstance(item['name'],str) or not isinstance(item['propagation'],str)
                or (item['type']=='bind' and (item['name'] or item['propagation']!='rprivate'))
                or (item['type']=='volume' and (not item['name'] or item['propagation']))):
            raise ValueError('Approved mount manifest is invalid')
        source=Path(item['source']); target=Path(item['destination'])
        if (not source.is_absolute() or '..' in source.parts or not target.is_absolute() or '..' in target.parts
                or target==Path('/') or str(target)!=item['destination'] or target in destinations):
            raise ValueError('Approved mount paths are invalid')
        destinations.add(target); normalized.append(dict(item))
    return sorted(normalized,key=lambda item:item['destination'])


def load_mount_manifest(path):
    """Capture an owner-only, non-Git host mount policy without following links."""
    path=_path(path); private_directory(path.parent,require_absolute=True)
    descriptor=os.open(path,os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before=os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid!=os.geteuid() or before.st_nlink!=1
                or before.st_mode & 0o077 or before.st_size>16384):
            raise ValueError('Mount manifest must be an owner-only regular file')
        data=bytearray()
        while len(data)<=16384:
            chunk=os.read(descriptor,16385-len(data))
            if not chunk: break
            data.extend(chunk)
        after=os.fstat(descriptor)
        if (len(data)!=before.st_size or len(data)>16384
                or (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)
                != (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)):
            raise ValueError('Mount manifest changed during capture')
        try: value=json.loads(data)
        except (ValueError,UnicodeError): raise ValueError('Mount manifest is invalid JSON') from None
        return _mount_manifest(value)
    finally: os.close(descriptor)


def _validate_container(item, *, container, image, peer_uid, socket_path, sandbox_socket, host_uid, approved_mounts):
    if (item['Id']!=container or item['Image']!=image or type(item['State.Pid']) is not int
            or item['State.Pid']<=1 or item['State.Running'] is not True or item['State.Paused'] is not False
            or item['State.Restarting'] is not False or not isinstance(item['State.StartedAt'],str)
            or item['HostConfig.NetworkMode']!='none' or item['HostConfig.Privileged'] is not False
            or item['HostConfig.ReadonlyRootfs'] is not True or 'ALL' not in (item['HostConfig.CapDrop'] or [])
            or item['HostConfig.CapAdd'] not in (None,[]) or item['HostConfig.PidMode'] not in ('','private')
            or item['HostConfig.CgroupnsMode']!='private'
            or 'no-new-privileges' not in (item['HostConfig.SecurityOpt'] or [])):
        raise ValueError('Container identity or isolation settings are invalid')
    mounts=item['Mounts']
    environment=item['Config.Env']
    if not isinstance(environment,list): raise ValueError('Sandbox environment is unavailable')
    allowed={'PATH','DEBIAN_FRONTEND','PYTHONDONTWRITEBYTECODE','PYTHONUNBUFFERED','LANG','LC_ALL','TZ'}
    names=[]
    for entry in environment:
        if not isinstance(entry,str) or '=' not in entry:
            raise ValueError('Sandbox environment is invalid')
        name,value=entry.split('=',1); names.append(name)
        if (name not in allowed or (name=='DEBIAN_FRONTEND' and value!='noninteractive')
                or (name in ('PYTHONDONTWRITEBYTECODE','PYTHONUNBUFFERED') and value!='1')):
            raise ValueError('Sandbox environment is not restricted')
    if len(set(names))!=len(names): raise ValueError('Sandbox environment contains duplicates')
    if not isinstance(mounts,list): raise ValueError('Container mounts are unavailable')
    observed=[]; socket_mounts=[]
    for mount in mounts:
        if not isinstance(mount,dict) or not isinstance(mount.get('Destination'),str):
            raise ValueError('Container mount metadata is invalid')
        target=Path(mount['Destination'])
        if (not target.is_absolute() or '..' in target.parts
                or any(target==path or target in path.parents or path in target.parents for path in _PROTECTED)):
            raise ValueError('Container mount can replace trusted Sandbox code')
        if target==sandbox_socket.parent or target in sandbox_socket.parents or sandbox_socket in target.parents:
            socket_mounts.append(mount)
        observed.append({'type':mount.get('Type'),'source':mount.get('Source'),'destination':mount['Destination'],
                         'read_only':not mount.get('RW') if type(mount.get('RW')) is bool else None,
                         'propagation':mount.get('Propagation',''),'name':mount.get('Name','')})
    if _mount_manifest(observed)!=approved_mounts:
        raise ValueError('Sandbox mounts differ from the approved manifest')
    tmpfs=item['HostConfig.Tmpfs'] or {}
    if not isinstance(tmpfs,dict): raise ValueError('Sandbox tmpfs metadata is invalid')
    for name,options in tmpfs.items():
        if not isinstance(name,str) or not isinstance(options,str): raise ValueError('Sandbox tmpfs metadata is invalid')
        target=Path(name)
        if (not target.is_absolute() or '..' in target.parts
                or any(target==path or target in path.parents or path in target.parents for path in _PROTECTED)
                or any(target==Path(mount['destination']) or target in Path(mount['destination']).parents
                       or Path(mount['destination']) in target.parents for mount in approved_mounts)):
            raise ValueError('Sandbox tmpfs can shadow trusted or approved mounts')
    if (len(socket_mounts)!=1 or socket_mounts[0].get('Type')!='bind'
            or socket_mounts[0].get('Destination')!=str(sandbox_socket.parent)
            or socket_mounts[0].get('Source')!=str(socket_path.parent)
            or socket_mounts[0].get('RW') is not False):
        raise ValueError('Sandbox handoff socket is not bound to the protected host directory')
    pid=item['State.Pid']; _worker_status(pid,peer_uid)
    for mount in approved_mounts:
        source=Path(mount['source']); target=Path('/proc')/str(pid)/'root'/mount['destination'].lstrip('/')
        if source.resolve(strict=True)!=source or not source.is_dir():
            raise ValueError('Approved mount source is not a canonical directory')
        left=source.stat(); right=target.stat()
        if (left.st_dev,left.st_ino)!=(right.st_dev,right.st_ino):
            raise ValueError('Sandbox mount does not match the approved host source')
    args=Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')
    if args and args[-1]==b'': args.pop()
    try: args=[value.decode('utf-8') for value in args]
    except UnicodeError: raise ValueError('Sandbox command line is invalid') from None
    if (args[:4]!=['/opt/maple-venv/bin/python3','-P','-s','/opt/maple/scripts/run_sandbox_service.py']
            or not _placement_args(args[4:],sandbox_socket,host_uid)):
        raise ValueError('Container is not waiting in the trusted Sandbox entry point')
    return pid


def _save(state, value):
    data=_record(value); temporary=state/('handoff-'+uuid.uuid4().hex+'.next')
    descriptor=os.open(temporary,os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,0o600)
    try:
        with os.fdopen(descriptor,'wb') as stream:
            if stream.write(data)!=len(data): raise OSError('Host handoff state write was incomplete')
            stream.flush(); os.fsync(stream.fileno())
        os.replace(temporary,state/'handoff.json')
        directory=os.open(state,os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try: os.fsync(directory)
        finally: os.close(directory)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def _require_empty_parent(parent, pid):
    if (set((parent/'cgroup.procs').read_text().split())!={str(pid)}
            or any(item.is_dir() for item in parent.iterdir())):
        raise ValueError('Sandbox cgroup already contains other processes or child groups')


async def provision(*, container, image, principal, session_id, peer_uid, socket_gid,
                    socket_path, sandbox_socket, state_directory, approved_mounts, audit, timeout=60):
    """Create one retained placement group and send it to the pinned worker."""
    if (not isinstance(container,str) or _CONTAINER.fullmatch(container) is None
            or not isinstance(image,str) or _IMAGE.fullmatch(image) is None
            or not isinstance(session_id,str) or _SESSION.fullmatch(session_id) is None or not isinstance(audit,AuditLatch)
            or type(peer_uid) is not int or peer_uid<1 or peer_uid==os.geteuid()
            or type(socket_gid) is not int or socket_gid<0 or not isinstance(principal,str) or not principal
            or len(principal.encode('utf-8'))>512 or any(c.isspace() or ord(c)<33 or ord(c)==127 for c in principal)
            or type(timeout) not in (int,float) or not 0<timeout<=300):
        raise ValueError('A pinned container, session and protected placement configuration are required')
    socket_path=_path(socket_path); sandbox_socket=_path(sandbox_socket)
    approved_mounts=_mount_manifest(approved_mounts)
    parent=socket_path.parent; parent_info=parent.stat()
    if (parent.resolve(strict=True)!=parent or parent_info.st_uid!=os.geteuid()
            or parent_info.st_gid!=socket_gid or parent_info.st_mode & 0o022 or os.path.lexists(socket_path)):
        raise ValueError('Host handoff socket directory is unsafe or occupied')
    _no_acl(parent)
    state=private_directory(state_directory,require_absolute=True)
    lock=os.open(state/'handoff.lock',os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC,0o600)
    pidfd=None
    try:
        info=os.fstat(lock)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_nlink!=1
                or stat.S_IMODE(info.st_mode)!=0o600):
            raise ValueError('Host handoff lease is unsafe')
        fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
        if os.path.lexists(state/'handoff.json') or any(state.glob('handoff-*.next')):
            raise RuntimeError('Previous handoff state requires reconciliation')
        item=_inspect(container)
        pid=_validate_container(item,container=container,image=image,peer_uid=peer_uid,
                                socket_path=socket_path,sandbox_socket=sandbox_socket,host_uid=os.geteuid(),
                                approved_mounts=approved_mounts)
        pidfd=os.pidfd_open(pid); _alive(pidfd)
        started=start_time(pid); boot=boot_id(); parent=_process_group(pid)
        if parent.name not in (container,'docker-'+container+'.scope'):
            raise ValueError('Sandbox cgroup does not match the container identity')
        _restricted(parent); _restricted(parent/'cgroup.procs')
        _require_empty_parent(parent,pid)
        current=_inspect(container)
        if current!=item:
            raise ValueError('Sandbox inspection changed: '+','.join(key for key in _FIELDS if current[key]!=item[key]))
        if start_time(pid)!=started: raise ValueError('Sandbox process changed during inspection')
        _alive(pidfd)
        group=parent/('maple-native-'+session_id)
        binding={'version':1,'container':container,'image':image,'peer_pid':pid,'peer_uid':peer_uid,
                 'peer_start_time':started,'peer_boot_id':boot,'principal':principal,'session_id':session_id,
                 'group':str(group),'socket':str(socket_path),
                 'mounts_sha256':hashlib.sha256(_record(approved_mounts)).hexdigest()}
        await audit.record('cgroup_provision_intent',_record(binding))
        _save(state,{**binding,'phase':'intent'})
        _alive(pidfd)
        current=_inspect(container)
        if current!=item:
            raise ValueError('Sandbox inspection changed: '+','.join(key for key in _FIELDS if current[key]!=item[key]))
        _validate_container(current,container=container,image=image,peer_uid=peer_uid,socket_path=socket_path,
                            sandbox_socket=sandbox_socket,host_uid=os.geteuid(),approved_mounts=approved_mounts)
        if start_time(pid)!=started: raise ValueError('Sandbox process changed before provisioning')
        _require_empty_parent(parent,pid)
        group.mkdir(mode=0o700)
        metadata=group.stat()
        binding.update({'group_device':metadata.st_dev,'group_inode':metadata.st_ino})
        _save(state,{**binding,'phase':'created'})
        await audit.record('cgroup_provision_created',_record(binding))
        await serve_once(path=socket_path,group=group,peer_pid=pid,peer_uid=peer_uid,peer_start_time=started,
                         peer_boot_id=boot,principal=principal,session_id=session_id,socket_gid=socket_gid,
                         audit=audit,timeout=timeout,exclusive_parent=True)
        await audit.record('cgroup_provision_handoff_observed',_record(binding))
        _save(state,{**binding,'phase':'handed_off'})
        return binding
    finally:
        if pidfd is not None: os.close(pidfd)
        os.close(lock)
