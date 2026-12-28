"""Publish a captured workspace change through the governed GitHub relay.

The caller supplies the reason, selects the files, and owns the Sandbox state.
No token or direct network access is used. Each API request is independently
reviewed by InkBox; this is not native git transport or a merge operation.
"""

import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
from urllib.parse import quote, urlsplit

from .github_relay import GitHubRelayClient
from .private_storage import private_directory
from .publication_text import decode_publication_text

_SHA = re.compile(r'[0-9a-f]{40}\Z')
_RUN = re.compile(r'[0-9a-f]{32}\Z')
_OWNER = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?\Z')
_REPOSITORY = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\Z')
_REF_PART = re.compile(r'[A-Za-z0-9_.~-]+\Z')
_MAX_BODY = 1024 * 1024
_MAX_FILES = 256
_BASE_UNAVAILABLE = 'The remote base commit cannot be verified locally; check the configured InkBox workspace object refresh'


class PublishError(RuntimeError):
    """A publication could not be confirmed; its plan remains available."""


class PublishDenied(PublishError):
    """A governed request was explicitly denied."""


def _encode(value):
    return json.dumps(value,ensure_ascii=True,allow_nan=False,sort_keys=True,separators=(',',':')).encode()


def _git(root, *args):
    env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','GIT_CONFIG_NOSYSTEM':'1',
         'GIT_CONFIG_GLOBAL':'/dev/null','GIT_NO_REPLACE_OBJECTS':'1',
         'GIT_LITERAL_PATHSPECS':'1','GIT_OPTIONAL_LOCKS':'0',
         'GIT_CONFIG_COUNT':'1','GIT_CONFIG_KEY_0':'core.fsmonitor','GIT_CONFIG_VALUE_0':'false'}
    try:
        result=subprocess.run(['/usr/bin/git','-C',str(root),*args],env=env,stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,check=False)
    except (OSError,subprocess.TimeoutExpired): raise PublishError('Local Git could not inspect the workspace') from None
    if result.returncode: raise PublishError('Local Git could not inspect the requested base or workspace')
    if len(result.stdout)>8*1024*1024: raise PublishError('Local Git output exceeds the supported limit')
    return result.stdout


def _head(root):
    try:
        head=_git(root,'rev-parse','--verify','HEAD^{commit}').decode('ascii').strip()
        if not _SHA.fullmatch(head): raise ValueError('Invalid commit')
        return head
    except (PublishError,UnicodeError,ValueError):
        raise PublishError('The selected worktree has no verifiable commit; use an existing committed Git worktree') from None


def _path(value):
    if (not isinstance(value,str) or not value or value.startswith('/') or '\x00' in value
            or any(part in ('','.','..','.git') for part in value.split('/'))):
        raise PublishError('A selected workspace path is invalid')
    try: encoded=value.encode('utf-8')
    except UnicodeError: raise PublishError('A selected path is not UTF-8') from None
    if len(encoded)>4096 or len(value.split('/'))>128: raise PublishError('A selected path exceeds the supported limit')
    return value


def _paths(raw):
    if raw and not raw.endswith(b'\0'): raise PublishError('Local Git output was incomplete')
    try: return [_path(item.decode('utf-8')) for item in raw.split(b'\0') if item]
    except UnicodeError: raise PublishError('A changed path is not UTF-8') from None


def _snapshot_file(root, path, *, tracked, index_mode=None, trust_filemode=True):
    """Capture bytes without following a symlink outside the workspace."""
    parts=_path(path).split('/'); descriptors=[]; found=False
    def verify_directories():
        if not descriptors: raise PublishError('The workspace is unavailable')
        root_entry=os.stat(root,follow_symlinks=False); root_info=os.fstat(descriptors[0])
        if (root_entry.st_dev,root_entry.st_ino)!=(root_info.st_dev,root_info.st_ino):
            raise PublishError('The workspace changed during capture')
        for index in range(1,len(descriptors)):
            parent_entry=os.stat(parts[index-1],dir_fd=descriptors[index-1],follow_symlinks=False)
            child_info=os.fstat(descriptors[index])
            if (parent_entry.st_dev,parent_entry.st_ino)!=(child_info.st_dev,child_info.st_ino):
                raise PublishError('A selected directory changed during capture')
    try:
        descriptors.append(os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC|os.O_NOFOLLOW))
        for part in parts[:-1]:
            child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC|os.O_NOFOLLOW,dir_fd=descriptors[-1])
            descriptors.append(child)
        descriptor=descriptors[-1]
        info=os.stat(parts[-1],dir_fd=descriptor,follow_symlinks=False)
        found=True
        if stat.S_ISLNK(info.st_mode):
            content=os.readlink(parts[-1],dir_fd=descriptor).encode('utf-8')
            after=os.stat(parts[-1],dir_fd=descriptor,follow_symlinks=False)
            mode='120000'
        elif stat.S_ISREG(info.st_mode):
            fd=os.open(parts[-1],os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW,dir_fd=descriptor)
            try:
                before=os.fstat(fd)
                if (not stat.S_ISREG(before.st_mode) or before.st_size>_MAX_BODY
                        or (info.st_dev,info.st_ino)!=(before.st_dev,before.st_ino)):
                    raise PublishError('A selected file is not a supported regular file')
                content=b''
                while len(content)<=_MAX_BODY:
                    block=os.read(fd,min(65536,_MAX_BODY+1-len(content)))
                    if not block: break
                    content+=block
                after=os.fstat(fd); info=before
            finally: os.close(fd)
            mode=('100755' if info.st_mode & 0o111 else '100644') if trust_filemode else (
                index_mode if index_mode in ('100644','100755') else '100644')
        else: raise PublishError('A selected path is not a file or symbolic link')
        if ((info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns)!=
                (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)):
            raise PublishError('A selected file changed during capture')
        entry=os.stat(parts[-1],dir_fd=descriptor,follow_symlinks=False)
        if ((entry.st_dev,entry.st_ino,entry.st_size,entry.st_mtime_ns,entry.st_ctime_ns)!=
                (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns)):
            raise PublishError('A selected path changed during capture')
        verify_directories()
        if len(content)>_MAX_BODY: raise PublishError('A selected file is too large')
        try: text=decode_publication_text(content)
        except (ValueError,UnicodeError): raise PublishError('A selected file is binary or not supported UTF-8 text') from None
        return {'path':path,'mode':mode,'type':'blob','content':text}
    except FileNotFoundError:
        if tracked and not found:
            try: verify_directories()
            except OSError: raise PublishError('A selected directory changed during capture') from None
            return {'path':path,'mode':'100644','type':'blob','sha':None}
        raise PublishError('A selected file disappeared during capture') from None
    except (OSError,UnicodeError): raise PublishError('A selected path could not be captured safely') from None
    finally:
        for descriptor in reversed(descriptors): os.close(descriptor)


def snapshot(root, base, selections, *, all_changes=False):
    """Capture selected local changes without overwriting remote-base changes."""
    root=Path(root)
    if not root.is_absolute() or not _SHA.fullmatch(base): raise PublishError('A local repository and base SHA are required')
    if type(all_changes) is not bool or not isinstance(selections,list) or bool(selections)==all_changes:
        raise PublishError('Select paths or explicitly select all changes')
    selections=[_path(item.rstrip('/')) for item in selections]
    head=_head(root)
    try:
        _git(root,'cat-file','-e',base+'^{commit}')
    except PublishError:
        raise PublishError(_BASE_UNAVAILABLE) from None
    try:
        ancestors=_git(root,'merge-base','--all',base,head).decode('ascii').splitlines()
        if len(ancestors)!=1 or not _SHA.fullmatch(ancestors[0]):
            raise PublishError('A unique common ancestor is required')
        common=ancestors[0]
    except (PublishError,UnicodeError):
        raise PublishError('The worktree and remote base need a unique local common ancestor') from None
    changed=_paths(_git(root,'diff','--name-only','-z','--no-ext-diff','--no-textconv','--no-renames',
                        '--ignore-submodules=none',common,'--'))
    untracked=_paths(_git(root,'ls-files','--others','--exclude-standard','-z'))
    candidates=sorted(set(changed)|set(untracked))
    selected=candidates if all_changes else [name for name in candidates if any(name==p or name.startswith(p+'/') for p in selections)]
    if not selected:
        if not candidates: raise PublishError('The worktree has no changes to publish')
        raise PublishError('No changes match --path; select changed files or directories, not a branch name')
    if len(selected)>_MAX_FILES: raise PublishError('Too many changed files were selected')
    if not all_changes and any(not any(name==p or name.startswith(p+'/') for name in selected) for p in selections):
        raise PublishError('Each --path must select a changed file or directory, not a branch name')
    if common!=base:
        remote=_paths(_git(root,'diff','--name-only','-z','--no-ext-diff','--no-textconv','--no-renames','--ignore-submodules=none',
                           common,base,'--'))
        if any(local==other or local.startswith(other+'/') or other.startswith(local+'/')
               for local in selected for other in remote):
            raise PublishError('Selected paths overlap changes on the remote base; reconcile them before publishing')
    # Existing gitlinks may be staged as commit IDs. The trusted relay must
    # independently verify the repository and revision before publication.
    index=_git(root,'ls-files','-s','-z','--',*selected); modes={}; links={}
    for item in (item for item in index.split(b'\0') if item):
        try:
            metadata,name=item.split(b'\t',1); mode,oid,stage=metadata.split(b' ')
            name=name.decode('utf-8'); mode=mode.decode('ascii'); oid=oid.decode('ascii')
        except (ValueError,UnicodeError): raise PublishError('The local Git index is invalid') from None
        if stage!=b'0': raise PublishError('Unmerged files cannot be published')
        if mode=='160000':
            if not _SHA.fullmatch(oid): raise PublishError('The local Git index is invalid')
            links[name]=oid
        modes[name]=mode
    base_tree=_git(root,'ls-tree','-r','-z',base,'--',*selected)
    base_links={}
    for item in (item for item in base_tree.split(b'\0') if item.startswith(b'160000 ')):
        try:
            metadata,name=item.split(b'\t',1); mode,kind,oid=metadata.split(b' ')
            name=name.decode('utf-8'); oid=oid.decode('ascii')
            if mode!=b'160000' or kind!=b'commit' or not _SHA.fullmatch(oid): raise ValueError
            base_links[name]=oid
        except (ValueError,UnicodeError): raise PublishError('The local base tree is invalid') from None
    if any(name not in base_links for name in links) or any(name not in links for name in base_links):
        raise PublishError('Nested Git repositories cannot be added, removed or replaced by this publisher')
    if any(base_links[name]==oid for name,oid in links.items()):
        raise PublishError('Nested Git repositories have local changes without a staged revision')
    filemode=_git(root,'config','--bool','--default','true','--get','core.filemode').strip()
    if filemode not in (b'true',b'false'): raise PublishError('Local Git file mode is invalid')
    tracked=set(changed)
    result=[({'path':name,'mode':'160000','type':'commit','sha':links[name]} if name in links else
             _snapshot_file(root,name,tracked=name in tracked,index_mode=modes.get(name),
                            trust_filemode=filemode==b'true')) for name in selected]
    if links and _git(root,'ls-files','-s','-z','--',*selected)!=index:
        raise PublishError('The Git index changed during capture')
    if _git(root,'rev-parse','--verify','HEAD^{commit}').decode('ascii').strip()!=head:
        raise PublishError('The worktree commit changed during capture')
    if len(_encode({'tree':result}))>_MAX_BODY-4096: raise PublishError('Selected changes exceed the supported request size')
    return result


def new_plan(*, run_id, workspace, owner, repository, base, branch, title, body, justification=None, paths, all_changes,
             branch_only=False):
    if justification is None: justification=''
    if (not isinstance(run_id,str) or not _RUN.fullmatch(run_id) or not isinstance(owner,str)
            or not _OWNER.fullmatch(owner) or not isinstance(repository,str) or not _REPOSITORY.fullmatch(repository)):
        raise PublishError('A valid publication ID and GitHub repository are required')
    if (not isinstance(workspace,str) or not Path(workspace).is_absolute()
            or not isinstance(base,str) or not isinstance(branch,str) or base==branch
            or any(not _REF_PART.fullmatch(part) for ref in (base,branch) for part in ref.split('/'))):
        raise PublishError('A workspace and supported distinct branch names are required')
    if (not isinstance(title,str) or not title.strip() or len(title)>256 or '\x00' in title
            or not isinstance(body,str) or len(body)>200000 or '\x00' in body
            or not isinstance(justification,str) or '\x00' in justification
            or len(justification.encode('utf-8'))>8192 or not isinstance(paths,list)
            or type(all_changes) is not bool or type(branch_only) is not bool or bool(paths)==all_changes):
        raise PublishError('A title and explicit file selection are required')
    root=Path(workspace).resolve(strict=True)
    actual=_git(root,'rev-parse','--show-toplevel').decode('utf-8').strip()
    if Path(actual).resolve(strict=True)!=root: raise PublishError('The workspace must be the Git worktree root')
    _head(root)
    for ref in (base,branch): _git(root,'check-ref-format','--branch',ref)
    return {'run_id':run_id,'workspace':str(root),'owner':owner,'repository':repository,
            'base':base,'branch':branch,'title':title,'body':body,'justification':justification,
            'paths':[_path(value.rstrip('/')) for value in paths],'all_changes':all_changes,
            'provenance_version':1,'branch_only':branch_only}


def _verify_base_tree(root, commit, tree):
    try:
        raw=_git(root,'cat-file','commit',commit)
    except PublishError:
        raise PublishError(_BASE_UNAVAILABLE) from None
    if hashlib.sha1(b'commit '+str(len(raw)).encode()+b'\0'+raw).hexdigest()!=commit:
        raise PublishError('The local base commit does not match its Git object ID')
    first=raw.split(b'\n',1)[0]
    if first!=b'tree '+tree.encode('ascii'):
        raise PublishError('The local base commit does not match the remote base tree')


def expected_tree(root, base, entries, base_tree):
    """Compute the exact Git tree ID from the base and captured file bytes."""
    raw=_git(root,'ls-tree','-r','-t','-z','--full-tree',base)
    if raw and not raw.endswith(b'\0'): raise PublishError('The local base tree was incomplete')
    root_tree={}
    for item in (entry for entry in raw.split(b'\0') if entry):
        try:
            meta,path=item.split(b'\t',1); mode,kind,sha=meta.split(b' ')
            parts=path.split(b'/')
            if (not parts or len(parts)>128 or len(path)>4096
                    or any(not part or part in (b'.',b'..') for part in parts)
                    or not re.fullmatch(rb'[0-9a-f]{40}',sha)):
                raise ValueError
            current=root_tree
            for part in parts[:-1]:
                child=current.setdefault(part,{})
                if not isinstance(child,dict): raise ValueError
                current=child
            if kind==b'tree' and mode==b'040000':
                child=current.setdefault(parts[-1],{})
                if not isinstance(child,dict): raise ValueError
            elif (kind,mode) in ((b'blob',b'100644'),(b'blob',b'100755'),(b'blob',b'120000'),
                                 (b'commit',b'160000')):
                if parts[-1] in current: raise ValueError
                current[parts[-1]]=(mode,bytes.fromhex(sha.decode('ascii')))
            else: raise ValueError
        except (ValueError,UnicodeError): raise PublishError('The local base tree is invalid') from None

    def tree_hash(node):
        pieces=[]
        for name,value in sorted(node.items(),key=lambda item:item[0]+(b'/' if isinstance(item[1],dict) else b'')):
            if isinstance(value,dict): mode,oid=b'40000',tree_hash(value)
            else: mode,oid=value
            pieces.append(mode+b' '+name+b'\0'+oid)
        content=b''.join(pieces)
        return hashlib.sha1(b'tree '+str(len(content)).encode()+b'\0'+content).digest()

    if tree_hash(root_tree).hex()!=base_tree:
        raise PublishError('The local base tree does not match its Git object ID')
    for entry in entries:
        if entry.get('sha','not-deleted') is not None: continue
        parts=entry['path'].encode('utf-8').split(b'/'); current=root_tree; parents=[]
        for part in parts[:-1]:
            parents.append((current,part)); current=current.get(part)
            if not isinstance(current,dict): raise PublishError('A deleted path is absent from the base tree')
        if parts[-1] not in current: raise PublishError('A deleted path is absent from the base tree')
        del current[parts[-1]]
        for parent,name in reversed(parents):
            if parent[name]: break
            del parent[name]
    for entry in entries:
        if entry.get('type')=='commit':
            if (set(entry)!={'path','mode','type','sha'} or entry['mode']!='160000'
                    or not isinstance(entry['sha'],str) or not _SHA.fullmatch(entry['sha'])):
                raise PublishError('A captured gitlink is invalid')
            parts=entry['path'].encode('utf-8').split(b'/'); current=root_tree
            for part in parts[:-1]:
                current=current.get(part)
                if not isinstance(current,dict): raise PublishError('A gitlink path is absent from the base tree')
            if not isinstance(current.get(parts[-1]),tuple) or current[parts[-1]][0]!=b'160000':
                raise PublishError('A gitlink path is absent from the base tree')
            current[parts[-1]]=(b'160000',bytes.fromhex(entry['sha']))
            continue
        if 'content' not in entry: continue
        parts=entry['path'].encode('utf-8').split(b'/'); current=root_tree
        for part in parts[:-1]:
            child=current.setdefault(part,{})
            if not isinstance(child,dict): raise PublishError('A selected path conflicts with a base file')
            current=child
        if isinstance(current.get(parts[-1]),dict): raise PublishError('A selected file conflicts with a base directory')
        content=entry['content'].encode('utf-8')
        oid=hashlib.sha1(b'blob '+str(len(content)).encode()+b'\0'+content).digest()
        current[parts[-1]]=(entry['mode'].encode('ascii'),oid)
    return tree_hash(root_tree).hex()


class PublishPlan:
    """One Sandbox-owned, crash-recoverable plan, outside all Git worktrees."""

    def __init__(self, directory, run_id):
        if not isinstance(run_id,str) or not _RUN.fullmatch(run_id): raise PublishError('Invalid publication ID')
        self.directory=private_directory(Path(directory)/run_id,require_absolute=True)
        # Do not let caller-selected Git environment variables or PATH make
        # a state directory inside a worktree or bare repository appear safe.
        env={'PATH':'/usr/bin:/bin','LANG':'C','GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null',
             'GIT_NO_REPLACE_OBJECTS':'1'}
        try:
            check=subprocess.run(['/usr/bin/git','-C',str(self.directory),'rev-parse','--git-dir'],env=env,
                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10,check=False)
        except (OSError,subprocess.TimeoutExpired): raise PublishError('Publication storage could not be verified') from None
        if check.returncode!=128 or b'not a git repository' not in check.stderr:
            raise PublishError('Publication storage must be outside Git repositories')
        self.lock=os.open(self.directory/'owner.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        self.db=None
        try:
            info=os.fstat(self.lock)
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_nlink!=1 or info.st_mode & 0o077:
                raise PublishError('Invalid publication plan lease')
            fcntl.flock(self.lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            path=self.directory/'plan.sqlite3'
            fd=os.open(path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
            try:
                info=os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_nlink!=1 or info.st_mode & 0o077:
                    raise PublishError('Invalid publication plan file')
            finally: os.close(fd)
            self.db=sqlite3.connect(path,isolation_level=None)
            if self.db.execute('PRAGMA journal_mode=WAL').fetchone()[0].lower()!='wal':
                raise PublishError('Publication plans require SQLite WAL mode')
            self.db.execute('PRAGMA synchronous=FULL')
            self.db.execute('CREATE TABLE IF NOT EXISTS plan (id INTEGER PRIMARY KEY CHECK(id=1), body BLOB NOT NULL)')
        except BaseException:
            if self.db is not None: self.db.close()
            os.close(self.lock); raise
        self.run_id=run_id

    def load(self):
        row=self.db.execute('SELECT body FROM plan WHERE id=1').fetchone()
        if row is None: return None
        try: value=json.loads(row[0])
        except (ValueError,TypeError,UnicodeError): raise PublishError('The publication plan is invalid') from None
        if not isinstance(value,dict) or value.get('run_id')!=self.run_id: raise PublishError('The publication plan is invalid')
        return value

    def save(self, value):
        if not isinstance(value,dict) or value.get('run_id')!=self.run_id: raise PublishError('The publication plan is invalid')
        self.db.execute('INSERT INTO plan(id,body) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body',
                        (_encode(value),))

    def close(self):
        try: self.db.close()
        finally: os.close(self.lock)


def _response(result):
    if isinstance(result,dict) and result.get('decision') is False and isinstance(result.get('reason'),str):
        raise PublishDenied('GitHub request denied: '+json.dumps(result['reason'],ensure_ascii=True))
    if not isinstance(result,dict) or result.get('decision') is not True:
        raise PublishError('A GitHub request was unavailable')
    response=result.get('response')
    if not isinstance(response,dict) or type(response.get('status')) is not int: raise PublishError('Invalid GitHub response')
    try: body=base64.b64decode(response['body_base64'],validate=True); value=json.loads(body)
    except (KeyError,ValueError,TypeError,UnicodeError,RecursionError): raise PublishError('Invalid GitHub response') from None
    return response['status'],value


def _sha(value):
    if not isinstance(value,str) or not _SHA.fullmatch(value): raise PublishError('GitHub returned an invalid object ID')
    return value


def _repository_url(value, plan):
    url=urlsplit(value) if isinstance(value,str) else None
    parts=url.path.split('/') if url is not None else []
    return bool(url is not None and url.scheme=='https' and url.hostname=='api.github.com'
        and url.username is None and url.password is None and url.port is None and not url.query and not url.fragment
        and len(parts)>=5 and parts[1]=='repos' and parts[2].casefold()==plan['owner'].casefold()
        and parts[3].casefold()==plan['repository'].casefold())


def _pull_matches(value, plan):
    if not isinstance(value,dict) or not isinstance(value.get('head'),dict) or not isinstance(value.get('base'),dict):
        return False
    head,base=value['head'],value['base']; expected=(plan['owner']+'/'+plan['repository']).casefold()
    def repository(part):
        repo=part.get('repo'); name=repo.get('full_name') if isinstance(repo,dict) else None
        return isinstance(name,str) and name.casefold()==expected
    return (head.get('ref')==plan['branch'] and head.get('sha')==plan['commit_sha']
            and base.get('ref')==plan['base'] and repository(head) and repository(base)
            and value.get('title')==plan['title'] and (value.get('body')==plan['body']
                or value.get('body') is None and plan['body']==''))


class Publisher:
    """Execute a persisted publication plan through separately reviewed requests."""

    def __init__(self, client, plan):
        if not isinstance(client,GitHubRelayClient) or not isinstance(plan,PublishPlan):
            raise PublishError('A governed relay and publication plan are required')
        self.client,self.plan=client,plan

    async def _call(self, plan, stage, method, path, value=None, *, provenance=None):
        body=b'' if value is None else _encode(value)
        if len(body)>_MAX_BODY: raise PublishError('The GitHub request exceeds the supported limit')
        kwargs={'provenance':provenance} if plan.get('provenance_version')==1 and provenance is not None else {}
        result=await self.client.request(method=method,path=path,body=body,
            justification=plan['justification'].encode('utf-8'),request_id=plan['run_id']+':'+stage,**kwargs)
        return _response(result)

    async def publish(self):
        plan=self.plan.load()
        if plan is None: raise PublishError('The publication plan was not found')
        branch_only=plan.get('branch_only',False)
        if type(branch_only) is not bool: raise PublishError('The saved publication mode is invalid')
        if branch_only and 'pull_url' in plan: raise PublishError('A branch-only plan cannot contain a pull request')
        if 'pull_url' in plan: return plan['pull_url']
        # A stable outbox request ID replays its old result. Use a new,
        # persisted read ID on each resume so an upstream move is not hidden
        # by the first run's cached base observation.
        counter=plan.get('base_probe',0); plan['base_probe']=counter+1; self.plan.save(plan)
        status,value=await self._call(plan,'base-probe-'+str(counter),'GET','git/ref/heads/'+plan['base'])
        if (status!=200 or not isinstance(value,dict) or not isinstance(value.get('object'),dict)
                or value.get('ref')!='refs/heads/'+plan['base'] or value['object'].get('type')!='commit'):
            raise PublishError('The remote base branch or repository could not be verified')
        if not _repository_url(value.get('url'),plan):
            raise PublishError('The returned repository URL does not match --owner and --repository; '
                               'verify those settings and the relay, then start a new publication')
        observed_base=_sha(value['object'].get('sha'))
        if 'base_sha' not in plan:
            plan['base_sha']=observed_base; self.plan.save(plan)
        elif plan['base_sha']!=observed_base:
            raise PublishError('The remote base moved; reconcile the worktree and start a new publication')
        if 'base_tree' not in plan:
            status,value=await self._call(plan,'base-commit','GET','git/commits/'+plan['base_sha'])
            if status!=200 or not isinstance(value,dict) or value.get('sha')!=plan['base_sha'] or not isinstance(value.get('tree'),dict):
                raise PublishError('The remote base commit could not be verified')
            plan['base_tree']=_sha(value['tree'].get('sha')); self.plan.save(plan)
        if 'files' not in plan:
            _verify_base_tree(plan['workspace'],plan['base_sha'],plan['base_tree'])
            plan['files']=snapshot(plan['workspace'],plan['base_sha'],plan['paths'],all_changes=plan['all_changes'])
            plan['expected_tree']=expected_tree(plan['workspace'],plan['base_sha'],plan['files'],plan['base_tree'])
            self.plan.save(plan)
        if 'tree_sha' not in plan:
            status,value=await self._call(plan,'tree','POST','git/trees',{'base_tree':plan['base_tree'],'tree':plan['files']})
            if status!=201 or not isinstance(value,dict): raise PublishError('The GitHub tree was not confirmed')
            plan['tree_sha']=_sha(value.get('sha'))
            if plan['tree_sha']!=plan['expected_tree']: raise PublishError('GitHub did not confirm the captured tree')
            self.plan.save(plan)
        if 'commit_sha' not in plan:
            status,value=await self._call(plan,'commit','POST','git/commits',{'message':plan['title'],
                'tree':plan['tree_sha'],'parents':[plan['base_sha']]},
                provenance={'base':plan['run_id']+':base-commit','tree':plan['run_id']+':tree'})
            if (status!=201 or not isinstance(value,dict) or not isinstance(value.get('tree'),dict)
                    or value['tree'].get('sha')!=plan['tree_sha'] or not isinstance(value.get('parents'),list)
                    or len(value['parents'])!=1 or not isinstance(value['parents'][0],dict)
                    or value['parents'][0].get('sha')!=plan['base_sha']):
                raise PublishError('The GitHub commit did not confirm the captured tree and parent')
            plan['commit_sha']=_sha(value.get('sha')); self.plan.save(plan)
        if not plan.get('branch_created'):
            status,_=await self._call(plan,'branch','POST','git/refs',{'ref':'refs/heads/'+plan['branch'],
                                                                     'sha':plan['commit_sha']},
                provenance={'base':plan['run_id']+':base-commit','tree':plan['run_id']+':tree',
                            'commit':plan['run_id']+':commit'})
            if status not in (201,422): raise PublishError('The GitHub branch was not confirmed')
            plan['branch_created']=True; self.plan.save(plan)
        # A lost response may have created the branch before a retry got 422.
        # Re-read its target on every resume before opening a pull request.
        counter=plan.get('branch_check',0); plan['branch_check']=counter+1; self.plan.save(plan)
        status,value=await self._call(plan,'branch-check-'+str(counter),'GET','git/ref/heads/'+plan['branch'])
        if (status!=200 or not isinstance(value,dict) or not isinstance(value.get('object'),dict)
                or value.get('ref')!='refs/heads/'+plan['branch'] or not _repository_url(value.get('url'),plan)
                or value['object'].get('type')!='commit' or value['object'].get('sha')!=plan['commit_sha']):
            raise PublishError('The publication branch does not point to the expected commit')
        if plan.get('provenance_version')==1 and 'pull_ref_source' not in plan:
            plan['pull_ref_source']=plan['run_id']+':branch-check-'+str(counter); self.plan.save(plan)
        if branch_only: return plan['branch']
        if 'pull_url' not in plan:
            status,value=await self._call(plan,'pull','POST','pulls',{'title':plan['title'],'body':plan['body'],
                'head':plan['branch'],'base':plan['base']},provenance={'base':plan['run_id']+':base-commit',
                'tree':plan['run_id']+':tree','commit':plan['run_id']+':commit','ref':plan.get('pull_ref_source','')})
            if status==422:
                counter=plan.get('pull_check',0); plan['pull_check']=counter+1; self.plan.save(plan)
                query='pulls?state=open&per_page=100&head='+quote(plan['owner']+':'+plan['branch'],safe='')
                status,found=await self._call(plan,'pull-check-'+str(counter),'GET',query)
                if status!=200 or not isinstance(found,list): raise PublishError('The pull request could not be reconciled')
                found=[item for item in found if _pull_matches(item,plan)]
                if len(found)!=1: raise PublishError('The pull request could not be reconciled uniquely')
                value=found[0]; status=201
            if status!=201 or not _pull_matches(value,plan):
                raise PublishError('The pull request did not confirm the expected branch and commit')
            url=value.get('html_url'); parsed=urlsplit(url) if isinstance(url,str) else None
            if (parsed is None or parsed.scheme!='https' or parsed.hostname!='github.com' or parsed.username is not None
                    or parsed.password is not None or parsed.query or parsed.fragment
                    or not re.fullmatch(r'/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/pull/[0-9]+',parsed.path)
                    or [part.casefold() for part in parsed.path.split('/')[1:3]]!=
                       [plan['owner'].casefold(),plan['repository'].casefold()]):
                raise PublishError('GitHub returned an invalid pull request URL')
            plan['pull_url']=url; self.plan.save(plan)
        return plan['pull_url']
