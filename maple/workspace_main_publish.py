"""Publish selected worktree text to governed remote main without moving a checkout."""

from datetime import datetime, timezone
import fcntl
import hashlib
import os
from pathlib import Path
import stat
import subprocess

from .github_publish import (PublishDenied, PublishError, PublishPlan, Publisher, _path, _repository_url, _sha,
                             _verify_base_tree, expected_tree, new_plan, snapshot)
from .github_relay import GitHubRelayClient
from .agent import ControlRefused, UncertainDelivery
from .workspace_sync import import_workspace_objects


def _git(root, *args, data=None, extra=None):
    env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8',
         'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_NO_REPLACE_OBJECTS':'1',
         'GIT_NO_LAZY_FETCH':'1','GIT_TERMINAL_PROMPT':'0','GIT_LITERAL_PATHSPECS':'1'}
    if extra: env.update(extra)
    try:
        result=subprocess.run(['/usr/bin/git','-c','core.hooksPath=/dev/null','-c','core.fsmonitor=false',
            '-c','commit.gpgsign=false','-C',str(root),*args],env=env,input=data,
            stdin=subprocess.DEVNULL if data is None else None,stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,timeout=30,check=False)
    except (OSError,subprocess.TimeoutExpired): raise PublishError('Local Git operation failed') from None
    if result.returncode or len(result.stdout)>8*1024*1024: raise PublishError('Local Git operation was not confirmed')
    return result.stdout


def _common(root):
    try:
        path=_git(root,'rev-parse','--git-common-dir').decode('utf-8').strip()
        return (Path(root)/path).resolve(strict=True)
    except (OSError,UnicodeError): raise PublishError('The shared Git repository is unavailable') from None


def _materialize(plan, directory):
    root=Path(plan['workspace']); index=Path(directory)/'integration-index'
    try:
        if index.exists(): index.unlink()
        env={'GIT_INDEX_FILE':str(index)}
        _git(root,'read-tree',plan['base_sha'],extra=env)
        if not isinstance(plan['files'],list) or not 1<=len(plan['files'])<=256:
            raise PublishError('The captured integration entries are invalid')
        paths=set()
        for entry in plan['files']:
            if (not isinstance(entry,dict) or not isinstance(entry.get('path'),str)
                    or (entry.get('mode'),entry.get('type')) not in
                       (('100644','blob'),('100755','blob'),('120000','blob'),('160000','commit'))):
                raise PublishError('The captured integration entry is invalid')
            path=_path(entry['path'])
            if path in paths: raise PublishError('The captured integration entries contain duplicate paths')
            paths.add(path)
            if entry['type']=='commit':
                if set(entry)!={'path','mode','type','sha'}: raise PublishError('The captured gitlink is invalid')
                _sha(entry['sha'])
            elif 'content' in entry:
                if (set(entry)!={'path','mode','type','content'} or not isinstance(entry['content'],str)
                        or '\x00' in entry['content']):
                    raise PublishError('Only captured text can be integrated into main')
            elif set(entry)!={'path','mode','type','sha'} or entry['sha'] is not None:
                raise PublishError('Only captured text or deletions can be integrated into main')
            if entry.get('sha','not-deleted') is None:
                _git(root,'update-index','--force-remove','--',entry['path'],extra=env)
        for entry in plan['files']:
            if entry['type']=='commit':
                _git(root,'update-index','--add','--cacheinfo','160000',entry['sha'],entry['path'],extra=env)
                continue
            if 'content' not in entry: continue
            oid=_git(root,'hash-object','-w','--stdin',data=entry['content'].encode('utf-8'),extra=env).decode('ascii').strip()
            _git(root,'update-index','--add','--cacheinfo',entry['mode'],oid,entry['path'],extra=env)
        tree=_git(root,'write-tree',extra=env).decode('ascii').strip()
        if tree!=plan['expected_tree']: raise PublishError('Local integration tree differs from the captured files')
        # GitHub's create-commit API stores the message exactly as supplied;
        # git commit-tree adds a final newline and produces a different object.
        date=datetime.strptime(plan['commit_date'],'%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
        stamp=int(date.timestamp())
        title=plan['title']
        if not isinstance(title,str) or not title.strip() or len(title)>256 or '\x00' in title:
            raise PublishError('The captured commit message is invalid')
        identity=f'Maple <maple@users.noreply.github.com> {stamp} +0000'
        raw=(f'tree {tree}\nparent {_sha(plan["base_sha"])}\nauthor {identity}\n'
             f'committer {identity}\n\n{title}').encode('utf-8')
        sha=_git(root,'hash-object','-t','commit','-w','--stdin',data=raw).decode('ascii').strip()
        return _sha(sha)
    finally:
        try: index.unlink()
        except FileNotFoundError: pass


def new_main_plan(*,run_id,workspace,main_worktree=None,owner,repository,title,justification=None,paths,all_changes):
    value=new_plan(run_id=run_id,workspace=workspace,owner=owner,repository=repository,base='main',
        branch='maple/'+run_id,title=title,body='',justification=justification,paths=paths,all_changes=all_changes)
    # Retain the legacy option for older callers; publication no longer touches it.
    if main_worktree is not None and (not isinstance(main_worktree,str) or not Path(main_worktree).is_absolute()):
        raise PublishError('The main worktree must be an absolute path')
    value['mode']='workspace-main'
    return value


class MainPublisher(Publisher):
    """Publish a selected text snapshot and retain the confirmed shared revision."""

    def __init__(self,client,plan):
        if not isinstance(client,GitHubRelayClient) or not isinstance(plan,PublishPlan):
            raise PublishError('A governed relay and publication plan are required')
        super().__init__(client,plan)

    async def publish(self):
        plan=self.plan.load()
        if not isinstance(plan,dict) or plan.get('mode')!='workspace-main':
            raise PublishError('A workspace-main plan is required')
        common=_common(plan['workspace'])
        descriptor=os.open(common/'maple-main-publish.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        try:
            info=os.fstat(descriptor)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_nlink!=1 or info.st_mode & 0o077):
                raise PublishError('The local integration lock is unsafe')
            fcntl.flock(descriptor,fcntl.LOCK_EX|fcntl.LOCK_NB)
            return await self._publish_locked(plan)
        except BlockingIOError:
            raise PublishError('Another workspace publication is in progress') from None
        finally:
            os.close(descriptor)

    async def _publish_locked(self,plan):
        if plan.get('published'): return plan['commit_sha']
        counter=plan.get('base_probe',0); plan['base_probe']=counter+1; self.plan.save(plan)
        stage='base-probe-'+str(counter)
        status,value=await self._call(plan,stage,'GET','git/ref/heads/main')
        if (status!=200 or not isinstance(value,dict) or value.get('ref')!='refs/heads/main'
                or not _repository_url(value.get('url'),plan) or not isinstance(value.get('object'),dict)
                or value['object'].get('type')!='commit'):
            raise PublishError('Remote main could not be verified')
        observed=_sha(value['object'].get('sha'))
        if plan.get('commit_sha') and observed==plan['commit_sha']:
            return self._retain_published(plan)
        if 'base_sha' not in plan:
            plan['base_sha']=observed; plan['base_ref_source']=plan['run_id']+':'+stage; self.plan.save(plan)
        elif plan['base_sha']!=observed:
            raise PublishError('Remote main moved; reconcile without discarding work')
        if 'base_tree' not in plan:
            status,value=await self._call(plan,'base-commit','GET','git/commits/'+plan['base_sha'])
            if status!=200 or not isinstance(value,dict) or value.get('sha')!=plan['base_sha'] or not isinstance(value.get('tree'),dict):
                raise PublishError('Remote main commit could not be verified')
            plan['base_tree']=_sha(value['tree'].get('sha')); self.plan.save(plan)
        if 'files' not in plan:
            _verify_base_tree(plan['workspace'],plan['base_sha'],plan['base_tree'])
            plan['files']=snapshot(plan['workspace'],plan['base_sha'],plan['paths'],all_changes=plan['all_changes'])
            plan['expected_tree']=expected_tree(plan['workspace'],plan['base_sha'],plan['files'],plan['base_tree'])
            plan['commit_date']=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
            self.plan.save(plan)
        if 'commit_sha' not in plan:
            plan['commit_sha']=_materialize(plan,self.plan.directory); self.plan.save(plan)
        if 'tree_sha' not in plan:
            status,value=await self._call(plan,'tree','POST','git/trees',{'base_tree':plan['base_tree'],'tree':plan['files']})
            if status!=201 or not isinstance(value,dict) or _sha(value.get('sha'))!=plan['expected_tree']:
                raise PublishError('GitHub did not confirm the selected tree')
            plan['tree_sha']=plan['expected_tree']; self.plan.save(plan)
        if not plan.get('remote_commit_created'):
            author={'name':'Maple','email':'maple@users.noreply.github.com','date':plan['commit_date']}
            status,value=await self._call(plan,'commit','POST','git/commits',{'message':plan['title'],
                'tree':plan['tree_sha'],'parents':[plan['base_sha']],'author':author,'committer':author},
                provenance={'base':plan['run_id']+':base-commit','tree':plan['run_id']+':tree'})
            if (status!=201 or not isinstance(value,dict) or value.get('sha')!=plan['commit_sha']
                    or not isinstance(value.get('tree'),dict) or value['tree'].get('sha')!=plan['tree_sha']
                    or not isinstance(value.get('parents'),list) or len(value['parents'])!=1
                    or value['parents'][0].get('sha')!=plan['base_sha']):
                raise PublishError('Remote commit did not match local main')
            plan['remote_commit_created']=True; self.plan.save(plan)
        attempt=plan.get('update_attempt',0)
        if plan.pop('update_denied',False):
            attempt+=1; plan['update_attempt']=attempt; self.plan.save(plan)
        try:
            status,value=await self._call(plan,'update-main-'+str(attempt),'PATCH','git/refs/heads/main',
                {'sha':plan['commit_sha'],'force':False},provenance={'base':plan['run_id']+':base-commit',
                'tree':plan['run_id']+':tree','commit':plan['run_id']+':commit','ref':plan['base_ref_source']})
        except PublishDenied:
            plan['update_denied']=True; self.plan.save(plan); raise
        if (status!=200 or not isinstance(value,dict) or value.get('ref')!='refs/heads/main'
                or not _repository_url(value.get('url'),plan) or not isinstance(value.get('object'),dict)
                or value['object'].get('type')!='commit' or value['object'].get('sha')!=plan['commit_sha']):
            raise PublishError('Remote main update was not confirmed')
        return self._retain_published(plan)

    def _retain_published(self,plan):
        # The exact commit was confirmed remotely. Retain its local object for
        # future sessions without modifying any branch, index or checkout.
        try:
            import_workspace_objects(plan['workspace'],plan['commit_sha'],plan['commit_sha'],b'',
                                     hashlib.sha256(b'').hexdigest())
        except (ControlRefused,UncertainDelivery) as error:
            raise PublishError('Remote main was updated, but the shared revision could not be retained; '
                               'reconcile the shared reference and resume this publication') from error
        plan['published']=True; self.plan.save(plan)
        return plan['commit_sha']
