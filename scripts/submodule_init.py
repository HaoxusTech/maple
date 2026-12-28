"""Initialize a pinned workspace submodule using a governed InkBox bundle."""

import argparse
import asyncio
import base64
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from maple.github_relay import GitHubRelayClient, GitHubRelayUncertain, PinnedBundleClient
from maple.local_git_transport import LocalGitProposalClient, LocalGitReadUnavailable
from maple.skill_routes import skill_socket


_NAME_PART=re.compile(r'[A-Za-z0-9_.-]+\Z')
_REVISION=re.compile(r'[0-9a-f]{40}\Z')


def _git(root,*arguments,check=True):
    env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8',
         'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_TERMINAL_PROMPT':'0',
         'GIT_ALLOW_PROTOCOL':'file','GIT_NO_REPLACE_OBJECTS':'1','GIT_NO_LAZY_FETCH':'1'}
    result=subprocess.run(['/usr/bin/git','-c','core.hooksPath=/dev/null','-c','core.fsmonitor=false',
                           '-C',str(root),*arguments],env=env,stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=90,check=False)
    if check and result.returncode: raise ValueError('Git could not complete the submodule operation')
    return result


def _module(root,path,*,refresh=False):
    """Require a committed gitlink and validate the selected checkout."""
    if (not isinstance(path,str) or not path or path.startswith('-') or '\\' in path
            or any(part in ('','.','..') for part in path.split('/'))):
        raise ValueError('A relative submodule path is required')
    if _git(root,'diff','--quiet','HEAD','--','.gitmodules',check=False).returncode:
        raise ValueError('Commit or reconcile .gitmodules first')
    entries=_git(root,'config','--file','.gitmodules','--get-regexp',r'^submodule\..*\.path$').stdout
    names=[]
    for line in entries.decode('utf-8').splitlines():
        key,separator,value=line.partition(' ')
        if separator and value==path and key.startswith('submodule.') and key.endswith('.path'):
            names.append(key[len('submodule.'):-len('.path')])
    if (len(names)!=1 or any(part in ('','.','..') or not _NAME_PART.fullmatch(part)
                             for part in names[0].split('/'))):
        raise ValueError('Submodule path is not unique')
    name=names[0]
    url=_git(root,'config','--file','.gitmodules','--get',f'submodule.{name}.url').stdout.decode('utf-8').strip()
    index=_git(root,'ls-files','--stage','-z','--',path).stdout
    head=_git(root,'ls-tree','-z','HEAD','--',path).stdout
    try:
        meta,index_path=index.rstrip(b'\0').split(b'\t',1)
        mode,revision,stage=meta.decode('ascii').split(' ')
        expected=f'160000 commit {revision}\t'.encode()+os.fsencode(path)+b'\0'
        if (mode!='160000' or stage!='0' or not _REVISION.fullmatch(revision)
                or index_path!=os.fsencode(path) or head!=expected): raise ValueError
    except (UnicodeError,ValueError):
        raise ValueError('Submodule gitlink must match the committed revision') from None
    current=root
    for part in path.split('/'):
        current=current/part
        if current.is_symlink(): raise ValueError('Submodule paths cannot contain symlinks')
    gitdir=Path(os.fsdecode(_git(root,'rev-parse','--git-path',f'modules/{name}').stdout).strip())
    if not gitdir.is_absolute(): gitdir=root/gitdir
    if not refresh:
        if current.exists() and (not current.is_dir() or any(current.iterdir())):
            raise ValueError('Submodule path is not empty; preserve existing work')
        if os.path.lexists(gitdir):
            raise ValueError('Submodule Git state already exists; reconcile it without overwriting')
    else:
        if not current.is_dir() or not gitdir.is_dir():
            raise ValueError('An initialized submodule is required')
        common=Path(os.fsdecode(_git(root,'rev-parse','--git-common-dir').stdout).strip())
        if not common.is_absolute(): common=root/common
        common=common.resolve(strict=True)
        worktree_gitdir=Path(os.fsdecode(_git(root,'rev-parse','--absolute-git-dir').stdout).strip()).resolve(strict=True)
        if (not worktree_gitdir.is_relative_to(common)
                or gitdir.resolve(strict=True)!=worktree_gitdir.joinpath('modules',*name.split('/'))):
            raise ValueError('Submodule Git state does not match the workspace')
        actual=Path(os.fsdecode(_git(current,'rev-parse','--absolute-git-dir').stdout).strip())
        if (actual.resolve(strict=True)!=gitdir.resolve(strict=True)
                or Path(os.fsdecode(_git(current,'rev-parse','--show-toplevel').stdout).strip()).resolve(strict=True)
                   !=current.resolve(strict=True)):
            raise ValueError('Submodule Git state does not match the workspace')
        sub_common=Path(os.fsdecode(_git(current,'rev-parse','--git-common-dir').stdout).strip())
        if not sub_common.is_absolute(): sub_common=current/sub_common
        objects=gitdir/'objects'
        effective_objects=Path(os.fsdecode(_git(current,'rev-parse','--git-path','objects').stdout).strip())
        if not effective_objects.is_absolute(): effective_objects=current/effective_objects
        if (sub_common.resolve(strict=True)!=gitdir.resolve(strict=True)
                or not objects.is_dir() or objects.is_symlink()
                or objects.resolve(strict=True)!=gitdir.resolve(strict=True)/'objects'
                or effective_objects.resolve(strict=True)!=objects.resolve(strict=True)
                or any(os.path.lexists(objects/'info'/name) for name in ('alternates','http-alternates'))):
            raise ValueError('Submodule Git object storage is redirected')
        def refuse_walk_error(_error): raise ValueError('Submodule Git object storage is unavailable')
        for directory,dirs,files in os.walk(objects,followlinks=False,onerror=refuse_walk_error):
            if any((Path(directory)/item).is_symlink() for item in (*dirs,*files)):
                raise ValueError('Submodule Git object storage is redirected')
    return name,url,revision


async def initialize(root,path,socket,inkbox_uid,*,local_repository=None):
    root=Path(root).resolve(strict=True)
    if _git(root,'rev-parse','--show-toplevel').stdout.decode().strip()!=str(root):
        raise ValueError('Run in the root of a workspace worktree')
    name,url,revision=_module(root,path)
    if local_repository is None:
        owner,repository,content=await PinnedBundleClient(socket,peer_uid=inkbox_uid).fetch(revision)
        if url.casefold()!=f'https://github.com/{owner}/{repository}.git'.casefold():
            raise ValueError('Submodule URL does not match the configured InkBox repository')
    else:
        result=await LocalGitProposalClient(socket,peer_uid=inkbox_uid).fetch(repository=local_repository)
        if result['type']=='denied': raise ValueError('Local Git submodule read was not approved: '+result['reason'])
        content=result['snapshot']['bundle']
    with tempfile.TemporaryDirectory(prefix='maple-submodule-') as temporary:
        bundle=Path(temporary)/'objects.bundle'; bundle.write_bytes(content)
        if local_repository is not None:
            check=Path(temporary)/'check.git'
            _git(root,'init','--bare','--quiet',str(check))
            _git(check,'-c','protocol.file.allow=always','fetch','--quiet','--no-tags',
                 '--',str(bundle),'refs/heads/main:refs/heads/main')
            if _git(check,'merge-base','--is-ancestor',revision,'refs/heads/main',check=False).returncode:
                raise ValueError('The local repository does not contain the pinned submodule revision')
        # Recheck after retrieval; never force an existing checkout.
        if _module(root,path)!=(name,url,revision): raise ValueError('Submodule changed during retrieval')
        # Register the real URL before temporarily overriding it with the bundle.
        _git(root,'submodule','init','--',path)
        configured=_git(root,'config','--get-all',f'submodule.{name}.url').stdout.decode('utf-8').splitlines()
        if len(configured)!=1 or configured[0].casefold()!=url.casefold():
            raise ValueError('Existing submodule configuration does not match the repository')
        _git(root,'-c','protocol.file.allow=always','-c',f'submodule.{name}.url={bundle}',
             'submodule','update','--init','--no-fetch','--',path)
        _git(root/path,'remote','set-url','origin',url)
        actual=_git(root/path,'rev-parse','--verify','HEAD^{commit}').stdout.decode('ascii').strip()
        if actual!=revision: raise ValueError('Initialized submodule revision differs')
        status=_git(root,'submodule','status','--',path).stdout
        if not status.startswith(b' '+revision.encode('ascii')+b' '+os.fsencode(path)):
            raise ValueError('Git did not recognize the initialized submodule')
    return revision


def _clean_refresh_state(root,path,url):
    """Refuse changes in the submodule being refreshed."""
    current=root/path
    if _git(current,'remote','get-url','origin').stdout.decode('utf-8').strip().casefold()!=url.casefold():
        raise ValueError('Submodule remote does not match the configured repository')
    if _git(current,'status','--porcelain=v1','-z','--ignored','--untracked-files=all').stdout:
        raise ValueError('Submodule has local changes; preserve existing work')
    head=_git(current,'rev-parse','--verify','HEAD^{commit}').stdout.decode('ascii').strip()
    if not _REVISION.fullmatch(head): raise ValueError('Submodule revision is invalid')
    return head


async def _approved_head(client,owner,repository,revision):
    result=await client.request(method='GET',path='git/ref/heads/main',body=b'')
    def unique(pairs):
        value={}
        for key,item in pairs:
            if key in value: raise ValueError('Duplicate GitHub response key')
            value[key]=item
        return value
    try:
        if result.get('decision') is not True or result['response']['status']!=200: raise ValueError
        value=json.loads(base64.b64decode(result['response']['body_base64'],validate=True),object_pairs_hook=unique)
        expected=f'https://api.github.com/repos/{owner}/{repository}/git/refs/heads/main'
        if (value['ref']!='refs/heads/main' or value['object']['type']!='commit'
                or value['object']['sha']!=revision or not isinstance(value['url'],str)
                or value['url'].casefold()!=expected.casefold()):
            raise ValueError
    except (KeyError,TypeError,ValueError,UnicodeError,RecursionError):
        raise ValueError('The committed skill revision is not the configured repository main') from None


async def _local_main(client,repository,revision):
    result=await client.fetch(repository=repository)
    if result['type']=='denied': raise ValueError('Local Git submodule read was not approved: '+result['reason'])
    if result['snapshot']['revision']!=revision:
        raise ValueError('The committed skill revision is not the configured local repository main')
    return result['snapshot']['bundle']


async def refresh(root,path,socket,inkbox_uid,*,local_repository=None):
    """Update an initialized clean skill checkout to its approved workspace pin."""
    root=Path(root).resolve(strict=True)
    if _git(root,'rev-parse','--show-toplevel').stdout.decode().strip()!=str(root):
        raise ValueError('Run in the root of a workspace worktree')
    name,url,revision=_module(root,path,refresh=True)
    before=_clean_refresh_state(root,path,url)
    if local_repository is not None:
        client=LocalGitProposalClient(socket,peer_uid=inkbox_uid)
        content=await _local_main(client,local_repository,revision)
        await _local_main(client,local_repository,revision)
        bundle_ref='refs/heads/main'
    else:
        match=re.fullmatch(r'https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)\.git',url,re.IGNORECASE)
        if match is None: raise ValueError('A configured GitHub skill repository is required')
        owner,repository=match.groups();client=GitHubRelayClient(socket,peer_uid=inkbox_uid)
        await _approved_head(client,owner,repository,revision)
        actual_owner,actual_repository,content=await PinnedBundleClient(socket,peer_uid=inkbox_uid).fetch(revision)
        if (actual_owner.casefold(),actual_repository.casefold())!=(owner.casefold(),repository.casefold()):
            raise ValueError('Submodule URL does not match the configured InkBox repository')
        await _approved_head(client,owner,repository,revision)
        bundle_ref='refs/heads/maple-export'
    if _module(root,path,refresh=True)!=(name,url,revision) or _clean_refresh_state(root,path,url)!=before:
        raise ValueError('Submodule changed during retrieval')
    with tempfile.TemporaryDirectory(prefix='maple-submodule-') as temporary:
        bundle=Path(temporary)/'objects.bundle'; bundle.write_bytes(content)
        _git(root/path,'-c','protocol.file.allow=always','fetch','--quiet','--no-tags',
             '--no-write-fetch-head','--no-recurse-submodules','--',str(bundle),bundle_ref)
        if _module(root,path,refresh=True)!=(name,url,revision) or _clean_refresh_state(root,path,url)!=before:
            raise ValueError('Submodule changed during retrieval')
        _git(root/path,'checkout','--quiet','--detach','--no-overwrite-ignore',revision)
    if _git(root/path,'rev-parse','--verify','HEAD^{commit}').stdout.decode('ascii').strip()!=revision:
        raise ValueError('Refreshed submodule revision differs')
    return revision


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('role',choices=('rules','skills'))
    parser.add_argument('path',help='Committed submodule path relative to the workspace root')
    parser.add_argument('--socket',help='Explicit configured repository relay socket')
    parser.add_argument('--local-repository',help='Fetch from this configured local Git repository')
    parser.add_argument('--refresh',action='store_true',help='Refresh a clean initialized skill submodule to its approved main revision')
    args=parser.parse_args()
    try:
        if args.refresh and args.role!='skills': raise ValueError('Only skill submodules can be refreshed')
        socket=args.socket
        if socket is None and args.local_repository is not None:
            socket=os.environ.get('MAPLE_LOCAL_GIT_SOCKET')
        if socket is None and args.local_repository is None and args.role=='skills' and os.environ.get('MAPLE_SKILL_ROUTES'):
            _,url,_=_module(Path.cwd(),args.path,refresh=args.refresh)
            match=re.fullmatch(r'https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)\.git',url,re.IGNORECASE)
            if match:
                socket=skill_socket(os.environ['MAPLE_SKILL_ROUTES'],*match.groups())
            if socket is None:
                raise ValueError('The requested skill repository relay is not configured')
        if socket is None and args.local_repository is None:
            socket=os.environ.get('MAPLE_RULES_SOCKET' if args.role=='rules' else 'MAPLE_SKILLS_SOCKET')
        if not socket: raise ValueError('The requested repository relay is not configured')
        if args.local_repository is not None:
            operation=refresh if args.refresh else initialize
            revision=asyncio.run(operation(Path.cwd(),args.path,socket,int(os.environ['MAPLE_INKBOX_UID']),
                                           local_repository=args.local_repository))
        else:
            operation=refresh if args.refresh else initialize
            revision=asyncio.run(operation(Path.cwd(),args.path,socket,int(os.environ['MAPLE_INKBOX_UID'])))
    except (KeyError,ValueError,OSError,UnicodeError,subprocess.SubprocessError,
            GitHubRelayUncertain,LocalGitReadUnavailable) as error:
        print(f'Submodule {"refresh" if args.refresh else "initialization"} was not confirmed: {error}',file=sys.stderr)
        return 2
    print(f'{"Refreshed" if args.refresh else "Initialized"} {args.path} at {revision}')
    return 0


if __name__=='__main__': raise SystemExit(main())
