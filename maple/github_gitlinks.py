"""Bind workspace gitlink changes to configured skills repository branches."""

import asyncio
import base64
import hashlib
import json
import re
from .mediation import CapturedFile


_SHA=re.compile(r'[0-9a-f]{40}\Z')


def _unique(pairs):
    result={}
    for key,value in pairs:
        if key in result: raise ValueError('Duplicate GitHub response key')
        result[key]=value
    return result


def _decode(result):
    if (isinstance(result,dict) and result.get('decision') is False
            and isinstance(result.get('reason'),str) and result['reason']):
        raise ValueError('Repository request denied: '+result['reason'])
    try:
        if result.get('decision') is not True or result['response']['status']!=200: raise ValueError
        raw=base64.b64decode(result['response']['body_base64'],validate=True)
        value=json.loads(raw,object_pairs_hook=_unique)
        if not isinstance(value,dict): raise ValueError
        return raw,value
    except (KeyError,TypeError,ValueError,UnicodeError,RecursionError):
        raise ValueError('GitHub repository evidence was not confirmed') from None


def gitlinks(body):
    """Extract only well-formed gitlink updates from a GitHub tree request."""
    value=json.loads(body.decode('utf-8'),object_pairs_hook=_unique)
    if not isinstance(value,dict) or not isinstance(value.get('tree'),list): raise ValueError
    result=[]; paths=set()
    for entry in value['tree']:
        if not isinstance(entry,dict): raise ValueError
        if entry.get('mode')!='160000' and entry.get('type')!='commit': continue
        path=entry.get('path'); sha=entry.get('sha')
        if (set(entry)!={'path','mode','type','sha'} or entry['mode']!='160000'
                or entry['type']!='commit' or not isinstance(sha,str) or not _SHA.fullmatch(sha)
                or not isinstance(path,str) or not path or path.startswith('/') or '\\' in path
                or len(path.encode('utf-8'))>4096 or len(path.split('/'))>128
                or any(part in ('','.','..','.git') for part in path.split('/')) or path in paths):
            raise ValueError('Invalid workspace gitlink')
        paths.add(path); result.append((path,sha))
        if len(result)>128: raise ValueError('Too many workspace gitlinks')
    all_paths=[entry.get('path') for entry in value['tree']]
    if result and (not isinstance(value.get('base_tree'),str) or not _SHA.fullmatch(value['base_tree'])
                   or any(not isinstance(path,str) for path in all_paths)
                   or len(set(all_paths))!=len(all_paths) or '.gitmodules' in all_paths):
        raise ValueError('Gitlinks require an unchanged base .gitmodules')
    return value.get('base_tree'),result


async def _modules(raw):
    """Use Git's own parser without includes, hooks, or ambient Git configuration."""
    environment={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8',
                 'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null'}
    process=None
    try:
        if len(raw)>1024*1024: raise ValueError
        process=await asyncio.create_subprocess_exec('/usr/bin/git','config','--no-includes','--null','--list','--file','-',
            stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.DEVNULL,
            env=environment,cwd='/')
        output,_=await asyncio.wait_for(process.communicate(raw),10)
        if process.returncode or len(output)>1024*1024: raise ValueError
        modules={}
        for line in output.split(b'\0'):
            if not line: continue
            key,separator,value=line.partition(b'\n')
            key=key.decode('utf-8')
            if not key.startswith('submodule.') or '.' not in key[len('submodule.'):]: continue
            name,field=key[len('submodule.'):].rsplit('.',1)
            if field not in ('path','url'): continue
            if not separator: raise ValueError
            value=value.decode('utf-8')
            fields=modules.setdefault(name,{})
            if field in fields: raise ValueError
            fields[field]=value
        return modules
    except (OSError,TimeoutError,ValueError,UnicodeError):
        raise ValueError('Workspace submodule configuration is invalid') from None
    finally:
        if process is not None and process.returncode is None:
            try: process.kill()
            except ProcessLookupError: pass
            await process.wait()


async def verify(workspace,skills,*,principal,native_session_id,base_tree,links,session_guard=None):
    """Review repository metadata and return evidence for each approved pointer."""
    if not links: return {},()
    configured={(item.owner.casefold(),item.repository.casefold()):item for item in skills}
    async def get(repository,path):
        if session_guard is not None: await session_guard()
        result=await repository.request(principal=principal,method='GET',path=path,body=b'',
                                        native_session_id=native_session_id)
        if session_guard is not None: await session_guard()
        raw,value=_decode(result)
        return raw,value,result['request_id']
    cache={}; cache_bytes=0
    async def tree(sha):
        nonlocal cache_bytes
        if sha not in cache:
            if len(cache)>=256: raise ValueError('Workspace gitlink tree is too large')
            raw,value,request_id=await get(workspace,'git/trees/'+sha)
            cache_bytes+=len(raw)
            if cache_bytes>16*1024*1024: raise ValueError('Workspace gitlink tree is too large')
            entries=value.get('tree')
            if value.get('sha')!=sha or value.get('truncated') is not False or not isinstance(entries,list):
                raise ValueError('Workspace base tree was not confirmed')
            cache[sha]=(entries,request_id)
        return cache[sha][0]
    def entry(entries,name):
        matches=[item for item in entries if isinstance(item,dict) and item.get('path')==name]
        if len(matches)!=1: raise ValueError('Workspace tree entry is unavailable or ambiguous')
        return matches[0]
    root=await tree(base_tree); module=entry(root,'.gitmodules')
    blob=module.get('sha')
    if module.get('mode')!='100644' or module.get('type')!='blob' or not isinstance(blob,str) or not _SHA.fullmatch(blob):
        raise ValueError('Workspace submodule configuration is invalid')
    _,response,blob_request=await get(workspace,'git/blobs/'+blob)
    try:
        if response.get('sha')!=blob or response.get('encoding')!='base64': raise ValueError
        raw=base64.b64decode(''.join(response['content'].split()),validate=True)
        if hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()!=blob: raise ValueError
    except (KeyError,TypeError,ValueError,UnicodeError):
        raise ValueError('Workspace submodule configuration was not confirmed') from None
    modules=await _modules(raw); evidence=[CapturedFile('/github/gitlinks/gitmodules',raw)]; approved={}
    for index,(path,revision) in enumerate(links):
        matches=[item for item in modules.values() if item.get('path')==path and set(item)=={'path','url'}]
        if len(matches)!=1: raise ValueError('Workspace submodule path is not uniquely configured')
        url=matches[0]['url']; chosen=None
        for identity,repository in configured.items():
            if url.casefold()==f'https://github.com/{repository.owner}/{repository.repository}.git'.casefold():
                if chosen is not None: raise ValueError('Skill repository is ambiguous')
                chosen=repository
        if chosen is None: raise ValueError('Workspace submodule is not a configured skill repository')
        entries=root
        for part in path.split('/')[:-1]:
            node=entry(entries,part); sha=node.get('sha')
            if node.get('mode')!='040000' or node.get('type')!='tree' or not isinstance(sha,str) or not _SHA.fullmatch(sha):
                raise ValueError('Workspace gitlink path is invalid')
            entries=await tree(sha)
        previous=entry(entries,path.split('/')[-1])
        if (previous.get('mode')!='160000' or previous.get('type')!='commit'
                or not isinstance(previous.get('sha'),str) or not _SHA.fullmatch(previous['sha'])):
            raise ValueError('Workspace gitlink is not an existing submodule')
        ref_raw,ref,ref_request=await get(chosen,'git/ref/heads/main')
        if len(ref_raw)>65536: raise ValueError('Skill main response is too large')
        expected=f'{chosen.origin}/repos/{chosen.owner}/{chosen.repository}/git/refs/heads/main'
        if (ref.get('ref')!='refs/heads/main' or not isinstance(ref.get('object'),dict)
                or ref['object'].get('type')!='commit' or ref['object'].get('sha')!=revision
                or not isinstance(ref.get('url'),str) or ref['url'].casefold()!=expected.casefold()):
            raise ValueError('Skill gitlink is not the configured repository main')
        metadata={'path':path,'owner':chosen.owner,'repository':chosen.repository,'revision':revision,
                  'previous':previous['sha'],'base_tree':base_tree,'modules_request':blob_request,
                  'tree_requests':[{'sha':sha,'request_id':value[1]} for sha,value in cache.items()],
                  'ref_request':ref_request,'point_in_time':True}
        evidence.extend((CapturedFile(f'/github/gitlinks/{index}/binding',json.dumps(metadata,sort_keys=True).encode()),
                         CapturedFile(f'/github/gitlinks/{index}/ref',ref_raw)))
        approved[path]=revision
    return approved,tuple(evidence)
