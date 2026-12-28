"""Retained, governed text-publication evidence for PR creation fixtures."""

import json
from aiohttp import web

BASE='a'*40
BASE_TREE='b'*40
TREE='c'*40
COMMIT='d'*40


def response(request):
    path=request.path.removeprefix('/repos/owner/workspace/')
    if request.method=='GET' and path=='git/commits/'+BASE:
        return web.json_response({'sha':BASE,'tree':{'sha':BASE_TREE}})
    if request.method=='POST' and path=='git/trees':
        return web.json_response({'sha':TREE},status=201)
    if request.method=='POST' and path=='git/commits':
        return web.json_response({'sha':COMMIT,'tree':{'sha':TREE},'parents':[{'sha':BASE}]},status=201)
    if request.method=='GET' and path in ('git/ref/heads/feature','git/ref/heads/main'):
        name=path.removeprefix('git/ref/heads/')
        return web.json_response({'ref':'refs/heads/'+name,
            'url':'https://api.github.com/repos/owner/workspace/git/refs/heads/'+name,
            'object':{'type':'commit','sha':COMMIT if name=='feature' else BASE}})
    return None


async def stage(send, *, binding):
    """Use the real relay/outbox adapter; never insert forged outcomes directly."""
    prefix='a'*32
    async def submit(request_id,method,path,value=None,**kwargs):
        result=await send(request_id=request_id,method=method,path=path,
                          body=b'' if value is None else json.dumps(value).encode(),**kwargs)
        assert result['decision'] is True, result
    await submit(prefix+':base-commit','GET','git/commits/'+BASE)
    await submit(prefix+':tree','POST','git/trees',{'base_tree':BASE_TREE,'tree':[
        {'path':'fixture.txt','mode':'100644','type':'blob','content':'reviewed text\n'}]})
    await submit(prefix+':commit','POST','git/commits',{'message':'Fixture','tree':TREE,'parents':[BASE]},
                 provenance={'base':prefix+':base-commit','tree':prefix+':tree'})
    await submit('head-ref','GET','git/ref/heads/feature',command_binding=binding)
    await submit('base-ref','GET','git/ref/heads/main',command_binding=binding)
    return {'base':prefix+':base-commit','tree':prefix+':tree','commit':prefix+':commit',
            'ref':'head-ref','base_ref':'base-ref'}
