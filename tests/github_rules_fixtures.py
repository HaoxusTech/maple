"""Shared synthetic GitHub review evidence for whole-tree tests."""

import base64
import copy
import hashlib


def fixture():
    content = b'# Rules\nPermit authorized work.\n'
    blob = hashlib.sha1(b'blob ' + str(len(content)).encode() + b'\0' + content).hexdigest()
    revision, head, parent, tree = '1'*40, '2'*40, '3'*40, '4'*40
    branch = {'name':'main','commit':{'sha':revision}}
    pull = {'id':99,'number':7,'state':'closed','merged':True,'merged_at':'2026-01-02T00:00:00Z',
            'merge_commit_sha':revision,'head':{'sha':head},'base':{'ref':'main','repo':{'id':42}},
            'user':{'id':200,'type':'Bot'}}
    commit = {'sha':revision,'tree':{'sha':tree},'parents':[{'sha':parent},{'sha':head}]}
    listing = {'sha':tree,'truncated':False,'tree':[{'path':'rules.md','mode':'100644','type':'blob','sha':blob}]}
    head_commit = {'sha':head,'tree':{'sha':tree}}
    head_tree = copy.deepcopy(listing)
    body = {'sha':blob,'encoding':'base64','size':len(content),'content':base64.b64encode(content).decode()}
    reviews = [{'id':8,'user':{'id':100,'type':'User'},'state':'APPROVED',
                'commit_id':head,'submitted_at':'2026-01-01T00:00:00Z'}]
    return locals()


def next_fixture():
    value=fixture(); content=b'# Changed rules\nPermit authorized updates.\n'
    revision,head,tree='5'*40,'6'*40,'7'*40
    blob=hashlib.sha1(b'blob '+str(len(content)).encode()+b'\0'+content).hexdigest()
    value['content'],value['revision'],value['head'],value['tree'],value['blob']=content,revision,head,tree,blob
    value['branch']['commit']['sha']=revision
    value['pull']['merge_commit_sha']=revision; value['pull']['head']['sha']=head
    value['commit']={'sha':revision,'tree':{'sha':tree},'parents':[{'sha':'1'*40},{'sha':head}]}
    value['listing']={'sha':tree,'truncated':False,'tree':[{'path':'rules.md','mode':'100644','type':'blob','sha':blob}]}
    value['head_commit']={'sha':head,'tree':{'sha':tree}}
    value['head_tree']=value['listing'].copy()
    value['body']={'sha':blob,'encoding':'base64','size':len(content),'content':base64.b64encode(content).decode()}
    value['reviews'][0]['commit_id']=head
    return value
