"""Run bounded account-authorized GitHub commands in trusted InkBox."""

import asyncio
import base64
import hashlib
import os
from pathlib import Path
import re
import tempfile

from .audit_latch import AuditLatch
from .gh_api import GhApiSpec, GhOutputLimitExceeded, _communicate, _readonly_file
from .github_outbox_contract import _ID
from .github_repository import GitHubAccessRevoked, GitHubRepository, _NAME, _has_credential
from .mediation import EffectNotApplied, Mediator, _native_session_id
from .model_relay import _encode, _parse
from .slack_ingress import verified_email


_FIELDS = re.compile(r'[A-Za-z][A-Za-z0-9]*(?:,[A-Za-z][A-Za-z0-9]*)*\Z')
_NUMBER = re.compile(r'[1-9][0-9]{0,9}\Z')
_READS = frozenset((('repo','view'),('issue','view'),('issue','list'),('pr','view'),('pr','list')))
_OUTPUT_LIMIT = 512 * 1024
_PROCESS_TIMEOUT = 60
_IDENTITY_ARGV = ('api','user','--jq','{id:.id,login:.login,type:.type}')


def parse_read(raw):
    """Accept only non-interactive reads with an explicit GitHub repository."""
    value=_parse(raw)
    if (not isinstance(value,dict) or set(value)!={'request_id','argv','stdin_base64'}
            or not isinstance(value['request_id'],str) or not _ID.fullmatch(value['request_id'])
            or not isinstance(value['argv'],list) or not 3<=len(value['argv'])<=12
            or any(not isinstance(item,str) or '\0' in item or len(item)>1024 for item in value['argv'])
            or value['stdin_base64']!=''):
        raise ValueError('A bounded account read is required')
    argv=value['argv']; kind=tuple(argv[:2])
    if kind not in _READS: raise ValueError('Only supported read commands are allowed')
    repository=None; number=None; options=set(); index=2
    while index<len(argv):
        item=argv[index]
        if item in ('--repo','-R','--json','--limit','-L','--state','-s'):
            index+=1
            if index>=len(argv): raise ValueError('A read option value is required')
            argument=argv[index]
            name={'-R':'--repo','-L':'--limit','-s':'--state'}.get(item,item)
            if name in options: raise ValueError('Duplicate read option')
            options.add(name)
            if name=='--repo':
                if repository is not None: raise ValueError('Duplicate repository')
                repository=argument
            elif name=='--json':
                if not _FIELDS.fullmatch(argument): raise ValueError('Invalid JSON fields')
            elif name=='--limit':
                if kind[1]!='list' or not argument.isdecimal() or not 1<=int(argument)<=100:
                    raise ValueError('Invalid read limit')
            elif name=='--state':
                if kind[1]!='list' or argument not in ('open','closed','all','merged'):
                    raise ValueError('Invalid read state')
        elif item=='--comments' and kind in (('issue','view'),('pr','view')) and item not in options:
            options.add(item)
        elif item.startswith('-'):
            raise ValueError('Unsupported read option')
        elif kind==('repo','view') and repository is None:
            repository=item
        elif kind[1]=='view' and kind[0] in ('issue','pr') and number is None and _NUMBER.fullmatch(item):
            number=item
        else:
            raise ValueError('Unsupported read argument')
        index+=1
    parts=repository.split('/') if isinstance(repository,str) else []
    if (len(parts)!=2 or any(not _NAME.fullmatch(part) or '..' in part for part in parts)
            or kind[0]=='repo' and '--repo' in options
            or kind[0] in ('issue','pr') and '--repo' not in options
            or kind[0] in ('issue','pr') and kind[1]=='view' and number is None
            or '--json' not in options):
        raise ValueError('An explicit GitHub repository and object are required')
    return value['request_id'],tuple(argv),parts[0],parts[1]


def parse_issue_create(raw):
    """Accept only a non-interactive issue with an explicit repository."""
    value=_parse(raw)
    if (not isinstance(value,dict) or set(value)!={'request_id','argv','stdin_base64'}
            or not isinstance(value['request_id'],str) or not _ID.fullmatch(value['request_id'])
            or not isinstance(value['argv'],list) or value['argv'][:2]!=['issue','create']
            or value['stdin_base64']!=''):
        raise ValueError('A bounded issue creation is required')
    argv=value['argv']
    spec=GhApiSpec.parse_issue_create(argv,b'',owner=None,repository=None,request_id=value['request_id'])
    return value['request_id'],tuple(argv),spec.owner,spec.repository


def parse_account_command(raw):
    try:return parse_read(raw)
    except ValueError:return parse_issue_create(raw)


def _read_command(argv):
    """Ask native gh for a canonical target alongside the requested fields."""
    command=list(argv); index=command.index('--json')+1
    field='nameWithOwner' if argv[:2]==('repo','view') else 'url'
    added=field not in command[index].split(',')
    if added: command[index]+=','+field
    return tuple(command),field,added


def _bound_read_output(value,*,field,added):
    """Validate the identity in the actual result, never a prior name lookup."""
    items=value if isinstance(value,list) else [value]
    if not items: raise ValueError('An empty result does not establish its repository')
    canonical=None
    for item in items:
        if not isinstance(item,dict): raise ValueError('Repository identity is unavailable')
        target=item.get(field)
        if field=='url':
            match=re.fullmatch(r'https://github\.com/([^/]+)/([^/]+)/(?:issues|pull)/[1-9][0-9]*',
                               target if isinstance(target,str) else '')
            target='/'.join(match.groups()) if match else None
        parts=target.split('/') if isinstance(target,str) else []
        if len(parts)!=2 or any(not _NAME.fullmatch(part) or '..' in part for part in parts):
            raise ValueError('Repository identity is unavailable')
        if canonical is not None and tuple(part.casefold() for part in parts)!=tuple(part.casefold() for part in canonical):
            raise ValueError('Results belong to different repositories')
        canonical=tuple(parts)
    if added:
        for item in items: del item[field]
    return _encode(value)+b'\n',canonical


def _issue_url(raw,owner,repository):
    try:value=raw.decode('utf-8').strip()
    except UnicodeError:return False
    pattern=(r'https://github\.com/'+re.escape(owner)+'/'+re.escape(repository)
             +r'/issues/[1-9][0-9]*')
    return re.fullmatch(pattern,value,re.IGNORECASE) is not None


class GitHubAccount:
    """One deployment-authorized person's bounded use of an account token."""

    def __init__(self,audit,rules_loader,checkbox,*,principal,session_resolver,binary,binary_sha256,token,
                 allow_issue_create=False,repositories=()):
        if (not isinstance(audit,AuditLatch) or getattr(rules_loader,'audit',None) is not audit
                or getattr(checkbox,'audit',None) is not audit or not callable(session_resolver)
                or getattr(session_resolver,'principal',None)!=principal
                or verified_email(principal).casefold()!=principal
                or type(allow_issue_create) is not bool
                or not isinstance(repositories,(tuple,list))
                or any(not isinstance(repo,GitHubRepository) or repo.audit is not audit
                    or repo.rules_loader is not rules_loader or repo.checkbox is not checkbox or repo.token!=token
                    for repo in repositories)
                or not isinstance(token,str) or not token or len(token)>4096
                or any(ord(char)<33 or ord(char)>126 for char in token)
                or not isinstance(binary_sha256,str) or re.fullmatch(r'[0-9a-f]{64}',binary_sha256) is None):
            raise ValueError('A bound principal, session, account and trusted review are required')
        identities=[(repo.owner.casefold(),repo.repository.casefold()) for repo in repositories]
        if len(set(identities))!=len(identities):
            raise ValueError('Account repository permissions must be unambiguous')
        path=_readonly_file(binary)
        digest=hashlib.sha256()
        with path.open('rb') as source:
            while chunk:=source.read(1024*1024): digest.update(chunk)
        if digest.hexdigest()!=binary_sha256:
            raise ValueError('The gh binary does not match its configured digest')
        self.audit,self.rules_loader,self.checkbox=audit,rules_loader,checkbox
        self.principal,self.session_resolver,self.binary,self.token=principal,session_resolver,path,token
        self.allow_issue_create=allow_issue_create
        self.repositories=tuple(repositories)

    def _allowed(self,owner,repository,action):
        for repo in self.repositories:
            if ((repo.owner.casefold(),repo.repository.casefold())==(owner.casefold(),repository.casefold())
                    and not repo.allows(self.principal,action)):
                return False
        # An account-process write can redirect to a locally denied repository.
        # Keep writes on the configured redirect-safe relay when IAM restricts
        # any target; the account read grant does not override those restrictions.
        return action=='read' or all(repo.allows(self.principal,'write') for repo in self.repositories)

    async def stream(self,spec):
        request_id,argv,owner,repository=spec
        if parse_account_command(_encode({'request_id':request_id,'argv':list(argv),'stdin_base64':''}))!=spec:
            raise ValueError('The account operation does not match its validated command')
        issue=argv[:2]==('issue','create')
        if issue and not self.allow_issue_create:
            yield {'type':'refused','request_id':request_id,'reason':'Issue creation is not authorized for this user.'}
            return
        execution,identity_field,identity_added=(argv,None,False) if issue else _read_command(argv)
        action='write' if issue else 'read'
        if not self._allowed(owner,repository,action):
            reason=('Account issue creation cannot bypass local IAM; use a configured repository relay.'
                    if issue else 'Local Git permission does not allow this GitHub operation')
            await self.audit.record('github_account_refused',_encode({'principal':self.principal,
                'owner':owner,'repository':repository,'request_id':request_id,'reason':reason}))
            yield {'type':'refused','request_id':request_id,'reason':reason}
            return
        session=_native_session_id(await self.session_resolver())
        if session is None: raise ValueError('A saved native session is required')
        request=_encode({'operation':'github_account_issue_create' if issue else 'github_account_read',
                         'argv':argv,'owner':owner,'repository':repository,
                         'command_request_id':request_id,'identity_argv':_IDENTITY_ARGV,
                         'execution_argv':execution})
        parent=self
        class Executor:
            async def execute(self,material):
                if material.bound.principal!=parent.principal or material.bound.request!=request or material.files:
                    raise EffectNotApplied('The reviewed account operation changed')
                if await parent.session_resolver()!=session:
                    raise EffectNotApplied('The native session changed before the account operation')
                with tempfile.TemporaryDirectory(prefix='maple-gh-account-',dir='/tmp') as directory:
                    env={'PATH':'/usr/bin:/bin','HOME':directory,'GH_CONFIG_DIR':directory,
                         'GH_TOKEN':parent.token,'GH_PROMPT_DISABLED':'1','GH_NO_UPDATE_NOTIFIER':'1',
                         'GH_NO_EXTENSION_UPDATE_NOTIFIER':'1','GH_TELEMETRY':'0','GH_PAGER':'cat',
                         'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_TERMINAL_PROMPT':'0',
                         'NO_COLOR':'1','LANG':'C.UTF-8'}
                    if os.environ.get('SSL_CERT_FILE'):env['SSL_CERT_FILE']=os.environ['SSL_CERT_FILE']
                    async def run(command):
                        process=await asyncio.create_subprocess_exec(str(parent.binary),*command,cwd=directory,env=env,
                            stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
                        try: stdout,stderr=await _communicate(process,b'')
                        except GhOutputLimitExceeded: return process,None,None
                        return process,stdout,stderr
                    target_started=False;identity_completed=False
                    try:
                        async with asyncio.timeout(_PROCESS_TIMEOUT):
                            identity,identity_out,_=await run(_IDENTITY_ARGV)
                            identity_completed=True
                            if await parent.session_resolver()!=session:
                                raise ValueError('The native session changed during the account read')
                            actor=None
                            if identity.returncode==0 and identity_out is not None and len(identity_out)<=16384:
                                try: actor=_parse(identity_out)
                                except (ValueError,UnicodeError,RecursionError): pass
                            if (not isinstance(actor,dict) or set(actor)!={'id','login','type'}
                                    or type(actor['id']) is not int or actor['id']<=0
                                    or not isinstance(actor['login'],str) or not _NAME.fullmatch(actor['login'])
                                    or actor['type'] not in ('User','Bot') or _has_credential(actor,parent.token)):
                                return _encode({'observation':'gh_identity_unavailable','reason':'identity_lookup_failed',
                                                'target_started':False,'returncode_after_cleanup':identity.returncode})
                            if await parent.session_resolver()!=session:
                                raise ValueError('The native session changed during the account read')
                            await parent.audit.record('github_account_actor',_encode({
                                'request_id':material.request_id,'principal':parent.principal,
                                'native_session_id':session,'actor':actor}))
                            if await parent.session_resolver()!=session:
                                raise EffectNotApplied('The native session changed before the account operation')
                            if not parent._allowed(owner,repository,action):
                                raise GitHubAccessRevoked('Local Git permission changed before the account operation')
                            target_started=True
                            process,stdout,stderr=await run(execution)
                    except TimeoutError:
                        if target_started: raise
                        if await parent.session_resolver()!=session:
                            raise ValueError('The native session changed during the account read')
                        reason='preflight_timeout' if identity_completed else 'identity_lookup_timeout'
                        return _encode({'observation':'gh_identity_unavailable','reason':reason,
                                        'target_started':False})
                    if stdout is None:
                        if await parent.session_resolver()!=session:
                            raise ValueError('The native session changed during the account read')
                        return _encode({'observation':'gh_capture_interrupted','reason':'output_capture_limit',
                                        'returncode_after_cleanup':process.returncode,'actor':actor})
                token=parent.token.encode()
                if any(token in value or base64.b64encode(token) in value for value in (stdout,stderr)):
                    raise ValueError('The account read returned a credential')
                for output in (stdout,stderr):
                    try: structured=_parse(output)
                    except (ValueError,UnicodeError,RecursionError):
                        if output.lstrip()[:1] in (b'{',b'['):
                            raise ValueError('The account operation returned ambiguous JSON') from None
                        continue
                    if _has_credential(structured,parent.token):
                        raise ValueError('The account operation returned a credential')
                actual_repository=(owner,repository)
                if not issue:
                    reason=None
                    if process.returncode!=0: reason='cli_failure'
                    else:
                        try:
                            stdout,actual_repository=_bound_read_output(_parse(stdout),
                                                      field=identity_field,added=identity_added)
                        except (ValueError,UnicodeError,RecursionError): reason='target_identity_unavailable'
                        if (not parent._allowed(owner,repository,'read')
                                or not parent._allowed(*actual_repository,'read')): reason='permission_changed'
                    if reason is not None:
                        if await parent.session_resolver()!=session:
                            raise ValueError('The native session changed during the account read')
                        # Never retain or deliver a result whose actual target is
                        # unproven. In particular, failed CLI JSON can carry tokens.
                        return _encode({'observation':'gh_read_unverified','reason':reason,
                                        'exit_code':process.returncode,'actor':actor,'target_started':True})
                if await parent.session_resolver()!=session:
                    raise ValueError('The native session changed during the account read')
                suppressed=len(stdout)+len(stderr)>_OUTPUT_LIMIT
                observed={'stdout_bytes':len(stdout),'stdout_sha256':hashlib.sha256(stdout).hexdigest(),
                          'stderr_bytes':len(stderr),'stderr_sha256':hashlib.sha256(stderr).hexdigest()}
                if not issue:
                    observed['actual_repository']={'owner':actual_repository[0],'repository':actual_repository[1]}
                if issue:observed['issue_url_matches']=process.returncode==0 and _issue_url(stdout,owner,repository)
                if suppressed: stdout=stderr=b''
                return _encode({'observation':'gh_process_exit','exit_code':process.returncode,
                                'output_suppressed':suppressed,'actor':actor,**observed,
                                'stdout_base64':base64.b64encode(stdout).decode(),
                                'stderr_base64':base64.b64encode(stderr).decode()})
        try:
            result=await Mediator(self.audit,self.rules_loader,self.checkbox,Executor(),native_session_id=session).handle(
                principal=self.principal,request=request)
        except GitHubAccessRevoked:
            reason='Local Git permission changed before the account operation'
            await self.audit.record('github_account_refused',_encode({'principal':self.principal,
                'owner':owner,'repository':repository,'request_id':request_id,'reason':reason}))
            yield {'type':'refused','request_id':request_id,'reason':reason}
            return
        if not result.decision:
            yield {'type':'refused','request_id':request_id,'reason':result.reason}
            return
        value=_parse(result.output)
        submitted=True
        if value['observation']=='gh_identity_unavailable':
            stdout=b'';stderr=b'GitHub account identity could not be verified; check account access and connectivity.\n'
            exit_code=1; submitted=False; suppressed=False
        elif value['observation']=='gh_read_unverified':
            stdout=b'';exit_code=1;suppressed=False
            stderr=(b'GitHub read failed; verify account access, repository name and supported JSON fields.\n'
                if value['reason']=='cli_failure' else
                b'GitHub result identity or permission could not be verified; check repository access or use its configured relay. Empty lists cannot establish a target.\n')
        elif value['observation']=='gh_capture_interrupted':
            stdout=stderr=b''
            exit_code=1
            suppressed=True
        else:
            stdout=base64.b64decode(value['stdout_base64'],validate=True)
            stderr=base64.b64decode(value['stderr_base64'],validate=True)
            exit_code=value['exit_code']
            suppressed=value['output_suppressed']
        if suppressed:
            exit_code=1
            stderr=(b'GitHub issue creation output exceeded the limit; check GitHub before retrying.\n' if issue else
                    b'GitHub read output exceeded the limit; request fewer fields or results.\n')
        unconfirmed=(issue and submitted and (value['observation']!='gh_process_exit'
                     or value['exit_code']!=0 or not value['issue_url_matches'] or suppressed))
        if unconfirmed and not suppressed:
            stderr+=b'Issue creation was not confirmed; check GitHub before retrying.\n'
            exit_code=1
        # For writes, a matching URL confirms the issue; other process outcomes remain uncertain.
        yield {'type':'start','request_id':request_id,'exit_code':exit_code,'request_submitted':submitted,
               'outcome_observed':submitted and not unconfirmed and value['observation']!='gh_read_unverified','unconfirmed':unconfirmed,
               'stdout_size':len(stdout),'stderr_size':len(stderr)}
        for name,data in (('stdout',stdout),('stderr',stderr)):
            for offset in range(0,len(data),65536):
                yield {'type':'chunk','stream':name,'offset':offset,
                       'data_base64':base64.b64encode(data[offset:offset+65536]).decode()}
        yield {'type':'done','request_id':request_id}
