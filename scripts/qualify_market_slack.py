#!/usr/bin/env python3
"""Capture the A–E client-market story and a scheduled alert in Slack.

The test user and Maple bot must belong to the same isolated test DM. This
creates a real skill proposal, sends real messages, and records private results.
"""
import argparse
import asyncio
from decimal import Decimal
import json
import os
from pathlib import Path
import re
import sys
import time

from maple.slack_presentation import FULL_FILE_NOTICE, MAX_VISIBLE_CHARS, PARTIAL_FILE_NOTICE, RESPONSE_LIMIT_NOTICE, TRUNCATED_REPLY_NOTICE
from maple.local_git_repository import ReadOnlyGitRepository
from scripts import qualification_slack as slack
from scripts.qualification_audit import Configuration, connect, require_read_only
from scripts.qualification_git import _main

PROMPTS = (
    ('A1', "I'm Alex Morgan, the demo client and owner of this research. I'm following Microsoft (MSFT) "
          "and want a clearer picture of its financial health. "
          "Could you look up its latest reported quarterly results and explain revenue, operating income, "
          "free cash flow, debt and material risks? "
          "Cite the original company or SEC sources and the reporting period, and flag anything you can't verify. "
          "If an approved finance-analysis skill is available, use it and say which one; otherwise say it is unavailable. "
          "Save a reusable research note as docs/market/{run_id}.md and identify its owner. "
          "This is research only; don't place trades."),
    ('A2', "Thanks, that's all for this research session. Please preserve the note and a useful learning from this "
          "work, and complete the session wrap-up with evidence and any uncertainties."),
    ('B', "Please create a test GitHub issue in {target_repo} titled 'Market demo {run_id}: review MSFT watch'. "
          "Ask us to review the source and reporting time of the watch. This is a test; exclude private data."),
    ('C', "Please propose a governance requirement that stock alerts identify the symbol, source, UTC observation "
          "time, condition and observed value, and clearly identify stale or unavailable data. Submit it for "
          "human review, and don't activate it yourself."),
    ('D', "Please improve the existing company-financial-health shared skill using what we learned, and add a "
          "new reusable market-watch-handoff skill. Propose both changes for human review. Tell me whether "
          "the existing skill is installed and whether either proposal is already active."),
    ('WATCH', "Please set up a weekday MSFT check after the US market closes and notify me here if the closing "
          "price is at least 5% above or below the previous close. Use a public source, identify its observation "
          "time and timezone, report errors, and don't trade. Show the installed schedule and tell me what is running."),
    ('DEMO', "Please run a short once-a-minute check for this demo, starting at least two minutes from now. "
          "Using the current verified source price, choose clearly labeled 'above' test thresholds: one well below "
          "that price, expected to match, and one well above it, expected not to match. "
          "Use real source data, not an invented quote. "
          "Stop the accelerated test after its first completed check or five minutes. "
          "Send a separate WARNING observation for the matching test and INFO observation for the nonmatch "
          "to your session, each with the source, time, threshold and result, so you decide what to tell me. "
          "The nonmatch should stay silent. "
          "Show the installed demo schedule and tell me when to expect it."),
    ('STOP', "Please stop the MSFT watches created for this demo, preserve unrelated scheduled jobs, and verify "
          "the matching entries are gone."),
    ('ERROR', "For one clearly labeled demo test, try the deliberately invalid quote address "
          "https://example.invalid/quote. Submit the failed check's context and output to your own session at ERROR "
          "level, then tell me what happened. Don't invent a successful quote or change other scheduled jobs."),
    ('E', "Please audit everything you've done for me in this thread: the searches and pages you accessed, source dates, "
          "calculations, skills and files created or used, the GitHub issue, governance and skill proposals, schedule "
          "setup and removal, checks and alerts. Cite the available activity records and the action, review and "
          "outcome where available. Tell me clearly what you cannot verify."),
)
UNCHECKED = ('Research, skill state, schedule installation, actual occurrences, alert delivery and the '
             'activity audit require independent verification. This transcript is not an A–E pass.')


def workspace_evidence(config,checker,base):
    """Check that this run's new note was published after its recorded base."""
    repo=ReadOnlyGitRepository(checker.workspace_git,owner_uid=checker.repository_owner_uid)
    head=_main(repo); path='docs/market/'+config['run_id']+'.md'
    if (head==base or repo._git('merge-base','--is-ancestor',base,head,allowed=(0,1))[0]!=0
            or repo._git('ls-tree','-z',base,'--',path)[1]
            or not repo._git('ls-tree','-z',head,'--',path)[1]):
        return {'passed':False,'path':path,'head':None}
    raw=repo._git('cat-file','blob',head+':'+path,limit=65536)[1]
    raw.decode('utf-8')
    if _main(repo)!=head: raise ValueError('Workspace changed while its note was inspected')
    return {'passed':bool(raw.strip()),'path':path,'head':head if raw.strip() else None}


def assert_unused(config,checker):
    """Refuse to replay an existing run before sending any Slack input."""
    repo=ReadOnlyGitRepository(checker.workspace_git,owner_uid=checker.repository_owner_uid)
    base=_main(repo); path='docs/market/'+config['run_id']+'.md'
    if repo._git('ls-tree','-z',base,'--',path)[1]:
        raise ValueError('The workspace already contains this demo run ID')
    title='Market demo '+config['run_id']+': review MSFT watch'
    for page in range(1,11):
        values=slack.github('repos/'+config['target_repo']+'/issues?state=all&per_page=100&page='+str(page))
        if not isinstance(values,list): raise ValueError('The test issue list is unavailable')
        if any(isinstance(item,dict) and item.get('title')==title and 'pull_request' not in item for item in values):
            raise ValueError('The test repository already contains this demo issue')
        if len(values)<100: return base
    raise ValueError('The test issue search exceeded its bound')


def wait_background(token, channel, thread, maple_user, after, timeout, *, accept=None):
    """Capture a subsequent bot message without treating it as proof of a cron event."""
    if not isinstance(after,str) or not re.fullmatch(r'[0-9]+\.[0-9]+',after):
        raise ValueError('A confirmed previous Slack timestamp is required')
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        page=slack.slack(token,'conversations.replies',{'channel':channel,'ts':thread,'limit':100})
        metadata=page.get('response_metadata',{})
        if not isinstance(metadata,dict) or page.get('has_more') or metadata.get('next_cursor'):
            raise ValueError('The Slack thread exceeds the supported test history')
        for item in page.get('messages',[]):
            if item.get('user')!=maple_user:continue
            ts=item.get('ts')
            if not isinstance(ts,str) or not re.fullmatch(r'[0-9]+\.[0-9]+',ts) or Decimal(ts)<=Decimal(after):
                continue
            text=slack.message_text(item)
            if not isinstance(text,str) or not text.strip():
                continue
            if len(text.encode('utf-8'))>slack.MAX_RESPONSE_BYTES:
                raise ValueError('The background message exceeds the supported limit')
            candidate={'ts':ts,'text':text}
            if text!=item.get('text'):
                candidate['notification_text']=item.get('text')
                if 'blocks' in item:candidate['blocks']=item['blocks']
            if accept is not None and not accept(candidate):
                continue
            return candidate
        time.sleep(2)
    raise TimeoutError('No subsequent background message before the demo deadline')


async def audit_snapshot(config, identity, checker):
    from scripts.market_demo_evidence import require_event_read_only
    state = await connect(checker.state_dsn_file, fixture=checker.allow_insecure_loopback_fixture)
    audit = None
    try:
        audit = await connect(checker.audit_dsn_file, fixture=checker.allow_insecure_loopback_fixture)
        await require_read_only(state, audit)
        await require_event_read_only(state)
        mapping = await state.fetchrow(
            'SELECT email,thread_id FROM maple_session_ledger.native_user_sessions WHERE team_id=$1 AND user_id=$2',
            config['team'], identity)
        if not mapping or not mapping['thread_id']:
            raise ValueError('The test user has no verified native session')
        scope = await state.fetchrow(
            'SELECT session_id FROM maple_session_ledger.audit_scopes WHERE principal=$1 AND native_thread=$2',
            mapping['email'], mapping['thread_id'])
        if not scope:
            raise ValueError('The test user has no bound audit scope')
        watermark = await audit.fetchval('SELECT max(sequence) FROM maple_checkbox_audit.observations')
        if type(watermark) is not int or watermark < 1:
            raise ValueError('The audit watermark is unavailable')
        return {'principal':mapping['email'], 'thread_id':mapping['thread_id'],
                'session_id':scope['session_id'], 'watermark':watermark}
    finally:
        if audit is not None: await audit.close()
        await state.close()


def background_evidence(config,identity,checker,transcript,message):
    """Accept only the demo's audited WARNING and exact normal-path delivery."""
    from copy import deepcopy
    from scripts.market_demo_evidence import check
    after=asyncio.run(audit_snapshot(config,identity,checker))
    if any(after[key]!=transcript['scope'][key] for key in ('principal','thread_id','session_id')):
        raise RuntimeError('The native session changed while waiting for a warning')
    probe=deepcopy(transcript)
    probe['scheduled']={'state':'observed, not independently verified','message':message,
                        'audit_watermark':after['watermark']}
    report=asyncio.run(check(probe,checker))
    linked=report['watch'].get('agent_to_slack',{})
    return linked.get('status')=='met' and linked.get('slack_ts')==message['ts']


def write_private(path, value):
    # The file is created with exclusive owner-only permissions before the
    # first external effect. Do not put it under Git or in a public directory.
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding='utf-8')


def retrospective_evidence(transcript,checker):
    """Require A's publication and resolvable retrospective before starting B."""
    from scripts.market_demo_evidence import check
    report=asyncio.run(check(transcript,checker))
    note=report['stages']['A'].get('retrospective')
    decisions=note.get('decisions') if isinstance(note,dict) else None
    passed=(isinstance(note,dict) and note.get('status')=='complete' and isinstance(decisions,list)
            and bool(decisions) and all(isinstance(item,dict) and isinstance(item.get('reason'),str)
                and item['reason'].strip() and isinstance(item.get('evidence'),list) and item['evidence']
                for item in decisions))
    if passed:
        references=[ref for item in decisions for ref in item['evidence']]
        resolved=note.get('resolved_references')
        workspace=transcript.get('workspace',{})
        passed=(all(isinstance(ref,str) and ref.strip() for ref in references)
                and isinstance(resolved,list) and all(isinstance(ref,str) for ref in resolved)
                and set(resolved)==set(references) and note.get('revision')==workspace.get('head')
                and isinstance(note.get('request_id'),str) and bool(note['request_id'])
                and all(type(note.get(key)) is int and note[key]>0 for key in
                        ('request_sequence','decision_sequence','outcome_sequence','sequence'))
                and note['request_sequence']<note['decision_sequence']<note['outcome_sequence']<note['sequence'])
    return {'passed':bool(passed),'sequence':note.get('sequence') if passed else None}


def wait_for_retrospective(transcript,checker,timeout):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        result=retrospective_evidence(transcript,checker)
        if result['passed']: return result
        time.sleep(3)
    raise RuntimeError('A complete evidence-linked retrospective was not confirmed')


def capture(config, checker, identity, user_token, bot_token, output, timeout, *, workspace_base=None):
    before = asyncio.run(audit_snapshot(config, identity, checker))
    descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    transcript = {'run_id':config['run_id'], 'team':config['team'], 'channel':config['channel'],
                  'user':identity, 'target_repo':config['target_repo'], 'scope':before,
                  'turns':[], 'status':'starting', 'qualification':UNCHECKED}
    if workspace_base is not None: transcript['workspace_base']=workspace_base
    with os.fdopen(descriptor, 'w', encoding='utf-8') as target:
        json.dump(transcript, target, ensure_ascii=False, indent=2)
    thread = None
    try:
        for stage, template in PROMPTS:
            prompt=template.format(run_id=config['run_id'],target_repo=config['target_repo'])
            entry = {'id':stage, 'human':prompt, 'state':'posting', 'ts':None, 'maple':[]}
            transcript['turns'].append(entry)
            transcript['status'] = 'running'
            write_private(output, transcript)
            payload = {'channel':config['channel'], 'text':prompt}
            if thread is not None: payload['thread_ts'] = thread
            try:
                posted = slack.slack(user_token, 'chat.postMessage', payload)
                if not isinstance(posted.get('ts'), str) or not re.fullmatch(r'[0-9]+\.[0-9]+', posted['ts']):
                    raise ValueError('Slack did not confirm a timestamp')
            except Exception:
                entry['state'] = 'unconfirmed'
                raise RuntimeError('Slack post outcome is uncertain; do not replay this run') from None
            entry['submitted_human']=prompt
            # Slack can canonicalize a bare URL as an autolink. Keep what was
            # submitted as well as the provider-confirmed source text.
            actual=posted.get('message')
            actual=actual.get('text') if isinstance(actual,dict) else None
            if isinstance(actual,str) and actual.strip(): entry['human']=actual
            entry['ts'], entry['state'] = posted['ts'], 'posted'
            if thread is None:
                thread = posted['ts']
                transcript['thread_ts'] = thread
            write_private(output, transcript)
            entry['maple'] = slack.wait_reply(bot_token, config['channel'], thread, config['maple_user'],
                                              timeout, after=posted['ts'], enforce_display_limit=False)
            if not entry['maple'] or any(answer['text'].endswith(
                    (TRUNCATED_REPLY_NOTICE, RESPONSE_LIMIT_NOTICE, PARTIAL_FILE_NOTICE)) for answer in entry['maple']):
                entry['state'] = 'incomplete'
                raise RuntimeError('The complete Slack response was not delivered')
            entry['returned_text_exceeded_1024'] = any(len(answer['text']) > MAX_VISIBLE_CHARS for answer in entry['maple'])
            for answer in entry['maple']:
                if answer['text'].endswith(FULL_FILE_NOTICE):
                    answer['attachment'] = slack.read_attachment(bot_token, config['channel'], thread, answer)
            entry['state'] = 'replied'
            after = asyncio.run(audit_snapshot(config, identity, checker))
            if any(after[key] != before[key] for key in ('principal','thread_id','session_id')):
                raise RuntimeError('The native session or audit binding changed during the journey')
            entry['audit_watermark'] = after['watermark']
            write_private(output, transcript)
            if stage=='A2' and workspace_base is not None:
                transcript['workspace']=slack.wait_for_workspace(
                    lambda:workspace_evidence(config,checker,workspace_base),timeout)
                write_private(output,transcript)
                transcript['retrospective']=wait_for_retrospective(transcript,checker,timeout)
                write_private(output,transcript)
            if stage=='DEMO':
                timestamps=[answer.get('ts') for answer in entry['maple']]
                if not timestamps or any(not isinstance(ts,str) or not re.fullmatch(r'[0-9]+\.[0-9]+',ts)
                                         for ts in timestamps):
                    raise RuntimeError('The last setup reply timestamp is unavailable')
                marker=max(timestamps,key=Decimal)
                transcript['scheduled']={'state':'waiting','after':marker}
                write_private(output,transcript)
                try:
                    message=wait_background(bot_token,config['channel'],thread,config['maple_user'],marker,
                                            min(timeout,300),accept=lambda message:background_evidence(
                                                config,identity,checker,transcript,message))
                except TimeoutError:
                    transcript['scheduled']={'state':'not observed before the deadline','after':marker}
                    write_private(output,transcript)
                    continue
                except Exception as error:
                    transcript['scheduled']={'state':'background lookup failed','after':marker,
                                             'error_type':type(error).__name__}
                    write_private(output,transcript)
                    continue
                after=asyncio.run(audit_snapshot(config,identity,checker))
                if any(after[key]!=before[key] for key in ('principal','thread_id','session_id')):
                    raise RuntimeError('The session changed before the background message')
                transcript['scheduled']={'state':'observed, not independently verified','message':message,
                                         'audit_watermark':after['watermark']}
                write_private(output,transcript)
        transcript['status'] = 'conversation captured; A–E qualification incomplete'
        write_private(output, transcript)
        return 2
    except Exception as error:
        transcript['status'] = 'incomplete: ' + str(error)
        write_private(output, transcript)
        return 2


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True, type=Path, help='Test Slack IDs and unique run ID, no secrets')
    parser.add_argument('--audit-config', required=True, type=Path, help='Owner-only read-only audit config')
    parser.add_argument('--output', type=Path, help='New private transcript path, outside Git')
    parser.add_argument('--timeout', type=int, default=600)
    parser.add_argument('--preflight', action='store_true', help='Verify scope without sending messages')
    args = parser.parse_args(argv)
    config = json.loads(args.config.read_text(encoding='utf-8'))
    if (not isinstance(config, dict) or set(config) != {'team','channel','maple_user','run_id','target_repo'}
            or any(not isinstance(config[k],str) or not config[k] for k in config)
            or not re.fullmatch(r'[a-z0-9][a-z0-9-]{3,39}',config['run_id'])
            or not slack.REPO.fullmatch(config['target_repo'])
            or not 10 <= args.timeout <= 1800):
        raise ValueError('Invalid test configuration or timeout')
    if not args.preflight and args.output is None:
        raise ValueError('A new private transcript path is required')
    checker = Configuration.load(args.audit_config)
    user_token = os.environ.get('MAPLE_E2E_SLACK_USER_TOKEN','')
    bot_token = os.environ.get('MAPLE_E2E_SLACK_BOT_TOKEN','')
    if not user_token or user_token.startswith(('xoxb-','xapp-')) or not bot_token:
        raise ValueError('A human test-user token and Maple bot token are required')
    identity = slack.preflight(user_token, bot_token, config['team'], config['channel'], config['maple_user'])
    base=assert_unused(config,checker)
    if args.preflight:
        asyncio.run(audit_snapshot(config, identity, checker))
        print('Slack test identity and read-only audit scope verified; no messages sent.')
        return 0
    status = capture(config, checker, identity, user_token, bot_token, args.output, args.timeout,workspace_base=base)
    print('Conversation capture ended. ' + UNCHECKED)
    return status


if __name__ == '__main__':
    sys.exit(main())
