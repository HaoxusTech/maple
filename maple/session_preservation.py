"""Goal text and validation for preserving one inactive session."""

import hashlib
import re


def latest_user_correlation(page):
    """Read the last user input from a bounded, newest-first native turn page."""
    if (not isinstance(page,dict) or not isinstance(page.get('data'),list)
            or not 1<=len(page['data'])<=8):
        raise ValueError('Latest native turn is unavailable')
    for turn in page['data']:
        if not isinstance(turn,dict) or turn.get('itemsView')!='full' or not isinstance(turn.get('items'),list):
            raise ValueError('Latest native turn is incomplete')
        found=False
        latest=None
        for item in turn['items']:
            if not isinstance(item,dict) or not isinstance(item.get('type'),str):
                raise ValueError('Invalid native turn item')
            if item['type']=='userMessage':
                found=True
                latest=item.get('clientId')
                if latest is not None and (not isinstance(latest,str) or not latest or len(latest)>512):
                    raise ValueError('Invalid native input identity')
        if found: return latest
    return None


def _validate(goal_id):
    if not isinstance(goal_id,str) or not re.fullmatch(r'[0-9a-f]{32}',goal_id):
        raise ValueError('A valid preservation identifier is required')


def goal_objective(goal_id):
    _validate(goal_id)
    return (f'[Maple session preservation {goal_id}] First commit the durable knowledge from this '
            'conversation. Then submit the mandatory retrospective to audit. '
            'Use the conversation already in context. Do not inspect native session databases or logs. '
            'Preserve useful long-term facts and corrections in private workspace Git. '
            'Keep personal preferences in USER.md and reusable context in MEMORY.md. '
            'Protect private information and leave SOUL.md unchanged. '
            'Propose broadly useful skill changes through the configured shared-skill Git route. Keep '
            'personal facts and private records out of those proposals. Stage only the '
            'records you changed and skip duplicate or empty commits. Verify the commit contains the '
            'intended information before drafting the report. Do not stage or commit the '
            'retrospective report or its JSON. Submit the report directly to audit after verifying Git. '
            'Run maple-decision-note with the report JSON on stdin using a shell heredoc '
            '(kind=retrospective; summary and outcome strings; decisions array; uncertainties array '
            f'of strings; status complete or incomplete; goal_id "{goal_id}"). Each decision has '
            'action, reason and evidence. Write evidence as a JSON array of strings, even for one '
            'reference. Put the verified path and literal Git commit hash in the evidence array '
            'for the durable save. '
            'Explain what happened, each material decision and its reason, evidence, outcomes, failures, '
            'uncertainties and unfinished work. Mark unknown reasons as unknown and the report incomplete. '
            'Leave the report incomplete if a needed commit cannot be verified. Complete this goal only '
            'after maple-decision-note returns a successful result with decision true and an audit sequence '
            'for the complete report bound to this goal. '
            'If recording is unavailable or unconfirmed, keep the verified commit, report the pending audit '
            'record and leave this goal incomplete. '
            'Keep binary artifacts on the persistent volume and commit their '
            'durable references when useful. Publish eligible text to shared workspace main through '
            'InkBox only under the configured publication policy. A no-change outcome is valid when '
            'there is no new '
            'durable information. Propose protected governance rules only when '
            'clearly necessary or requested; leave review and merge to a human. Do not publish '
            'credentials or audit history. Preserve unfinished work and report conflicts or pending '
            'publication. New user input takes priority; do not interrupt active work. For each '
            'material decision, cite concrete, observed evidence that an auditor can retrieve, such as '
            'a session message ID, an audit request ID, or a verified artifact path and revision. Do '
            'not substitute vague descriptions or invent references. If material evidence is '
            'unavailable, record the uncertainty and mark the retrospective incomplete.')


# Recognize only exact old goals already on disk. Never regenerate an old prompt.
_OLD_GOALS={
    '42518653b31567ebe6a42167533741c17869da24c39d909921ea917e87973b92': 'previous',
    '53be13794d35c2754adedaa93df7e4fb2b3912f322c84abfb73674b2d4dd5e0d': 'previous',
    '2187912426eb1e7e5dd84fe84c738706d437a7fd82e6e87bea29eff726b2d1e4': 'previous',
    '3a34bb576c526fe141ea88365bed42e7dadc054c1134766d0bdad85a414906a5': 'previous',
    'b70f7f9afb64b5c4d30e4b6a118c1631fed8f9b1fb54e1d7f6923c704aca6b7a': 'previous',
    '50187bbed89f526615e58a7f3be53905d890de901faf9b31e42bf0ee050b2510': 'previous',
    'acbcc7b4aaf67af04092d74d3602582a44a7d0ddfe99894bfacf9e59c92ba1b6': 'previous',
    '0d262c5a9a13dd9f10331840b2bb14ba0bdf658d67308574bada25803f694611': 'previous',
    '8bbfbf565394c2727c09074282dbe367d8e6145c3252628ef4858275bdcd975c': 'previous',
    '7a515c984db90f3b672390126bf960a00a1dfda0285396ed7e853efdd34ea193': 'legacy',
    '1a12d4464ee64927685998a49815acefc751b2d3a016913c304bec5c2ca72b37': 'previous',
    'c5a0854a46f3d4736bd5dfeea78415b1f36470ca50878b41a439dae160b7833e': 'previous',
    '98286d30196608f6fbd678279b27b4968c3e148293697a2e4615556b089518e5': 'previous',
}


def objective_version(text,goal_id):
    if text==goal_objective(goal_id): return 'current'
    if not isinstance(text,str) or not text.startswith(f'[Maple session preservation {goal_id}] '):
        return 'other'
    # The stored digests use the same fixed ID as the historical fixtures.
    if goal_id!='a'*32 and 'a'*32 in text: return 'other'
    canonical=text.replace(goal_id,'a'*32)
    return _OLD_GOALS.get(hashlib.sha256(canonical.encode()).hexdigest(),'other')
