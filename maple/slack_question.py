"""Build Slack-native question views from retained native prompt observations.

This module has no network access and does not authenticate or publish. Its
caller must verify the retained source, destination and Slack actor, and must
review any external Slack operation before executing it.
"""

import hashlib
from html import escape
import json
import re

from .slack_ingress import identifier
from .slack_presentation import MAX_MODAL_TEXT_BYTES, modal_sections, needs_safe_fallback
from .worker_events import is_incomplete_native_prompt, is_native_prompt


class UnsupportedQuestion(ValueError):
    """The prompt cannot be represented without dropping its content."""


def question_view_digest(view):
    """Identify the exact JSON view that was reviewed and sent."""
    if not isinstance(view,dict): raise ValueError('A question view is required')
    raw=json.dumps(view,ensure_ascii=True,allow_nan=False,sort_keys=True,separators=(',',':')).encode()
    return hashlib.sha256(raw).hexdigest()


def _plain(actual,expected):
    return (isinstance(actual,dict) and actual.get('type')=='plain_text'
            and actual.get('text') in (expected.get('text'),escape(expected.get('text',''),quote=False))
            and set(actual)<={'type','text','emoji'}
            and ('emoji' not in actual or type(actual['emoji']) is bool))


def matches_question_view(actual,expected,event_id,team_id):
    """Check a Slack view against the exact reviewed question form."""
    if (not isinstance(actual,dict) or actual.get('type')!='modal'
            or actual.get('team_id')!=team_id
            or actual.get('callback_id')!='native_answers' or actual.get('private_metadata')!=event_id
            or not isinstance(actual.get('id'),str) or not re.fullmatch(r'V[A-Z0-9]{1,31}',actual['id'])
            or not _plain(actual.get('title'),expected['title']) or not _plain(actual.get('submit'),expected['submit'])):
        return False
    blocks=actual.get('blocks')
    if not isinstance(blocks,list) or len(blocks)!=len(expected['blocks']): return False
    for value,wanted in zip(blocks,expected['blocks']):
        if not isinstance(value,dict) or value.get('type')!=wanted['type']: return False
        if wanted['type']=='section':
            if set(value)-{'type','text','block_id'} or not _plain(value.get('text'),wanted['text']): return False
        else:
            if (set(value)-{'type','block_id','label','element','optional','dispatch_action'}
                    or value.get('block_id')!=wanted['block_id'] or not _plain(value.get('label'),wanted['label'])
                    or value.get('optional',False) is not False or value.get('dispatch_action',False) is not False):
                return False
            element=value.get('element'); source=wanted['element']
            if (not isinstance(element,dict) or set(element)-{'type','action_id','max_length','multiline'}
                    or element.get('type')!='plain_text_input' or element.get('action_id')!=source['action_id']
                    or type(element.get('max_length')) is not int or element.get('max_length')!=source['max_length']
                    or type(element.get('multiline',False)) is not bool
                    or element.get('multiline',False)!=source['multiline']): return False
    return True


def _text(value,limit):
    if not isinstance(value,str) or not value or len(value)>limit:
        raise UnsupportedQuestion('Native question text exceeds supported Slack limits')
    try: value.encode('utf-8')
    except UnicodeError: raise UnsupportedQuestion('Native question text is not valid UTF-8') from None
    return value


def question_content(event,event_id):
    """Return an active question form, refusing the retired approval interface."""
    content=_question_content(event,event_id)
    if 'maple_local_git_review' in content['question_ids']:
        raise UnsupportedQuestion('Git approvals are reviewed on GitHub')
    return content


def retained_question_text(event,event_id):
    """Reconstruct original post text for historical outcome validation only.

    This exposes no form or answer interface and cannot approve a Git change.
    """
    return _question_content(event,event_id)['text']


def _question_content(event,event_id):
    """Render validated question data without choosing whether it is active."""
    if not is_native_prompt(event): raise UnsupportedQuestion('Native prompt provenance is invalid')
    identifier(event_id)
    try: event_id.encode('utf-8')
    except UnicodeError: raise UnsupportedQuestion('Native prompt identifier is invalid') from None
    if len(event_id)>256: raise UnsupportedQuestion('Native prompt identifier is too long')
    prompt=event['prompt']; params=prompt['params']
    if prompt['method']!='item/tool/requestUserInput': raise UnsupportedQuestion('Native prompt type is unsupported')
    questions=params.get('questions')
    if not isinstance(questions,list) or not 1<=len(questions)<=10:
        raise UnsupportedQuestion('Native question count is unsupported')
    ids=[]; multiple=[]; sections=[]; modal=[]
    for index,question in enumerate(questions):
        if not isinstance(question,dict): raise UnsupportedQuestion('Native question is invalid')
        if set(question)-{'id','header','question','options','multiSelect','isOther','isSecret'}:
            raise UnsupportedQuestion('Native question has unsupported fields')
        question_id=_text(question.get('id'),256)
        if question_id in ids: raise UnsupportedQuestion('Native question IDs must be unique')
        ids.append(question_id)
        header=_text(question.get('header'),2000)
        body=_text(question.get('question'),MAX_MODAL_TEXT_BYTES)
        multi=question.get('multiSelect',False)
        if type(multi) is not bool: raise UnsupportedQuestion('Native selection mode is invalid')
        other,secret=question.get('isOther',False),question.get('isSecret',False)
        if type(other) is not bool or type(secret) is not bool:
            raise UnsupportedQuestion('Native question flags are invalid')
        if secret: raise UnsupportedQuestion('Secret native answers are not supported in Slack')
        multiple.append(multi)
        options=question.get('options')
        if options is not None and not isinstance(options,list): raise UnsupportedQuestion('Native options are invalid')
        lines=[header,body]
        for option in options or []:
            if not isinstance(option,dict) or set(option)-{'label','description'}:
                raise UnsupportedQuestion('Native option is invalid')
            label=_text(option.get('label'),3000)
            description=option.get('description')
            if description: description=_text(description,3000)
            elif description not in (None,''): raise UnsupportedQuestion('Native option description is invalid')
            lines.append('- '+label+(': '+description if description else ''))
        if other: lines.append('You may enter another answer.')
        if multi: lines.append('Enter one answer per line.')
        section='\n'.join(lines)
        try: parts=modal_sections(section)
        except ValueError:
            raise UnsupportedQuestion('Native question exceeds the Slack modal limit') from None
        sections.append(section)
        modal.extend({'type':'section','text':{'type':'plain_text','text':part,'emoji':False}} for part in parts)
        modal.append({'type':'input','block_id':str(index),
                       'label':{'type':'plain_text','text':header,'emoji':False},
                       'element':{'type':'plain_text_input','action_id':'answer','max_length':3000,
                                  'multiline':multi}})
    if len(modal)>100 or len(json.dumps(modal,ensure_ascii=True).encode('ascii'))>48*1024:
        raise UnsupportedQuestion('Native questions exceed the Slack modal limit')
    fallback='\n\n'.join(sections)
    message_sections=sections
    if needs_safe_fallback(fallback+'Answer'):
        fallback='Open the form to read all questions before answering.'
        message_sections=[fallback]
    blocks=[{'type':'rich_text','elements':[{'type':'rich_text_section',
             'elements':[{'type':'text','text':section}]}]} for section in message_sections]
    blocks.append({'type':'actions','elements':[{'type':'button','text':{'type':'plain_text','text':'Answer'},
                                                 'action_id':'native_question','value':event_id}]})
    view={'type':'modal','callback_id':'native_answers','private_metadata':event_id,
          'title':{'type':'plain_text','text':'Answer'},'submit':{'type':'plain_text','text':'Send answer'},
          'blocks':modal}
    return {'text':fallback,'blocks':blocks,'view':view,'question_ids':tuple(ids),'multiple':tuple(multiple)}


def question_answers(event,event_id,values):
    """Map an exact modal submission to the native answer shape."""
    content=question_content(event,event_id); ids=content['question_ids']
    if not isinstance(values,dict) or set(values)!={str(index) for index in range(len(ids))}:
        raise UnsupportedQuestion('Every question needs exactly one answer')
    answers={}
    for index,question_id in enumerate(ids):
        field=values[str(index)]
        if not isinstance(field,dict) or set(field)!={'answer'} or not isinstance(field['answer'],dict):
            raise UnsupportedQuestion('Native answer fields are invalid')
        element=field['answer']
        if set(element)!={'type','value'} or element['type']!='plain_text_input':
            raise UnsupportedQuestion('Native answer fields are invalid')
        text=_text(element['value'],3000)
        parts=text.split('\n') if content['multiple'][index] else [text]
        if len(parts)>10 or any(not part for part in parts):
            raise UnsupportedQuestion('Enter one nonempty answer per line')
        answers[question_id]={'answers':parts}
    return {'answers':answers}


def question_delivery(event,event_id):
    """Represent supported prompts, or explain why Slack cannot show them."""
    if is_incomplete_native_prompt(event):
        identifier(event_id)
        subject='request' if event.get('kind')=='other' else 'question'
        return {'text':'This '+subject+' is too large to display in Slack. '
                       'Please use an authorized native terminal, or ask to try again.'},True
    if not is_native_prompt(event): raise ValueError('Native prompt provenance is invalid')
    try:
        return question_content(event,event_id),False
    except UnsupportedQuestion as error:
        return {'text':'I cannot display this question in Slack. Reason: '+str(error)+
                       '\nPlease use an authorized native terminal if available, or ask for another way to proceed.'},True
