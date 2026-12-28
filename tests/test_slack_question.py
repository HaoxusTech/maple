"""Render native prompts into Slack-native, non-lossy question content."""

import copy
import unittest

from maple.slack_presentation import MAX_MODAL_SECTION_CHARS, MAX_MODAL_TEXT_BYTES, visible_length
from maple.slack_question import UnsupportedQuestion, matches_question_view, question_answers, question_content, question_delivery, question_view_digest
from maple.worker_transport import _valid_answer


def prompt():
    return {'type':'native_prompt','turn_id':'turn-1','prompt':{'token':'a'*32,
        'method':'item/tool/requestUserInput','params':{'threadId':'thread-1','turnId':'turn-1','questions':[
            {'id':'q1','header':'Choice','question':'Which path?',
             'options':[{'label':'A','description':'First'},{'label':'B','description':'Second'}]},
            {'id':'q2','header':'Sources','question':'Which sources?','multiSelect':True}]}}}


class SlackQuestionTest(unittest.TestCase):
    def test_retired_local_git_review_has_no_approval_button(self):
        event=prompt()
        event['prompt']['params']['questions'][0]['id']='maple_local_git_review'
        content,unsupported=question_delivery(event,'prompt-1')
        self.assertTrue(unsupported)
        self.assertNotIn('blocks',content)
        self.assertIn('GitHub',content['text'])

    def test_incomplete_question_has_a_fixed_notice_without_a_button(self):
        event={'type':'native_prompt_incomplete','thread_id':'thread-1','turn_id':'turn-1',
               'bytes':1024*1024+1,'sha256':'a'*64}
        content,unsupported=question_delivery(event,'prompt-1')
        self.assertTrue(unsupported); self.assertNotIn('blocks',content)
        self.assertIn('too large',content['text'])
        self.assertNotIn(event['sha256'],content['text'])
        self.assertTrue(question_delivery({**event,'thread_id':'Ω'*200},'prompt-1')[1])
        for key,value in (('bytes',1024*1024),('sha256','invalid'),('turn_id','')):
            invalid=dict(event); invalid[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError): question_delivery(invalid,'prompt-1')

    def test_unsupported_question_has_an_explanation_without_a_button_or_token(self):
        event=prompt(); event['prompt']['params']['questions'][0]['isSecret']=True
        content,unsupported=question_delivery(event,'prompt-1')
        self.assertTrue(unsupported); self.assertNotIn('blocks',content)
        self.assertIn('Secret native answers are not supported',content['text'])
        self.assertNotIn('a'*32,repr(content))
        with self.assertRaises(ValueError): question_delivery({'type':'other'},'prompt-1')

    def test_incomplete_non_question_request_gets_a_generic_notice(self):
        event={'type':'native_prompt_incomplete','thread_id':'thread-1','turn_id':'turn-1',
               'kind':'other','bytes':1024*1024+1,'sha256':'a'*64}
        content,unsupported=question_delivery(event,'prompt-1')
        self.assertTrue(unsupported); self.assertNotIn('blocks',content)
        self.assertIn('request is too large',content['text'])
        self.assertNotIn('question',content['text'])
        self.assertNotIn(event['sha256'],content['text'])
        with self.assertRaises(ValueError): question_delivery({**event,'kind':'unknown'},'prompt-1')

    def test_question_and_modal_preserve_content_and_use_retained_event_identifier(self):
        result=question_content(prompt(),'prompt-1')
        self.assertIn('Choice\nWhich path?\n- A: First\n- B: Second',result['text'])
        self.assertIn('Sources\nWhich sources?\nEnter one answer per line.',result['text'])
        button=result['blocks'][-1]['elements'][0]
        self.assertEqual((button['action_id'],button['value']),('native_question','prompt-1'))
        self.assertEqual(result['view']['private_metadata'],'prompt-1')
        self.assertEqual(result['question_ids'],('q1','q2'))
        self.assertFalse(result['view']['blocks'][1]['element']['multiline'])
        self.assertTrue(result['view']['blocks'][3]['element']['multiline'])
        self.assertNotIn('a'*32,repr(result))

    def test_modal_submission_maps_only_exact_intentional_answers(self):
        values={'0':{'answer':{'type':'plain_text_input','value':'A'}},
                '1':{'answer':{'type':'plain_text_input','value':'first\nsecond'}}}
        answer=question_answers(prompt(),'prompt-1',values)
        self.assertEqual(answer,{'answers':{'q1':{'answers':['A']},'q2':{'answers':['first','second']}}})
        self.assertTrue(_valid_answer(prompt()['prompt']['token'],answer))
        for bad in ({'0':values['0']}, {**values,'2':values['0']},
                    {**values,'1':{'answer':{'type':'plain_text_input','value':'one\n'}}}):
            with self.subTest(bad=bad),self.assertRaises(UnsupportedQuestion):
                question_answers(prompt(),'prompt-1',bad)

    def test_unsupported_or_oversized_questions_are_not_silently_truncated(self):
        for mutation in ('duplicate','long','unknown','invalid_utf8','invalid_options','empty','secret','new_field'):
            event=copy.deepcopy(prompt()); questions=event['prompt']['params']['questions']
            if mutation=='duplicate': questions[1]['id']='q1'
            if mutation=='long': questions[0]['question']='x'*(MAX_MODAL_TEXT_BYTES+1)
            if mutation=='unknown': event['prompt']['method']='unsupported'
            if mutation=='invalid_utf8': questions[0]['header']='bad\ud800'
            if mutation=='invalid_options': questions[0]['options']='not a list'
            if mutation=='empty': questions.clear()
            if mutation=='secret': questions[0]['isSecret']=True
            if mutation=='new_field': questions[0]['unrecognized']='do not omit'
            with self.subTest(mutation=mutation),self.assertRaises(UnsupportedQuestion):
                question_content(event,'prompt-1')

    def test_long_question_uses_a_short_message_and_keeps_the_complete_modal(self):
        event=prompt(); event['prompt']['params']['questions'][0]={'id':'q1','header':'h'*2000,'question':'Question?'}
        content,unavailable=question_delivery(event,'prompt-1')
        self.assertFalse(unavailable)
        self.assertLessEqual(len(content['text']),1024)
        self.assertIn('read all questions',content['text'])
        self.assertEqual(content['view']['blocks'][0]['text']['text'],'h'*2000+'\nQuestion?')
        self.assertIn('Question?',content['view']['blocks'][0]['text']['text'])
        self.assertEqual(len(content['blocks']),2)

    def test_modal_splits_long_and_escaped_questions_without_omission(self):
        for body in ('x'*3000, ('&'*500+'\n')*2, 'a'*2980+'\n'+'b'*2500+'\n'+'c'*2500):
            event=prompt(); event['prompt']['params']['questions']=[{'id':'q1','header':'Review','question':body}]
            with self.subTest(body=body[:1]):
                result=question_content(event,'prompt-1')
                blocks=result['view']['blocks']
                sections=[item['text']['text'] for item in blocks if item['type']=='section']
                self.assertGreater(len(sections),1)
                self.assertEqual(''.join(sections),'Review\n'+body)
                self.assertTrue(all(visible_length(part)<=MAX_MODAL_SECTION_CHARS for part in sections))
                self.assertLessEqual(len(result['text']),1024)
                actual=copy.deepcopy(result['view']); actual.update(id='V1',team_id='T1')
                self.assertTrue(matches_question_view(actual,result['view'],'prompt-1','T1'))
                actual['blocks'][1]['text']['text']='changed'
                self.assertFalse(matches_question_view(actual,result['view'],'prompt-1','T1'))

    def test_modal_refuses_an_oversized_question_or_combined_view(self):
        event=prompt(); event['prompt']['params']['questions']=[
            {'id':'q1','header':'Review','question':'&'*MAX_MODAL_TEXT_BYTES}]
        with self.assertRaises(UnsupportedQuestion): question_content(event,'prompt-1')
        event['prompt']['params']['questions'][0]['question']='x'*3001
        with self.assertRaises(UnsupportedQuestion): question_content(event,'prompt-1')
        event['prompt']['params']['questions']=[
            {'id':str(index),'header':'Review','question':('x'*1000+'\n')*6} for index in range(10)]
        with self.assertRaises(UnsupportedQuestion): question_content(event,'prompt-1')

    def test_view_digest_binds_exact_modal_content(self):
        view=question_content(prompt(),'prompt-1')['view']
        digest=question_view_digest(view)
        self.assertEqual(digest,question_view_digest(dict(reversed(list(view.items())))))
        changed=copy.deepcopy(view); changed['blocks'][0]['text']['text']='different'
        self.assertNotEqual(digest,question_view_digest(changed))
