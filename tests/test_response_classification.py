"""Recognize provider-declared events without treating unknown data as safe."""

import json
import unittest

from maple.response_classification import DeclaredEvent, classify, reasoning_text_span
from maple.response_frames import ResponseFrame, ResponseFrames


def frame(name,value,*,extra=b'',comments=b''):
    raw=(b'event: '+name.encode()+b'\n'+comments+b'data: '+
         json.dumps(value,ensure_ascii=True,separators=(',',':')).encode()+b'\n'+extra+b'\n')
    parser=ResponseFrames(); result,=parser.feed(raw); parser.finish(); return result


class ResponseClassificationTest(unittest.TestCase):
    def event(self,name,**changes):
        content='delta' if name.endswith('.delta') else 'text'
        value={'type':name,'item_id':'item','output_index':0,'content_index':0,'sequence_number':1,
               content:'fixture text'}
        value.update(changes); return value

    def test_documented_text_and_reasoning_types_are_distinguished(self):
        for suffix in ('delta','done'):
            for family,expected in (('output_text',DeclaredEvent.OUTPUT_TEXT),
                                    ('reasoning_text',DeclaredEvent.REASONING_TEXT)):
                name=f'response.{family}.{suffix}'
                with self.subTest(name=name): self.assertIs(classify(frame(name,self.event(name))),expected)

    def test_user_visible_text_is_not_classified_by_substring(self):
        name='response.output_text.delta'
        text='User supplied {"type":"reasoning"} and response.reasoning_text.delta.'
        self.assertIs(classify(frame(name,self.event(name,delta=text))),DeclaredEvent.OUTPUT_TEXT)

    def test_data_only_events_require_a_trusted_match_for_gateway_model(self):
        name='response.output_text.delta'; value=self.event(name,model='local-fixture',logprobs=[])
        raw=b'data: '+json.dumps(value,separators=(',',':')).encode()+b'\n\n'
        parser=ResponseFrames(); item,=parser.feed(raw); parser.finish()
        self.assertIs(classify(item),DeclaredEvent.UNKNOWN)
        self.assertIs(classify(item,expected_model='other'),DeclaredEvent.UNKNOWN)
        self.assertIs(classify(item,expected_model='local-fixture'),DeclaredEvent.OUTPUT_TEXT)
        self.assertIs(classify(frame('response.reasoning_text.delta',value),expected_model='local-fixture'),
                      DeclaredEvent.UNKNOWN)

    def test_declared_tool_arguments_are_distinct_from_reasoning(self):
        for suffix,field in (('delta','delta'),('done','arguments')):
            name=f'response.function_call_arguments.{suffix}'
            value={'type':name,'item_id':'call-1','output_index':0,'sequence_number':1,
                   field:'{"type":"reasoning","text":"user data"}','model':'local-fixture'}
            raw=b'data: '+json.dumps(value,separators=(',',':')).encode()+b'\n\n'
            parser=ResponseFrames(); item,=parser.feed(raw); parser.finish()
            with self.subTest(suffix=suffix):
                self.assertIs(classify(item,expected_model='local-fixture'),DeclaredEvent.TOOL_ARGUMENTS)
                self.assertIs(classify(frame(name,value),expected_model='local-fixture'),DeclaredEvent.TOOL_ARGUMENTS)
                self.assertIs(classify(item),DeclaredEvent.UNKNOWN)
                self.assertIsNone(reasoning_text_span(item,expected_model='local-fixture'))
                self.assertIs(classify(frame(name,{**value,'content_index':0}),expected_model='local-fixture'),
                              DeclaredEvent.UNKNOWN)
                self.assertIs(classify(frame(name,{**value,'output_index':True}),expected_model='local-fixture'),
                              DeclaredEvent.UNKNOWN)
                self.assertIs(classify(frame(name,{**value,field:None}),expected_model='local-fixture'),
                              DeclaredEvent.UNKNOWN)
                without_sequence={key:item for key,item in value.items() if key!='sequence_number'}
                self.assertIs(classify(frame(name,without_sequence),expected_model='local-fixture'),
                              DeclaredEvent.TOOL_ARGUMENTS)
                for changed in ({**without_sequence,'sequence_number':None},
                                {**without_sequence,'sequence_number':True},
                                {**without_sequence,'hidden':'private'},
                                {**without_sequence,'model':'other'}):
                    self.assertIs(classify(frame(name,changed),expected_model='local-fixture'),DeclaredEvent.UNKNOWN)

    def test_declared_function_call_items_are_distinct_from_reasoning(self):
        item={'type':'function_call','id':'item-1','call_id':'call-1','name':'exec_command',
              'arguments':'{"type":"reasoning","text":"user data"}','status':'completed'}
        for suffix in ('added','done'):
            name=f'response.output_item.{suffix}'
            value={'type':name,'item':item,'output_index':0,'sequence_number':2,'model':'local-fixture'}
            with self.subTest(suffix=suffix):
                observed=frame(name,value)
                self.assertIs(classify(observed,expected_model='local-fixture'),DeclaredEvent.TOOL_ITEM)
                parser=ResponseFrames(); data_only,=parser.feed(b'data: '+json.dumps(value).encode()+b'\n\n'); parser.finish()
                self.assertIs(classify(data_only,expected_model='local-fixture'),DeclaredEvent.TOOL_ITEM)
                self.assertIsNone(reasoning_text_span(observed,expected_model='local-fixture'))
                self.assertIs(classify(observed),DeclaredEvent.UNKNOWN)
                self.assertIs(classify(frame(name,{**value,'output_index':True}),expected_model='local-fixture'),
                              DeclaredEvent.UNKNOWN)
                for changed in ({**item,'type':'reasoning'},{**item,'extra':'hidden'},
                                {**item,'arguments':None},{**item,'status':'unknown'}):
                    self.assertIs(classify(frame(name,{**value,'item':changed}),expected_model='local-fixture'),
                                  DeclaredEvent.UNKNOWN)

    def test_only_added_items_may_omit_a_sequence_number(self):
        item={'type':'function_call','id':'item-1','call_id':'call-1','name':'exec_command',
              'arguments':'{"cmd":"echo fixture"}','status':'in_progress'}
        value={'type':'response.output_item.added','item':item,'output_index':0,'model':'local-fixture'}
        self.assertIs(classify(frame(value['type'],value),expected_model='local-fixture'),DeclaredEvent.TOOL_ITEM)
        for changed in ({**value,'sequence_number':None},{**value,'sequence_number':True},
                        {**value,'sequence_number':-1},{**value,'hidden':'private'},
                        {**value,'item':{**item,'type':'reasoning'}},
                        {**value,'type':'response.output_item.done'}):
            with self.subTest(changed=changed):
                self.assertIs(classify(frame(changed['type'],changed),expected_model='local-fixture'),
                              DeclaredEvent.UNKNOWN)

    def test_added_visible_message_without_sequence_still_excludes_reasoning(self):
        part={'type':'output_text','text':'visible fixture','annotations':[],'logprobs':[]}
        item={'type':'message','id':'item-1','role':'assistant','status':'in_progress','content':[part]}
        value={'type':'response.output_item.added','item':item,'output_index':0,'model':'local-fixture'}
        self.assertIs(classify(frame(value['type'],value),expected_model='local-fixture'),DeclaredEvent.OUTPUT_ITEM)
        for changed in ({**item,'role':'user'},{**item,'content':[part,{'type':'reasoning','text':'private'}]},
                        {**item,'extra':'private'}):
            with self.subTest(changed=changed):
                self.assertIs(classify(frame(value['type'],{**value,'item':changed}),expected_model='local-fixture'),
                              DeclaredEvent.UNKNOWN)

    def test_visible_text_may_omit_sequence_without_accepting_extra_or_reasoning(self):
        for suffix,field in (('delta','delta'),('done','text')):
            name='response.output_text.'+suffix
            value={'type':name,'item_id':'item-1','output_index':0,'content_index':0,
                   field:'visible fixture','model':'local-fixture'}
            with self.subTest(name=name):
                self.assertIs(classify(frame(name,value),expected_model='local-fixture'),DeclaredEvent.OUTPUT_TEXT)
                for changed in ({**value,'sequence_number':None},{**value,'sequence_number':True},
                                {**value,'private':'hidden'},{**value,'model':'different'},
                                {**value,'type':'response.reasoning_text.'+suffix}):
                    self.assertIs(classify(frame(changed['type'],changed),expected_model='local-fixture'),
                                  DeclaredEvent.UNKNOWN)

    def test_declared_output_parts_are_not_reasoning_by_substring(self):
        part={'type':'output_text','text':'User supplied {"type":"reasoning"}',
              'annotations':[],'logprobs':[]}
        for suffix in ('added','done'):
            name=f'response.content_part.{suffix}'
            value={'type':name,'part':part,'item_id':'item-1','output_index':0,
                   'content_index':0,'sequence_number':2,'model':'local-fixture'}
            with self.subTest(suffix=suffix):
                observed=frame(name,value)
                self.assertIs(classify(observed,expected_model='local-fixture'),DeclaredEvent.OUTPUT_PART)
                parser=ResponseFrames(); data_only,=parser.feed(b'data: '+json.dumps(value).encode()+b'\n\n'); parser.finish()
                self.assertIs(classify(data_only,expected_model='local-fixture'),DeclaredEvent.OUTPUT_PART)
                self.assertIsNone(reasoning_text_span(observed,expected_model='local-fixture'))
                without_sequence={key:item for key,item in value.items() if key!='sequence_number'}
                self.assertIs(classify(frame(name,without_sequence),expected_model='local-fixture'),
                              DeclaredEvent.OUTPUT_PART)
                for changed in ({**without_sequence,'sequence_number':None},
                                {**without_sequence,'sequence_number':True},
                                {**without_sequence,'hidden':'private'},
                                {**without_sequence,'model':'other'}):
                    self.assertIs(classify(frame(name,changed),expected_model='local-fixture'),DeclaredEvent.UNKNOWN)
                self.assertIs(classify(frame(name,{**value,'content_index':True}),expected_model='local-fixture'),
                              DeclaredEvent.UNKNOWN)
                for changed in ({**part,'type':'reasoning_text'},{**part,'extra':'hidden'},
                                {**part,'annotations':[{'text':'fixture'}]},{**part,'text':None}):
                    self.assertIs(classify(frame(name,{**value,'part':changed}),expected_model='local-fixture'),
                                  DeclaredEvent.UNKNOWN)

    def test_declared_assistant_items_exclude_mixed_or_unknown_content(self):
        part={'type':'output_text','text':'Visible {"type":"reasoning"}', 'annotations':[],'logprobs':[]}
        for suffix,content in (('added',[]),('done',[part])):
            name=f'response.output_item.{suffix}'
            item={'type':'message','id':'item-1','role':'assistant','status':'completed','content':content}
            value={'type':name,'item':item,'output_index':0,'sequence_number':2,'model':'local-fixture'}
            with self.subTest(suffix=suffix):
                observed=frame(name,value)
                self.assertIs(classify(observed,expected_model='local-fixture'),DeclaredEvent.OUTPUT_ITEM)
                for phase in (None,'commentary','final_answer'):
                    phased={**value,'item':{**item,'phase':phase}}
                    self.assertIs(classify(frame(name,phased),expected_model='local-fixture'),DeclaredEvent.OUTPUT_ITEM)
                for phase in ('analysis','private',True,{'text':'private'}):
                    phased={**value,'item':{**item,'phase':phase}}
                    self.assertIs(classify(frame(name,phased),expected_model='local-fixture'),DeclaredEvent.UNKNOWN)
                parser=ResponseFrames(); data_only,=parser.feed(b'data: '+json.dumps(value).encode()+b'\n\n'); parser.finish()
                self.assertIs(classify(data_only,expected_model='local-fixture'),DeclaredEvent.OUTPUT_ITEM)
                self.assertIsNone(reasoning_text_span(observed,expected_model='local-fixture'))
                for changed in ({**item,'role':'user'},{**item,'content':[part,{**part,'type':'reasoning_text'}]},
                                {**item,'content':[part|{'extra':'hidden'}]},{**item,'content':None}):
                    self.assertIs(classify(frame(name,{**value,'item':changed}),expected_model='local-fixture'),
                                  DeclaredEvent.UNKNOWN)

    def test_visible_parts_may_omit_logprobs_but_not_hide_other_content(self):
        part={'type':'output_text','text':'visible fixture','annotations':[]}
        item={'type':'message','id':'item-1','role':'assistant','status':'completed','content':[part]}
        name='response.output_item.done'
        value={'type':name,'item':item,'output_index':0,'sequence_number':2,'model':'local-fixture'}
        self.assertIs(classify(frame(name,value),expected_model='local-fixture'),DeclaredEvent.OUTPUT_ITEM)
        for changed in ({**part,'logprobs':[{'private':'hidden'}]},{**part,'annotations':[{'private':'hidden'}]},
                        {**part,'extra':'hidden'},{**part,'type':'reasoning_text'}):
            with self.subTest(changed=changed):
                self.assertIs(classify(frame(name,{**value,'item':{**item,'content':[changed]}}),
                                       expected_model='local-fixture'),DeclaredEvent.UNKNOWN)

    def test_empty_lifecycle_compares_echoed_tools_and_metadata_to_request(self):
        tools=[{'type':'function','name':'lookup','description':'User data {"type":"reasoning"}',
                'parameters':{'type':'object','properties':{},'additionalProperties':False},'strict':True}]
        metadata={'case':'fixture'}
        request=json.dumps({'model':'local-fixture','input':'fixture','tools':tools,'metadata':metadata}).encode()
        response={'background':False,'created_at':1,'frequency_penalty':0,'id':'resp-1','metadata':metadata,
                  'model':'backend-fixture','object':'response','output':[],'parallel_tool_calls':True,
                  'presence_penalty':0,'reasoning':{'effort':'none','summary':None},'service_tier':'default',
                  'status':'in_progress','store':False,'temperature':1.0,'text':{'format':{'type':'text'}},
                  'tool_choice':'auto','tools':tools,'top_logprobs':0,'top_p':1.0,'truncation':'disabled'}
        for name in ('response.created','response.in_progress'):
            value={'type':name,'response':response,'sequence_number':1,'model':'local-fixture'}
            observed=frame(name,value)
            with self.subTest(name=name):
                self.assertIs(classify(observed,expected_model='local-fixture',expected_backend_model='backend-fixture',expected_request=request),
                              DeclaredEvent.LIFECYCLE)
                parser=ResponseFrames(); data_only,=parser.feed(b'data: '+json.dumps(value).encode()+b'\n\n'); parser.finish()
                self.assertIs(classify(data_only,expected_model='local-fixture',expected_backend_model='backend-fixture',expected_request=request),
                              DeclaredEvent.LIFECYCLE)
                self.assertIs(classify(observed,expected_model='local-fixture'),DeclaredEvent.UNKNOWN)
                self.assertIs(classify(observed,expected_model='local-fixture',expected_request=request),DeclaredEvent.UNKNOWN)
                self.assertIs(classify(observed,expected_model='other',expected_backend_model='backend-fixture',expected_request=request),DeclaredEvent.UNKNOWN)
                self.assertIs(classify(observed,expected_model='local-fixture',expected_backend_model='other',expected_request=request),DeclaredEvent.UNKNOWN)
                self.assertIs(classify(frame(name,{key:item for key,item in value.items() if key!='model'}),
                    expected_model='local-fixture',expected_backend_model='backend-fixture',expected_request=request),
                              DeclaredEvent.UNKNOWN)
                wrong_request=json.dumps({'model':'other','tools':tools,'metadata':metadata}).encode()
                self.assertIs(classify(observed,expected_model='local-fixture',expected_backend_model='backend-fixture',
                    expected_request=wrong_request),DeclaredEvent.UNKNOWN)
                self.assertIs(classify(observed,expected_model='local-fixture',
                    expected_backend_model='backend-fixture',expected_request=b'{"tools":[],"tools":[]}'),DeclaredEvent.UNKNOWN)
                changed_tools=[{**tools[0],'strict':1}]
                changes=({'tools':changed_tools},{'metadata':{'case':'other'}},
                         {'reasoning':{'effort':'none','summary':'hidden'}},
                         {'output':[{'type':'reasoning'}]},{'unexpected':'hidden'},
                         {'temperature':float('inf')},{'created_at':True},
                         {'id':'resp_'+'A'*392})
                for change in changes:
                    changed={**response,**change}
                    if change.get('temperature')==float('inf'):
                        # JSON's non-finite spelling must also fail closed.
                        raw=b'data: '+json.dumps({**value,'response':changed}).encode()+b'\n\n'
                        parser=ResponseFrames(); item,=parser.feed(raw); parser.finish()
                    else: item=frame(name,{**value,'response':changed})
                    self.assertIs(classify(item,expected_model='local-fixture',expected_backend_model='backend-fixture',expected_request=request),
                                  DeclaredEvent.UNKNOWN)

    def test_unknown_fields_comments_and_summaries_remain_unknown(self):
        name='response.output_text.delta'; value=self.event(name)
        cases=[frame(name,{**value,'extra':'fixture'}),frame(name,value,comments=b': comment\n'),
               frame(name,value,extra=b'id: 2\n'),frame('response.reasoning_summary_text.delta',value),
               frame(name,{**value,'logprobs':[{'token':'fixture'}]})]
        for item in cases:
            with self.subTest(item=repr(item)): self.assertIs(classify(item),DeclaredEvent.UNKNOWN)

    def test_event_type_mismatch_duplicate_keys_and_bad_values_are_unknown(self):
        name='response.output_text.delta'; value=self.event(name)
        cases=[frame(name,{**value,'type':'response.reasoning_text.delta'}),
               frame(name,{**value,'output_index':True}),frame(name,{**value,'item_id':''}),
               frame(name,{**value,'delta':None}),frame(name,{**value,'sequence_number':-1})]
        duplicate=(b'event: response.output_text.delta\ndata: '
                   b'{"type":"response.output_text.delta","type":"response.reasoning_text.delta"}\n\n')
        parser=ResponseFrames(); item,=parser.feed(duplicate); cases.append(item)
        for item in cases: self.assertIs(classify(item),DeclaredEvent.UNKNOWN)

    def test_detached_fields_and_multiple_frames_cannot_describe_other_bytes(self):
        name='response.output_text.delta'; safe=frame(name,self.event(name))
        hidden_name='response.reasoning_text.delta'; hidden=frame(hidden_name,self.event(hidden_name))
        forged=ResponseFrame(hidden.raw,safe.fields,safe.comments)
        concatenated=ResponseFrame(safe.raw+hidden.raw,safe.fields,safe.comments)
        for value in (forged,concatenated,None,b'not a frame'):
            self.assertIs(classify(value),DeclaredEvent.UNKNOWN)

    def test_multiline_data_and_empty_logprobs(self):
        raw=(b'event: response.output_text.delta\ndata: {"type":"response.output_text.delta",\n'
             b'data: "item_id":"x","output_index":0,"content_index":0,\n'
             b'data: "sequence_number":1,"delta":"visible","logprobs":[]}\n\n')
        parser=ResponseFrames(); result,=parser.feed(raw); parser.finish()
        self.assertIs(classify(result),DeclaredEvent.OUTPUT_TEXT)


if __name__=='__main__': unittest.main()
