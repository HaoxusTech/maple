"""Validate the bounded native gh API command and output handling."""

import asyncio
import os
import sys
import unittest

from maple.gh_api import GhApiRunner, GhApiSpec, GhPrReviewSpec, GhPrCreateSpec, _MAX_OUTPUT, _communicate


class GhApiSpecTest(unittest.TestCase):
    def parse(self,argv,stdin=b''):
        return GhApiSpec.parse(argv,stdin,owner='owner',repository='workspace',request_id='fixture-1')

    def test_issue_creation_uses_the_existing_repository_api_route(self):
        parse=lambda argv,stdin=b'': GhApiSpec.parse_issue_create(
            argv,stdin,owner='owner',repository='workspace',request_id='fixture-1')
        spec=parse(['issue','create','--repo','owner/workspace','--title','Fixture','--body','Details'])
        self.assertEqual((spec.method,spec.path,spec.request_id),('POST','issues','fixture-1'))
        self.assertEqual(spec.fields,(('title','Fixture'),('body','Details')))
        self.assertIn('owner/workspace/issues/[1-9][0-9]*$',spec.jq)
        self.assertEqual(spec.command('/opt/gh')[-1],'repos/owner/workspace/issues')
        self.assertEqual(parse(['issue','create','--title=Fixture','--body=']).fields,
                         (('title','Fixture'),('body','')))
        self.assertEqual(parse(['issue','create','-R','owner/workspace','-t','T','-b','B']).fields,
                         (('title','T'),('body','B')))

    def test_issue_creation_refuses_ambiguous_or_other_repository_commands(self):
        cases=[['issue','create','--title','T'],
               ['issue','create','--title',' ','--body','B'],
               ['issue','create','--title','T','--body','B','--repo','other/workspace'],
               ['issue','create','--title','T','--body','B','--label','urgent'],
               ['issue','create','--title','T','-t','T2','--body','B'],
               ['issue','create','--title','T','--body-file','/etc/passwd'],
               ['issue','create','--title','T','--body','x'*65537]]
        for argv in cases:
            with self.subTest(argv=argv[:6]),self.assertRaises(ValueError):
                GhApiSpec.parse_issue_create(argv,b'',owner='owner',repository='workspace',request_id='fixture-1')
        with self.assertRaises(ValueError):
            GhApiSpec.parse_issue_create(['issue','create','--title','T','--body','B'],b'extra',
                                         owner='owner',repository='workspace',request_id='fixture-1')

    def test_pr_creation_and_review_use_a_bound_repository(self):
        create=self.parse(['api','repos/owner/workspace/pulls','-f','title=Fixture',
                           '-f','head=feature','-f','base=main'])
        self.assertEqual((create.method,create.path),('POST','pulls'))
        self.assertEqual(create.fields,(('title','Fixture'),('head','feature'),('base','main')))
        self.assertEqual(create.command('/opt/gh')[-1],'repos/owner/workspace/pulls')
        review=self.parse(['api','--method=POST','--input=-','repos/owner/workspace/pulls/7/reviews'],
                          b'{"event":"APPROVE"}')
        self.assertEqual((review.method,review.path,review.input_bytes),
                         ('POST','pulls/7/reviews',b'{"event":"APPROVE"}'))

    def test_repository_metadata_read_with_local_jq(self):
        spec=self.parse(['api','repos/owner/workspace','--jq','{branch:.default_branch,private:.private}'])
        self.assertEqual(spec.method,'GET')
        self.assertEqual(spec.command('/opt/gh'),['/opt/gh','api','--method','GET','--jq',
            '{branch:.default_branch,private:.private}','repos/owner/workspace'])
        self.assertEqual(self.parse(['api','repos/owner/workspace/branches/main','-q','.name']).jq,'.name')

    def test_root_and_jq_do_not_enable_cross_repository_or_mutations(self):
        for argv in (['api','repos/other/workspace','--jq','.'],
                     ['api','repos/owner/workspace','--method','DELETE'],
                     ['api','repos/owner/workspace','--method','POST','--input','-'],
                     ['api','repos/owner/workspace','--jq',''],
                     ['api','repos/owner/workspace','--jq','x'*4097],
                     ['api','repos/owner/workspace','--jq','.','-q','.']):
            with self.subTest(argv=argv[:4]),self.assertRaises(ValueError): self.parse(argv)

    def test_refuses_unbounded_or_unsupported_cli_features(self):
        cases=[(['api','repos/other/workspace/pulls'],b''),
               (['api','repos/owner/workspace/pulls/../issues'],b''),
               (['api','repos/owner/workspace/pulls','--hostname','example.org'],b''),
               (['api','repos/owner/workspace/pulls','-F','title=@file'],b''),
               (['api','repos/owner/workspace/pulls','--input','/etc/passwd'],b''),
               (['api','repos/owner/workspace/pulls','-f','title=a','-f','title=b'],b''),
               (['api','repos/owner/workspace/pulls','-X','GET','-f','title=a'],b''),
               (['api','repos/owner/workspace/pulls?state=open','-f','title=a'],b''),
               (['api','repos/owner/workspace/pulls','--input','-','-f','title=a'],b'{}'),
               (['api','repos/owner/workspace/pulls'],b'unexpected input')]
        for argv,stdin in cases:
            with self.subTest(argv=argv),self.assertRaises(ValueError): self.parse(argv,stdin)

    def test_direct_construction_cannot_bypass_request_constraints(self):
        with self.assertRaises(ValueError):
            GhApiSpec('owner','workspace','GET','pulls','id',b'',False,(('title','x'),))
        with self.assertRaises(ValueError):
            GhApiSpec('owner','workspace','POST','pulls','id',b'payload',False,())
        with self.assertRaises(ValueError):
            GhApiSpec('owner','workspace','POST','pulls/../issues','id',b'',False,())

    def test_executor_requires_a_distinct_relay_uid(self):
        for uid in (None,-1,os.getuid(),True):
            with self.subTest(uid=uid),self.assertRaisesRegex(ValueError,'relay UID'):
                GhApiRunner(binary='/missing',binary_sha256='0'*64,relay_socket='/tmp/relay.sock',relay_uid=uid)


class GhPrReviewSpecTest(unittest.TestCase):
    def parse(self,argv,stdin=b''):
        return GhPrReviewSpec.parse(argv,stdin,owner='owner',repository='workspace',request_id='fixture-1')

    def test_noninteractive_review_is_bound_to_repository_and_command(self):
        spec=self.parse(['pr','review','7','--repo','owner/workspace','--comment','--body','Reviewed'])
        self.assertEqual((spec.number,spec.event,spec.body),(7,'COMMENT','Reviewed'))
        self.assertEqual(spec.command('/opt/gh','127.0.0.1:1234'),
            ['/opt/gh','pr','review','7','--repo','127.0.0.1:1234/owner/workspace','--comment','--body','Reviewed'])
        changed=self.parse(['pr','review','7','--comment','--body','Different'])
        self.assertEqual(spec.request_ids(),changed.request_ids())
        self.assertNotEqual(spec.binding(),changed.binding())
        self.assertEqual(self.parse(['pr','review','7','--approve']).event,'APPROVE')
        self.assertEqual(self.parse(['pr','review','7','--repo=owner/workspace','--comment','--body=Reviewed']).body,
                         'Reviewed')

    def test_interactive_cross_repository_or_unsafe_options_are_refused(self):
        cases=[['pr','review','7'],['pr','review','0','--approve'],
               ['pr','review','7','--comment'],['pr','review','7','--approve','--comment','--body','text'],
               ['pr','review','7','--repo','other/workspace','--approve'],
               ['pr','review','7','--body-file','/etc/passwd','--approve'],
               ['pr','review','https://example.org/pr/7','--approve'],
               ['pr','review','7','--approve','--body','x'*65537],
               ['pr','review','7','--approve','--body','a\x00b']]
        for argv in cases:
            with self.subTest(argv=argv[:6]),self.assertRaises(ValueError): self.parse(argv)
        with self.assertRaises(ValueError): self.parse(['pr','review','7','--approve'],b'unexpected')


class GhPrCreateSpecTest(unittest.TestCase):
    def parse(self,argv,stdin=b''):
        return GhPrCreateSpec.parse(argv,stdin,owner='owner',repository='workspace',request_id='fixture-1',
                                    publication_id='a'*32)

    def test_creation_requires_explicit_existing_branch_and_preserves_binding(self):
        spec=self.parse(['pr','create','--repo','owner/workspace','--head','feature','--base','main',
                         '--title','Fixture','--body','Details'])
        self.assertEqual((spec.head,spec.base,spec.title,spec.body),('feature','main','Fixture','Details'))
        self.assertIn('127.0.0.1:1234/owner/workspace',spec.command('/opt/gh','127.0.0.1:1234'))
        changed=self.parse(['pr','create','--head=feature','--base=main','--title=Different','--body=Details'])
        self.assertEqual(spec.request_ids(),changed.request_ids())
        self.assertNotEqual(spec.binding(),changed.binding())
        self.assertTrue(self.parse(['pr','create','--head=feature','--base=main','--title=Fixture',
                                    '--body=Details','--draft']).draft)

    def test_interactive_cross_repository_or_unsafe_options_are_refused(self):
        base=['pr','create','--head','feature','--base','main','--title','Fixture','--body','Details']
        cases=[base+['--repo','other/workspace'],base+['--web'],base+['--body-file','/etc/passwd'],
               ['pr','create','--head','other:feature','--base','main','--title','Fixture','--body','Details'],
               ['pr','create','--head','main','--base','main','--title','Fixture','--body','Details'],
               ['pr','create','--head','feature','--base','main','--title','Fixture']]
        for argv in cases:
            with self.subTest(argv=argv), self.assertRaises(ValueError): self.parse(argv)
        with self.assertRaises(ValueError): self.parse(base,b'unexpected')
        for publication_id in (None,'wrong','A'*32):
            with self.subTest(publication_id=publication_id), self.assertRaises(ValueError):
                GhPrCreateSpec.parse(base,b'',owner='owner',repository='workspace',request_id='fixture-1',
                                     publication_id=publication_id)
        other=GhPrCreateSpec.parse(base,b'',owner='owner',repository='workspace',request_id='fixture-1',
                                   publication_id='b'*32)
        self.assertNotEqual(self.parse(base).binding(),other.binding())


class GhOutputTest(unittest.IsolatedAsyncioTestCase):
    async def test_output_is_bounded_while_reading(self):
        process=await asyncio.create_subprocess_exec(sys.executable,'-c',
            f'import sys; sys.stdout.buffer.write(b"x"*{_MAX_OUTPUT+1})',
            stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        with self.assertRaisesRegex(ValueError,'exceeds limit'):
            await asyncio.wait_for(_communicate(process,b''),10)
        self.assertIsNotNone(process.returncode)

    async def test_overflow_stops_a_writer_with_unread_output(self):
        process=await asyncio.create_subprocess_exec(sys.executable,'-c',
            f'import sys,time; sys.stdout.buffer.write(b"x"*{_MAX_OUTPUT*8}); sys.stdout.flush(); time.sleep(60)',
            stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        try:
            with self.assertRaisesRegex(ValueError,'exceeds limit'):
                await asyncio.wait_for(_communicate(process,b''),10)
            self.assertIsNotNone(process.returncode)
        finally:
            if process.returncode is None: process.kill(); await process.wait()


if __name__=='__main__': unittest.main()
