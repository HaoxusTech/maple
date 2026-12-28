"""Reject unbound GraphQL while allowing the pinned gh PR lookup queries."""

import hashlib
import json
import unittest

from maple.gh_pr_queries import (PULL_REQUEST_BY_NUMBER, PULL_REQUEST_FOR_BRANCH,
                                 PULL_REQUEST_REVIEW_ADD, PULL_REQUEST_CREATE, REPOSITORY_INFO, REPOSITORY_INFO_2103,
                                 validate_lookup, validate_review, validate_create)


def request(query, variables):
    return json.dumps({'query': query, 'variables': variables}).encode()


class PullRequestLookupTest(unittest.TestCase):
    def validate(self, query, variables):
        validate_lookup(request(query, variables), owner='owner', repository='workspace')

    def test_queries_match_captured_gh_protocol_and_valid_inputs(self):
        # Digests were captured from actual gh 2.45.0 and 2.103.3 PR commands against a loopback peer.
        queries = ((REPOSITORY_INFO, 'a5936216b822a72440aa541f2bf79885b7a8808cc37fbbd191e1567962ffebef',
                    {'owner': 'owner', 'name': 'workspace'}),
                   (REPOSITORY_INFO_2103, '9cc1468fc39b340065b749e253c84fdc9b64e9030bdce36e76c24d7122352d44',
                    {'owner': 'owner', 'name': 'workspace'}),
                   (PULL_REQUEST_FOR_BRANCH, 'adc9d0ec385ce2fc0eb20094b15e0895869025e94be048c17233103257eddea3',
                    {'owner': 'owner', 'repo': 'workspace', 'headRefName': 'feature/a', 'states': ['OPEN']}),
                   (PULL_REQUEST_BY_NUMBER, 'cf4962bb3c1fbee78ee0bfcd09c178d0f9c36d3034b3e6e5bf92b1e1f86ad74a',
                    {'owner': 'owner', 'repo': 'workspace', 'pr_number': 7}))
        for query, digest, variables in queries:
            with self.subTest(digest=digest):
                self.assertEqual(hashlib.sha256(query.encode()).hexdigest(), digest)
                self.validate(query, variables)

    def test_mutations_cross_repository_and_ambiguous_input_are_refused(self):
        cases = [
            (REPOSITORY_INFO_2103, {'owner': 'other', 'name': 'workspace'}),
            (REPOSITORY_INFO_2103 + ' query { viewer { id } }', {'owner':'owner','name':'workspace'}),
            (PULL_REQUEST_BY_NUMBER, {'owner': 'other', 'repo': 'workspace', 'pr_number': 7}),
            (PULL_REQUEST_BY_NUMBER, {'owner': 'owner', 'repo': 'other', 'pr_number': 7}),
            (PULL_REQUEST_BY_NUMBER, {'owner': 'owner', 'repo': 'workspace', 'pr_number': True}),
            (PULL_REQUEST_BY_NUMBER, {'owner': 'owner', 'repo': 'workspace', 'pr_number': 0}),
            (PULL_REQUEST_BY_NUMBER + ' mutation { deleteRepository(input: {}) { clientMutationId } }',
             {'owner': 'owner', 'repo': 'workspace', 'pr_number': 7}),
            (PULL_REQUEST_FOR_BRANCH, {'owner': 'owner', 'repo': 'workspace',
                                       'headRefName': 'other:branch', 'states': ['OPEN']}),
            (PULL_REQUEST_FOR_BRANCH, {'owner': 'owner', 'repo': 'workspace',
                                       'headRefName': '../branch', 'states': ['OPEN']}),
            (PULL_REQUEST_FOR_BRANCH, {'owner': 'owner', 'repo': 'workspace',
                                       'headRefName': 'branch', 'states': ['OPEN', 'CLOSED']}),
            (REPOSITORY_INFO, {'owner': 'owner', 'name': 'workspace', 'extra': 1}),
        ]
        for query, variables in cases:
            with self.subTest(variables=variables), self.assertRaises(ValueError):
                self.validate(query, variables)
        duplicate = (b'{"query":"x","query":"y","variables":{}}')
        with self.assertRaises(ValueError):
            validate_lookup(duplicate, owner='owner', repository='workspace')

    def test_only_bounded_known_review_mutations_are_parsed(self):
        self.assertEqual(hashlib.sha256(PULL_REQUEST_REVIEW_ADD.encode()).hexdigest(),
                         'cfb0b0337989c179fe40b8d0e73ef573a8550af51df396f1d90a137346582f2b')
        for event in ('APPROVE','COMMENT','REQUEST_CHANGES'):
            review={'pullRequestId':'PR_fixture','event':event,'body':'fixture review'}
            self.assertEqual(validate_review(request(PULL_REQUEST_REVIEW_ADD,{'input':review})),review)
        invalid=[{'pullRequestId':'PR_fixture','event':'DISMISS'},
                 {'pullRequestId':'PR_fixture','event':'APPROVE','extra':'x'},
                 {'pullRequestId':'PR_fixture','event':'COMMENT','body':'a\x00b'},
                 {'pullRequestId':'PR_fixture','event':'COMMENT','body':'x'*65537},
                 {'pullRequestId':'../wrong','event':'APPROVE'}]
        for review in invalid:
            with self.subTest(review=review), self.assertRaises(ValueError):
                validate_review(request(PULL_REQUEST_REVIEW_ADD,{'input':review}))
        with self.assertRaises(ValueError):
            validate_review(request(PULL_REQUEST_REVIEW_ADD+' mutation { viewer { id } }',
                                    {'input':{'pullRequestId':'PR_fixture','event':'APPROVE'}}))

    def test_only_bounded_known_create_mutations_are_parsed(self):
        self.assertEqual(hashlib.sha256(PULL_REQUEST_CREATE.encode()).hexdigest(),
                         '5f2b97a70bee012f3245871462c8ae7cd840a70e549788d7d10c7e2321108e86')
        value={'repositoryId':'R_fixture','headRefName':'feature/a','baseRefName':'main',
               'title':'Fixture','body':'Details','draft':False,'maintainerCanModify':True}
        self.assertEqual(validate_create(request(PULL_REQUEST_CREATE,{'input':value})),value)
        for field,bad in (('headRefName','other:branch'),('headRefName','../other'),('baseRefName','feature/a'),
                          ('repositoryId','../other'),('title',''),('draft',1),('body','x'*65537)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_create(request(PULL_REQUEST_CREATE,{'input':value|{field:bad}}))
        with self.assertRaises(ValueError):
            validate_create(request(PULL_REQUEST_CREATE,{'input':value|{'clientMutationId':'unbound'}}))


if __name__ == '__main__':
    unittest.main()
