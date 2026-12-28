"""Exercise real gh review requests and failure reporting against a loopback bridge."""

import base64
import json
from pathlib import Path
import shutil
import unittest

from maple.gh_api import GhApiRunner, GhPrReviewSpec
from maple.gh_pr_queries import PULL_REQUEST_BY_NUMBER, PULL_REQUEST_REVIEW_ADD
from maple.github_relay import GitHubRelayUncertain


@unittest.skipUnless(shutil.which('gh') and Path('/usr/bin/openssl').exists(), 'gh and openssl required')
class GhPrReviewRunnerTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.calls=[]; self.lookup={'data':{'repository':{'pullRequest':{'id':'PR_fixture','number':7}}}}
        self.review={'data':{'addPullRequestReview':{'clientMutationId':None}}}; self.uncertain=False
        self.runner=object.__new__(GhApiRunner)
        self.runner.binary=Path(shutil.which('gh'))
        self.runner.relay=self
        self.spec=GhPrReviewSpec('owner','workspace','command-1',7,'COMMENT','Fixture review')

    async def request(self,**values):
        self.calls.append(values)
        query=json.loads(values['body'])['query']
        if query==PULL_REQUEST_REVIEW_ADD and self.uncertain:
            raise GitHubRelayUncertain(values['request_id'])
        value=self.lookup if query==PULL_REQUEST_BY_NUMBER else self.review
        return {'decision':True,'response':{'status':200,'headers':[['Content-Type','application/json']],
                'body_base64':base64.b64encode(json.dumps(value).encode()).decode()}}

    async def test_real_cli_sends_bound_lookup_then_review(self):
        result=await self.runner.run(self.spec)
        self.assertEqual(result['exit_code'],0)
        self.assertTrue(result['request_submitted']); self.assertTrue(result['outcome_observed'])
        self.assertFalse(result['unconfirmed']); self.assertEqual(len(self.calls),2)
        lookup,review=self.calls
        self.assertEqual(lookup['request_id'],self.spec.request_ids()[0])
        self.assertEqual(review['provenance'],{'pr_lookup':lookup['request_id']})
        self.assertEqual(lookup['command_binding'],self.spec.binding())
        self.assertEqual(review['command_binding'],self.spec.binding())
        self.assertEqual(json.loads(review['body'])['variables']['input'],
                         {'pullRequestId':'PR_fixture','event':'COMMENT','body':'Fixture review'})

    async def test_invalid_lookup_cannot_send_a_review(self):
        self.lookup={'data':{'repository':{'pullRequest':{'id':'PR_fixture','number':8}}}}
        result=await self.runner.run(self.spec)
        self.assertNotEqual(result['exit_code'],0)
        self.assertEqual(len(self.calls),1)

    async def test_unconfirmed_or_malformed_review_is_not_reported_as_success(self):
        self.review={'data':{}}
        result=await self.runner.run(self.spec)
        self.assertNotEqual(result['exit_code'],0); self.assertTrue(result['unconfirmed'])
        self.assertFalse(result['outcome_observed'])
        self.calls=[]; self.uncertain=True
        result=await self.runner.run(self.spec)
        self.assertNotEqual(result['exit_code'],0); self.assertTrue(result['unconfirmed'])
        self.assertFalse(result['outcome_observed'])


if __name__=='__main__': unittest.main()
