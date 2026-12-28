"""Check that the destructive legacy reconstruction is limited to fixture databases."""

import unittest
from unittest.mock import patch

from maple.postgres_bootstrap import names
from scripts.qualify_shared_slack_docker import legacy_handoff_fixture


class SharedSlackFixtureSafetyTest(unittest.IsolatedAsyncioTestCase):
    async def test_rejects_nonfixture_targets_before_connecting(self):
        fixture = names('fixture_0123456789ab')
        production = names('production')
        local = 'postgresql://postgres:fixture@127.0.0.1:5432/maple_audit_fixture?sslmode=disable'
        for uri, layout in ((local,production),
                            (local.replace('127.0.0.1','192.0.2.1'),fixture),
                            (local.replace('postgresql:','mysql:'),fixture),
                            (local.replace(':5432/','/'),fixture)):
            with self.subTest(uri=uri, database=layout['databases']['inkbox']):
                with patch('scripts.qualify_shared_slack_docker.asyncpg.connect') as connect:
                    with self.assertRaisesRegex(ValueError,'disposable fixture database'):
                        await legacy_handoff_fixture(uri,layout,'thread','http://127.0.0.1:1')
                    connect.assert_not_called()
