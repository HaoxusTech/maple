"""Check event-evidence permissions in a disposable PostgreSQL database."""
import os
import unittest
from urllib.parse import urlsplit
import uuid

from scripts.market_demo_evidence import require_event_read_only


@unittest.skipUnless(os.environ.get('MAPLE_TEST_PG_ADMIN'),'Set the disposable loopback PostgreSQL fixture URI')
class MarketEvidencePostgresTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import asyncpg
        uri=os.environ['MAPLE_TEST_PG_ADMIN']; parsed=urlsplit(uri)
        if (parsed.scheme not in ('postgres','postgresql') or parsed.hostname!='127.0.0.1'
                or parsed.username!='postgres' or parsed.path!='/maple_audit_fixture'
                or parsed.query!='sslmode=disable' or parsed.port is None):
            raise ValueError('A dedicated loopback fixture administrator is required')
        suffix=uuid.uuid4().hex; self.database='maple_market_fixture_'+suffix; self.role='maple_market_reader_'+suffix
        self.admin=await asyncpg.connect(uri); self.owner=self.reader=None
        self.database_created=self.role_created=False
        self.addAsyncCleanup(self.cleanup_database)
        await self.admin.execute(f'CREATE ROLE "{self.role}" LOGIN PASSWORD \'fixture-password\'')
        self.role_created=True
        await self.admin.execute(f'CREATE DATABASE "{self.database}"'); self.database_created=True
        self.owner=await asyncpg.connect(uri,database=self.database)
        await self.owner.execute('CREATE SCHEMA maple_slack_receipts; CREATE SCHEMA maple_slack_replies; '
            'CREATE TABLE maple_slack_receipts.sandbox_inputs (id bigint); '
            'CREATE TABLE maple_slack_replies.replies (id bigint)')
        await self.owner.execute(f'GRANT USAGE ON SCHEMA maple_slack_receipts,maple_slack_replies TO "{self.role}"; '
            f'GRANT SELECT ON maple_slack_receipts.sandbox_inputs,maple_slack_replies.replies TO "{self.role}"')
        self.reader=await asyncpg.connect(f'postgresql://{self.role}:fixture-password@127.0.0.1:{parsed.port}/'
                                          f'{self.database}?sslmode=disable')

    async def cleanup_database(self):
        if self.reader is not None: await self.reader.close()
        if self.owner is not None: await self.owner.close()
        if self.database_created: await self.admin.execute(f'DROP DATABASE "{self.database}"')
        if self.role_created: await self.admin.execute(f'DROP ROLE "{self.role}"')
        await self.admin.close()

    async def test_only_read_access_is_accepted(self):
        await require_event_read_only(self.reader)
        await self.owner.execute(f'GRANT INSERT ON maple_slack_replies.replies TO "{self.role}"')
        with self.assertRaisesRegex(ValueError,'read-only SELECT'):
            await require_event_read_only(self.reader)
        await self.owner.execute(f'REVOKE INSERT,SELECT ON maple_slack_replies.replies FROM "{self.role}"')
        with self.assertRaisesRegex(ValueError,'read-only SELECT'):
            await require_event_read_only(self.reader)
