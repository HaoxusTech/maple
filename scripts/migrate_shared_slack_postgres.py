"""Migrate a stopped single-user Slack deployment to shared PostgreSQL state."""

import argparse
import asyncio
import sys

from maple.postgres_config import postgres_dsn
from maple.shared_slack_migration import migrate
from maple.trusted_secret import read_secret


async def run(args):
    import asyncpg
    dsn = postgres_dsn(read_secret(args.database_secret_file),
                       allow_insecure_loopback_fixture=args.allow_loopback_fixture)
    db = await asyncpg.connect(dsn, timeout=10, command_timeout=60,
                               server_settings={'application_name':'maple-shared-slack-migration',
                                                'synchronous_commit':'on'})
    try:
        return await migrate(db, principal=args.principal, team_id=args.team_id, bot_id=args.bot_id,
            user_id=args.user_id, thread_id=args.thread_id, runtime_role=args.runtime_role,
            github_owner=args.github_owner, github_repository=args.github_repository,
            github_origin=args.github_origin, evidence=args.evidence,
            legacy_audit_session=args.legacy_audit_session, legacy_audit_evidence=args.legacy_audit_evidence)
    finally:
        await db.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('database-secret-file', 'principal', 'team-id', 'bot-id', 'user-id', 'thread-id',
                 'runtime-role', 'github-owner', 'github-repository', 'evidence'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--github-origin', default='https://api.github.com')
    parser.add_argument('--legacy-audit-session')
    parser.add_argument('--legacy-audit-evidence')
    parser.add_argument('--allow-loopback-fixture', action='store_true', help=argparse.SUPPRESS)
    try:
        sequence = asyncio.run(run(parser.parse_args()))
        print('Shared Slack state migrated; delivery remains paused; audit outbox sequence:', sequence)
    except Exception as error:
        detail = str(error) if isinstance(error, (ValueError, BlockingIOError)) else ''
        print('Shared Slack migration failed:', type(error).__name__, detail, file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
