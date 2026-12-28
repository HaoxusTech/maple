"""Bootstrap fresh PostgreSQL databases and private service URI files."""

import argparse
import asyncio
import sys

from maple.postgres_bootstrap import bootstrap


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--admin-secret-file', required=True)
    parser.add_argument('--name', required=True, help='New lowercase deployment identifier')
    parser.add_argument('--output-directory', required=True, help='New private directory outside Git')
    parser.add_argument('--allow-loopback-fixture', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        asyncio.run(bootstrap(args.admin_secret_file, name=args.name, output_directory=args.output_directory,
                              allow_insecure_loopback_fixture=args.allow_loopback_fixture))
    except Exception as error:
        # Database errors can contain connection strings or SQL with passwords.
        print('PostgreSQL bootstrap did not complete (' + type(error).__name__ + '). '
              'Preserve and reconcile any created resources and secret files before retrying.', file=sys.stderr)
        return 1
    print('PostgreSQL databases, restricted roles and private service URI files created.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
