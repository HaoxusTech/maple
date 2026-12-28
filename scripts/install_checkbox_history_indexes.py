"""Install the audit-history indexes online as the trusted table owner."""

import argparse
import asyncio
import sys

from maple.checkbox_history_indexes import HistoryIndexSetupError, install


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--owner-secret-file', required=True)
    parser.add_argument('--allow-loopback-fixture', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        created = asyncio.run(install(args.owner_secret_file,
            allow_insecure_loopback_fixture=args.allow_loopback_fixture))
    except HistoryIndexSetupError as error:
        print(str(error), file=sys.stderr)
        return 1
    except Exception as error:
        # Database exceptions can contain connection strings or private data.
        print('History-index setup did not complete (' + type(error).__name__ + '). '
              'Inspect any interrupted concurrent build before retrying.', file=sys.stderr)
        return 1
    print('History indexes verified; created ' + str(len(created)) + '.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
