"""Ensure deployment-selected workspace submodules without replacing local work."""

import argparse
import asyncio
import json
from pathlib import Path

from scripts.submodule_init import _git, _module, initialize


async def ensure(root, mappings, socket, inkbox_uid):
    """Return paths whose committed checkout could not be confirmed."""
    root = Path(root).resolve(strict=True)
    unavailable = []
    for path, repository in mappings.items():
        try:
            try:
                _, _, revision = _module(root, path, refresh=True)
            except (OSError, ValueError):
                # initialize validates that both the checkout and Git state
                # are empty before it requests an authorized InkBox bundle.
                await initialize(root, path, socket, inkbox_uid, local_repository=repository)
            else:
                head = _git(root / path, 'rev-parse', '--verify', 'HEAD^{commit}').stdout.decode('ascii').strip()
                if head != revision:
                    raise ValueError('Existing submodule differs from the workspace pin')
        except Exception:
            unavailable.append(path)
    return unavailable


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', required=True)
    parser.add_argument('--socket', required=True)
    parser.add_argument('--inkbox-uid', required=True, type=int)
    parser.add_argument('--mappings', required=True)
    args = parser.parse_args()
    mappings = json.loads(args.mappings)
    if (not isinstance(mappings, dict) or not mappings
            or any(not isinstance(path, str) or not isinstance(repository, str)
                   for path, repository in mappings.items())):
        raise ValueError('Submodule mappings are required')
    unavailable = asyncio.run(ensure(args.root, mappings, args.socket, args.inkbox_uid))
    print(json.dumps({'unavailable': unavailable}, ensure_ascii=True, separators=(',', ':')))


if __name__ == '__main__':
    main()
