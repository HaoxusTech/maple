"""Check a public source checkout or prepare a new local Sandbox image and workspace."""

import argparse
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]


class SetupError(Exception):
    """An actionable, safe-to-print setup failure."""


def _output(command, hint):
    try:
        return subprocess.check_output(command, cwd=ROOT, stderr=subprocess.DEVNULL,
                                       text=True, timeout=60).strip()
    except (OSError, subprocess.SubprocessError, UnicodeError):
        raise SetupError(hint) from None


def check():
    if platform.system() != 'Linux' or platform.machine() != 'x86_64':
        raise SetupError('Use Linux x86-64 with local Docker Engine.')
    hint = 'Install Git and run from a full Maple clone with a committed HEAD.'
    if _output(['git', 'rev-parse', '--is-shallow-repository'], hint) != 'false':
        raise SetupError('A shallow checkout cannot supply the source bundle. Run git fetch --unshallow.')
    head = _output(['git', 'rev-parse', '--verify', 'HEAD^{commit}'], hint)
    for name in ('Dockerfile', 'templates/deployment-workspace/AGENTS.md',
                 'docs/agent/SCHEDULED_ALERTS.md', 'scripts/first_install.py'):
        _output(['git', 'cat-file', '-e', f'{head}:{name}'],
                f'The selected revision lacks {name}. Use a complete release checkout.')
    if _output(['git', 'status', '--porcelain', '--untracked-files=no', '--ignore-submodules=all'], hint):
        raise SetupError('Tracked files differ from HEAD. Use a clean checkout without discarding local work.')
    if (os.getenv('DOCKER_CONTEXT') or os.getenv('DOCKER_HOST')
            or _output(['docker', 'context', 'show'], 'Install Docker Engine and its CLI.') != 'default'):
        raise SetupError('Use the default local Docker context without DOCKER_HOST or DOCKER_CONTEXT.')
    if _output(['docker', 'info', '--format', '{{.OSType}}/{{.Architecture}}'],
               'Start local Docker Engine and verify this account can run docker info.') != 'linux/x86_64':
        raise SetupError('Select a local Linux x86-64 Docker Engine.')
    return head


def seed_workspace(workspace, template):
    """Run inside the isolated image. Never initialize over an existing workspace."""
    if any(workspace.iterdir()):
        raise SetupError('Workspace must be empty.')
    repository = workspace / 'deployment.git'
    with tempfile.TemporaryDirectory() as temp:
        seed = Path(temp) / 'seed'
        shutil.copytree(template, seed)
        # Deployment source is read-only. Only the temporary copy gets Git metadata.
        seed.chmod(0o700)
        subprocess.run(['git', 'init', '--initial-branch=main', seed], check=True)
        subprocess.run(['git', '-C', seed, 'add', '--all'], check=True)
        subprocess.run(['git', '-C', seed, '-c', 'user.name=Maple', '-c', 'user.email=maple@localhost',
                        'commit', '-m', 'Initialize deployment workspace'], check=True)
        subprocess.run(['git', 'clone', '--bare', '--no-local', seed, repository], check=True)
        subprocess.run(['git', '-C', repository, 'remote', 'remove', 'origin'], check=True)


def prepare(namespace, head):
    from scripts.build_deployment import build

    if not re.fullmatch(r'[a-z][a-z0-9-]{0,30}', namespace):
        raise SetupError('Use a new namespace of 1–31 lowercase letters, digits or hyphens, starting with a letter.')
    volume = namespace + '-workspace'
    volumes = _output(['docker', 'volume', 'ls', '--format', '{{.Name}}'], 'Check Docker volume access.')
    if volume in volumes.splitlines():
        raise SetupError('Workspace already exists. Restart using the existing deployment or choose a new namespace.')
    attempt = secrets.token_hex(12)
    tag = f'maple-{namespace}:{attempt}'
    try:
        sandbox = build(tag)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SetupError('Image build failed. Check Docker build output, connectivity and available disk space.') from None
    metadata = _output(['docker', 'image', 'inspect', '--format',
                        '{{.Id}} {{index .Config.Labels "org.opencontainers.image.revision"}}', tag],
                       'Could not inspect the deployment image.')
    image, _, revision = metadata.partition(' ')
    if revision != head or not re.fullmatch('sha256:[0-9a-f]{64}', image):
        raise SetupError('Image revision changed. Recheck the checkout before continuing.')
    hint = f'Could not prepare {volume}. Preserve and inspect any existing volume before retrying.'
    _output(['docker', 'volume', 'create', '--label', 'maple.install=' + attempt, volume], hint)
    owner = _output(['docker', 'volume', 'inspect', '--format', '{{index .Labels "maple.install"}}', volume], hint)
    if owner != attempt:
        raise SetupError(hint)
    _output(['docker', 'run', '--rm', '--pull=never', '--network=none', '--read-only',
             '--cap-drop=ALL', '--security-opt=no-new-privileges', '--user=10000:10000',
             '--tmpfs', '/tmp:rw,nosuid,nodev,noexec', '--workdir', '/opt/maple-source',
             '--mount', f'type=volume,source={volume},target=/workspace',
             image, 'python3', '-B', '-c',
             'from scripts.first_install import ROOT, Path, seed_workspace; '
             'seed_workspace(Path("/workspace"), ROOT / "templates/deployment-workspace")'], hint)
    print('Sandbox image and workspace prepared. Save these arguments for first start and restart.')
    print(f'--namespace {namespace} --sandbox-image {sandbox} --workspace-volume {volume}')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('check', help='Check build prerequisites without provisioning services.')
    create = commands.add_parser('prepare', help='Build the committed revision and seed a new workspace.')
    create.add_argument('namespace')
    args = parser.parse_args(argv)
    try:
        head = check()
        if args.command == 'prepare':
            prepare(args.namespace, head)
        else:
            print(f'Source and Docker checks passed for {head}.')
        print('See docs/agent/FIRST_INSTALL.md for service prerequisites. No Slack connection was started.')
        return 0
    except SetupError as error:
        print(f'First install: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
