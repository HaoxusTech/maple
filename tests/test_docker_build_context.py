"""Exercise Docker's actual build-context filtering with non-secret fixtures."""

import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import unittest
import uuid


@unittest.skipUnless(os.environ.get('MAPLE_TEST_DOCKER_CONTEXT') == '1',
                     'Set MAPLE_TEST_DOCKER_CONTEXT=1 to exercise the local Docker daemon')
class DockerBuildContextTest(unittest.TestCase):
    def test_context_includes_product_files_but_excludes_local_secrets_and_databases(self):
        repo = Path(__file__).resolve().parents[1]
        included = (
            'maple/agent.py', 'maple/terminal_web/index.html', 'maple/terminal_web/xterm.js',
            'maple/terminal_web/LICENSE.xterm', 'config/codex.lock.json',
            'config/terminal-viewer.lock.json', 'config/slack-receipts-postgres.sql',
            'config/checkbox-history-key.sql', 'config/checkbox-history-not-applied-key.sql',
            'config/checkbox-history-indexes.sql',
            'config/postgres-qualification.txt', 'config/web-http2-qualification.txt', 'scripts/qualify_codex_session.py',
            'scripts/maple-gh', 'tests/test_sample.py', 'tests/terminal_web_client.test.js',
            'tests/fixtures/worker-events-legacy-postgres.sql',
            'scripts/qualification_audit.py', 'scripts/qualification_git.py', 'scripts/qualification_slack.py',
        )
        excluded = (
            '.env', 'maple/.env', 'maple/.env.fixture.py', 'maple/state.sqlite3',
            'maple/terminal_web/.env.fixture.js', 'maple/terminal_web/local.js',
            'maple/private.key', 'config/.env.local', 'config/local.json',
            'scripts/.env.fixture.py', 'scripts/local-token.txt', 'tests/.env.fixture.py',
            'tests/fixtures/.env.fixture.sql', 'tests/fixtures/state.db',
            'tests/fixtures/local.json', 'tests/fixtures/northstar_story.json',
            'docs/human/private.md', 'docs/human/.env.local', 'docs/agent/local.md',
        )
        image = 'maple-context-fixture:' + uuid.uuid4().hex
        with tempfile.TemporaryDirectory(prefix='maple-context-') as directory:
            root = Path(directory)
            shutil.copyfile(repo / '.dockerignore', root / '.dockerignore')
            for name in (*included, *excluded):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('fixture, not a credential\n', encoding='utf-8')
            base = (repo / 'Dockerfile').read_text(encoding='utf-8').splitlines()[0].split(' AS ', 1)[0]
            checks = ([f'test -f {shlex.quote("/context/" + name)}' for name in included]
                      + [f'test ! -e {shlex.quote("/context/" + name)}' for name in excluded])
            (root / 'Dockerfile').write_text(base + '\nCOPY . /context/\nRUN ' + ' && '.join(checks) + '\n',
                                             encoding='utf-8')
            try:
                result = subprocess.run(['docker', 'build', '--network=none', '--tag', image, str(root)],
                                        capture_output=True, text=True, timeout=180)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            finally:
                subprocess.run(['docker', 'image', 'rm', image], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, check=False)
