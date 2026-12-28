"""First-party checks for native persona ownership and interrupted changes."""

import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from maple.namespace import claim
from maple.persona_install import NAME, PLUGIN, PersonaInstallError, PersonaInstaller


class PersonaInstallTest(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repo = root / 'repo'; self.repo.mkdir()
        self.state = root / 'state'; self.home = root / 'home'
        for directory in ('.agents/plugins', '.codex-plugin', 'persona'):
            (self.repo / directory).mkdir(parents=True)
        (self.repo / '.agents/plugins/marketplace.json').write_text(json.dumps({
            'name': NAME, 'plugins': [{'name': NAME, 'source': {'source': 'local', 'path': './'}}]}))
        (self.repo / '.codex-plugin/plugin.json').write_text(json.dumps({'name': NAME}))
        (self.repo / 'persona/SOUL.md').write_text('Fixture persona')
        def git(*args):
            return subprocess.run(['/usr/bin/git', '-C', str(self.repo), *args], check=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.decode().strip()
        git('init', '-q'); git('add', '-A')
        git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.org', 'commit', '-qm', 'fixture')
        self.revision = git('rev-parse', 'HEAD')
        self.enterContext(patch('maple.persona_install.verify_version'))
        self.installer = PersonaInstaller('/usr/bin/true', self.state, self.home)
        self.markets = []; self.plugins = []; self.calls = []
        self.installer._run = self.run_native

    def run_native(self, *args):
        self.calls.append(args)
        if args == ('marketplace', 'list'): return {'marketplaces': self.markets.copy()}
        if args == ('list',): return {'installed': self.plugins.copy()}
        if args[:2] == ('marketplace', 'add'):
            self.markets.append({'name': NAME, 'root': args[2]})
            return {'marketplaceName': NAME, 'installedRoot': args[2], 'alreadyAdded': False}
        if args == ('add', PLUGIN):
            cache = self.home / 'plugins/cache' / NAME / NAME / '1.0'
            cache.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(self.markets[0]['root'], cache)
            self.plugins.append({'marketplaceName': NAME, 'pluginId': PLUGIN, 'version': '1.0',
                                 'installed': True, 'enabled': True})
            return {'pluginId': PLUGIN, 'version': '1.0', 'installedPath': str(cache)}
        if args == ('remove', PLUGIN):
            self.plugins.clear(); shutil.rmtree(self.home / 'plugins/cache' / NAME / NAME)
            return {'pluginId': PLUGIN}
        if args == ('marketplace', 'remove', NAME):
            self.markets.clear(); return {'marketplaceName': NAME}
        raise AssertionError(args)

    def test_install_remove_and_reinstall(self):
        first = self.installer.install(self.repo, self.revision)
        self.assertEqual(first['state'], 'installed')
        self.assertEqual(self.installer.remove()['state'], 'removed')
        second = self.installer.install(self.repo, self.revision)
        self.assertNotEqual(first['root'], second['root'])
        self.assertEqual(self.installer.remove()['state'], 'removed')

    def test_foreign_marketplace_and_orphan_cache_are_not_changed(self):
        self.markets.append({'name': NAME, 'root': '/foreign'})
        with self.assertRaises(PersonaInstallError): self.installer.install(self.repo, self.revision)
        self.assertEqual(self.markets[0]['root'], '/foreign')
        self.markets.clear()
        orphan = self.home / 'plugins/cache' / NAME / 'another-plugin'
        orphan.mkdir(parents=True)
        with self.assertRaises(PersonaInstallError): self.installer.install(self.repo, self.revision)
        self.assertTrue(orphan.is_dir())
        self.assertNotIn(('remove', PLUGIN), self.calls)

    def test_interruption_does_not_repeat_or_remove_uncertain_effects(self):
        original = self.installer._run
        def fail(*args):
            if args == ('add', PLUGIN): raise PersonaInstallError('unconfirmed')
            return original(*args)
        self.installer._run = fail
        with self.assertRaises(PersonaInstallError): self.installer.install(self.repo, self.revision)
        self.assertEqual(json.loads(self.installer.record.read_text())['state'], 'installing')
        self.installer._run = original
        with self.assertRaises(PersonaInstallError): self.installer.install(self.repo, self.revision)
        with self.assertRaises(PersonaInstallError): self.installer.remove()
        self.assertEqual(len(self.markets), 1)

    def test_tampered_content_is_not_removed(self):
        item = self.installer.install(self.repo, self.revision)
        (Path(item['root']) / 'persona/SOUL.md').write_text('changed')
        with self.assertRaises(PersonaInstallError): self.installer.remove()
        self.assertEqual(len(self.markets), 1)
        self.assertEqual(len(self.plugins), 1)

    def test_unowned_cache_version_is_not_removed(self):
        self.installer.install(self.repo, self.revision)
        extra = self.home / 'plugins/cache' / NAME / NAME / 'other'
        extra.mkdir()
        with self.assertRaises(PersonaInstallError): self.installer.remove()
        self.assertTrue(extra.is_dir())
        self.assertEqual(len(self.plugins), 1)

    def test_active_session_blocks_installation(self):
        import os
        lease = claim(self.state, timeout=0)
        try:
            with self.assertRaises(BlockingIOError): self.installer.install(self.repo, self.revision)
        finally:
            os.close(lease)
        self.assertEqual(self.calls, [])

    def test_snapshot_requires_active_installed_plugin_and_trusted_pin(self):
        self.installer.install(self.repo, self.revision)
        (self.repo / 'persona/SOUL.md').write_text('Uncommitted change')
        snapshot = self.installer.snapshot(self.repo, self.revision)
        self.assertEqual(snapshot.soul, 'Fixture persona')
        self.assertEqual(snapshot.revision, self.revision)
        with self.assertRaises(PersonaInstallError): self.installer.snapshot(self.repo, '0' * 40)
        self.plugins[0]['enabled'] = False
        with self.assertRaises(PersonaInstallError): self.installer.snapshot(self.repo, self.revision)

    def test_snapshot_rejects_changed_installed_copy(self):
        item = self.installer.install(self.repo, self.revision)
        cache = self.home / 'plugins/cache' / NAME / NAME / item['plugin_version']
        (cache / 'persona/SOUL.md').write_text('Untrusted change')
        with self.assertRaises(PersonaInstallError): self.installer.snapshot(self.repo, self.revision)

    def test_snapshot_rejects_revision_with_different_persona(self):
        self.installer.install(self.repo, self.revision)
        (self.repo / 'persona/SOUL.md').write_text('A different committed persona')
        subprocess.run(['/usr/bin/git', '-C', str(self.repo), 'add', '-A'], check=True)
        subprocess.run(['/usr/bin/git', '-C', str(self.repo), '-c', 'user.name=Fixture', '-c',
                        'user.email=fixture@example.org', 'commit', '-qm', 'different'], check=True)
        revision = subprocess.check_output(['/usr/bin/git', '-C', str(self.repo), 'rev-parse', 'HEAD']).decode().strip()
        item = json.loads(self.installer.record.read_text()); item['revision'] = revision
        self.installer.record.write_text(json.dumps(item))
        with self.assertRaises(PersonaInstallError): self.installer.snapshot(self.repo, revision)
