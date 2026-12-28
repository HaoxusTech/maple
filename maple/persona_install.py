"""Install one pinned Maple persona through Codex's native plugin mechanism.

The host must protect the source pin, object store and native home, exclude
concurrent mutation, and audit local operations. An interrupted change is
retained for reconciliation; this module never removes an unowned plugin.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import uuid

from .extension_export import export_extension
from .namespace import claim
from .persona_snapshot import capture_persona
from .private_storage import private_directory
from .tui import verify_native_package, verify_version


NAME = 'maple-chat-persona'
PLUGIN = NAME + '@' + NAME


class PersonaInstallError(RuntimeError):
    """The persona installation is unsafe, uncertain, or not confirmed."""


def inventory(root):
    """Hash regular files without accepting links or non-file entries."""
    root = Path(root)
    if root.is_symlink() or not root.is_dir():
        raise PersonaInstallError('Plugin tree is unavailable')
    result = {}
    for directory, dirs, files in os.walk(root, followlinks=False):
        for name in dirs:
            path = Path(directory) / name
            if path.is_symlink() or not path.is_dir():
                raise PersonaInstallError('Plugin tree has an unsafe directory')
        for name in files:
            path = Path(directory) / name
            if path.is_symlink() or not path.is_file():
                raise PersonaInstallError('Plugin tree has an unsafe file')
            result[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


class PersonaInstaller:
    def __init__(self, binary, state, native_home):
        self.binary = Path(binary).resolve(strict=True)
        if (self.binary.parent.parent / 'maple-native-build.json').exists():
            verify_native_package(self.binary)
        verify_version(self.binary)
        self.state = private_directory(state, require_absolute=True)
        self.home = private_directory(native_home, require_absolute=True)
        self.record = self.state / 'persona-install.json'

    def _run(self, *args):
        env = {'HOME': str(self.home), 'CODEX_HOME': str(self.home),
               'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'}
        try:
            result = subprocess.run([str(self.binary), 'plugin', *args, '--json'], cwd=self.home,
                                    env=env, stdin=subprocess.DEVNULL, capture_output=True,
                                    text=True, timeout=120, umask=0o077, check=True)
            value = json.loads(result.stdout)
            if not isinstance(value, dict): raise ValueError
            return value
        except (OSError, subprocess.SubprocessError, ValueError):
            raise PersonaInstallError('Codex plugin operation failed or was unconfirmed') from None

    def _save(self, item):
        temporary = self.state / 'persona-install.next'
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, 'w') as output:
            json.dump(item, output, sort_keys=True); output.write('\n'); output.flush(); os.fsync(output.fileno())
        os.replace(temporary, self.record)
        descriptor = os.open(self.state, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(descriptor)
        finally: os.close(descriptor)

    def _catalog(self):
        markets = self._run('marketplace', 'list').get('marketplaces')
        plugins = self._run('list').get('installed')
        if (not isinstance(markets, list) or not isinstance(plugins, list)
                or any(not isinstance(item, dict) or not isinstance(item.get('name'), str) for item in markets)
                or any(not isinstance(item, dict) or not isinstance(item.get('marketplaceName'), str)
                       or not isinstance(item.get('pluginId'), str) for item in plugins)):
            raise PersonaInstallError('Codex plugin catalog is invalid')
        return markets, plugins

    def install(self, repository, revision):
        lease = claim(self.state, timeout=0)
        try:
            previously_removed = False
            if os.path.lexists(self.state / 'persona-install.next'):
                raise PersonaInstallError('Existing persona installation requires reconciliation')
            if os.path.lexists(self.record):
                try:
                    previous = json.loads(self.record.read_text())
                    if previous.get('version') != 1 or previous.get('state') != 'removed': raise ValueError
                    previously_removed = True
                except (OSError, ValueError, AttributeError):
                    raise PersonaInstallError('Existing persona installation requires reconciliation') from None
            markets, plugins = self._catalog()
            marketplace_cache = self.home / 'plugins/cache' / NAME
            cache = marketplace_cache / NAME
            if (any(isinstance(item, dict) and item.get('name') == NAME for item in markets)
                    or any(isinstance(item, dict) and item.get('marketplaceName') == NAME for item in plugins)
                    or (os.path.lexists(marketplace_cache) and not (previously_removed
                        and not marketplace_cache.is_symlink() and marketplace_cache.is_dir()
                        and not any(marketplace_cache.iterdir())))):
                raise PersonaInstallError('Persona marketplace or cache already belongs to another installation')
            exports = private_directory(self.state / 'persona-exports', require_absolute=True)
            root = exports / uuid.uuid4().hex
            exported = export_extension(repository, revision, root)
            expected = dict(exported.files)
            try:
                marketplace = json.loads((root / '.agents/plugins/marketplace.json').read_text())
                plugin = json.loads((root / '.codex-plugin/plugin.json').read_text())
                declaration = marketplace['plugins']
                if (marketplace['name'] != NAME or len(declaration) != 1
                        or declaration[0]['name'] != NAME or declaration[0]['source'] != {'source': 'local', 'path': './'}
                        or plugin['name'] != NAME): raise ValueError
            except (OSError, ValueError, KeyError, TypeError):
                raise PersonaInstallError('Pinned persona has an unexpected plugin declaration') from None
            if inventory(root) != expected: raise PersonaInstallError('Persona export changed')
            item = {'version': 1, 'state': 'installing', 'revision': revision, 'root': str(root), 'files': expected}
            self._save(item)
            added = self._run('marketplace', 'add', str(root))
            if added.get('marketplaceName') != NAME or added.get('installedRoot') != str(root) or added.get('alreadyAdded'):
                raise PersonaInstallError('Marketplace registration was not confirmed')
            installed = self._run('add', PLUGIN)
            version = installed.get('version')
            if (installed.get('pluginId') != PLUGIN or not isinstance(version, str)
                    or version in ('', '.', '..') or '/' in version or '\\' in version):
                raise PersonaInstallError('Plugin installation was not confirmed')
            destination = cache / version
            if installed.get('installedPath') != str(destination) or inventory(destination) != expected:
                raise PersonaInstallError('Installed plugin differs from the pinned export')
            markets, plugins = self._catalog()
            owned = [p for p in plugins if isinstance(p, dict) and p.get('marketplaceName') == NAME]
            if ([p.get('root') for p in markets if isinstance(p, dict) and p.get('name') == NAME] != [str(root)]
                    or len(owned) != 1 or owned[0].get('pluginId') != PLUGIN
                    or owned[0].get('version') != version or owned[0].get('installed') is not True
                    or owned[0].get('enabled') is not True):
                raise PersonaInstallError('Native plugin readback was not confirmed')
            item.update(state='installed', plugin_version=version)
            self._save(item)
            return item
        finally:
            os.close(lease)

    def _installed(self, *, active=False):
        """Read back a recorded installation while the caller holds the lease."""
        try:
            item = json.loads(self.record.read_text())
            version = item['plugin_version']
            root = Path(item['root'])
            if (item['version'] != 1 or item['state'] != 'installed'
                    or root.parent != self.state / 'persona-exports' or not re.fullmatch('[0-9a-f]{32}', root.name)
                    or not isinstance(item['files'], dict) or not isinstance(version, str)
                    or version in ('', '.', '..') or '/' in version or '\\' in version): raise ValueError
        except (OSError, ValueError, TypeError, KeyError):
            raise PersonaInstallError('Persona installation record requires reconciliation') from None
        marketplace_cache = self.home / 'plugins/cache' / NAME
        cache = marketplace_cache / NAME / version
        markets, plugins = self._catalog()
        owned_markets = [p for p in markets if isinstance(p, dict) and p.get('name') == NAME]
        owned_plugins = [p for p in plugins if isinstance(p, dict) and p.get('marketplaceName') == NAME]
        if (len(owned_markets) != 1 or owned_markets[0].get('root') != str(root)
                or len(owned_plugins) != 1 or owned_plugins[0].get('pluginId') != PLUGIN
                or owned_plugins[0].get('version') != version
                or (active and (owned_plugins[0].get('enabled') is not True
                                or owned_plugins[0].get('installed') is not True))
                or marketplace_cache.is_symlink() or not marketplace_cache.is_dir()
                or sorted(path.name for path in marketplace_cache.iterdir()) != [NAME]
                or cache.parent.is_symlink() or not cache.parent.is_dir()
                or sorted(path.name for path in cache.parent.iterdir()) != [version]
                or inventory(root) != item['files'] or inventory(cache) != item['files']):
            raise PersonaInstallError('Persona ownership or installed content changed')
        return item, root, cache, marketplace_cache

    def snapshot(self, repository, revision):
        """Capture the active installed persona as immutable text from its pin."""
        lease = claim(self.state, timeout=0)
        try:
            item, root, cache, _ = self._installed(active=True)
            if item.get('revision') != revision:
                raise PersonaInstallError('Installed persona revision differs from the trusted pin')
            persona = capture_persona(repository, revision)
            expected = {'persona/SOUL.md': persona.soul.encode('utf-8')}
            expected.update({'persona/sops/' + name: text.encode('utf-8') for name, text in persona.sops})
            installed_persona = {path for path in item['files'] if path == 'persona/SOUL.md'
                                 or (path.startswith('persona/sops/') and path.endswith('.md'))}
            if (installed_persona != set(expected)
                    or any((cache / path).read_bytes() != content for path, content in expected.items())):
                raise PersonaInstallError('Installed persona does not match its pinned source')
            return persona
        finally:
            os.close(lease)

    def remove(self):
        lease = claim(self.state, timeout=0)
        try:
            item, root, cache, marketplace_cache = self._installed()
            item['state'] = 'removing'
            self._save(item)
            if self._run('remove', PLUGIN).get('pluginId') != PLUGIN:
                raise PersonaInstallError('Plugin removal was not confirmed')
            if self._run('marketplace', 'remove', NAME).get('marketplaceName') != NAME:
                raise PersonaInstallError('Marketplace removal was not confirmed')
            markets, plugins = self._catalog()
            if (any(isinstance(p, dict) and p.get('name') == NAME for p in markets)
                    or any(isinstance(p, dict) and p.get('marketplaceName') == NAME for p in plugins)
                    or (os.path.lexists(marketplace_cache) and (marketplace_cache.is_symlink()
                        or not marketplace_cache.is_dir() or any(marketplace_cache.iterdir())))):
                raise PersonaInstallError('Persona remains after removal')
            item['state'] = 'removed'
            self._save(item)
            return item
        finally:
            os.close(lease)
