"""Deployment catalog metadata for plugins that Maple can describe."""

import json
from pathlib import Path
import re


_FIELDS = {'id', 'name', 'add_on', 'description'}
_STATUS = {'installed', 'enabled'}


def valid_plugin_id(value):
    return isinstance(value,str) and re.fullmatch(r'[a-z][a-z0-9-]{0,63}',value) is not None


def _valid_metadata(plugin):
    return valid_plugin_id(plugin['id']) and isinstance(plugin['name'],str) and bool(plugin['name'].strip()) and all(
        isinstance(plugin[field],str) for field in ('add_on','description'))


def valid_package_metadata(plugin):
    return isinstance(plugin,dict) and set(plugin)==_FIELDS and _valid_metadata(plugin)


def load_plugin_manifest(path):
    """Read one complete catalog supplied by the deployment operator."""
    return plugin_metadata(Path(path).read_bytes())


def plugin_metadata(raw):
    """Only descriptive fields can travel with a plugin into a chat profile."""
    plugins=json.loads(raw)
    if isinstance(plugins, list):
        for plugin in plugins:
            if isinstance(plugin,dict):
                plugin.pop('tools',None)
                plugin.pop('status_model',None)
                plugin.pop('worker_model',None)  # Routing stays on the host.
                plugin.pop('schedules',None)  # Only InkBox installs background tasks.
    if not isinstance(plugins,list) or not all(map(valid_package_metadata, plugins)):
        raise ValueError('Plugin manifest entries require an ID, name, add-on and description')
    if len({plugin['id'] for plugin in plugins})!=len(plugins):
        raise ValueError('Plugin manifest IDs must be unique')
    return plugins


def package_metadata(raw, name):
    """Bind a module to its own entry, never a sibling's description or routes."""
    for item in plugin_metadata(raw):
        if item["id"] == name:
            return item
    raise ValueError("No metadata for the selected plugin")


def worker_models(enabled, path=Path(__file__).resolve().parents[1] / "config/plugin-manifest.json", *, field="worker_model"):
    """Resolve only operator-pinned models for plugins active in this profile."""
    if not enabled:
        return {}
    from .tui import codex_model_options
    models = {}
    for plugin in json.loads(Path(path).read_bytes()):
        if plugin["id"] in enabled and field in plugin:
            model = plugin[field]
            if not codex_model_options(model, None):
                raise ValueError("Expected a plugin worker model")
            models[plugin["id"]] = model
    return models


def plugin_inventory(plugins, installed, enabled):
    """Describe all catalog entries and any additional modules known to this deployment."""
    catalog={plugin['id']:plugin for plugin in plugins}
    selected=None if enabled is None else set(enabled)
    inventory=[]
    for plugin_id in sorted(set(catalog) | installed | (selected or set())):
        metadata=catalog.get(plugin_id,{'id':plugin_id,'name':plugin_id,'add_on':'','description':''})
        active=None if selected is None else plugin_id in selected
        present=True if plugin_id in installed or active else active
        inventory.append({**metadata,'installed':present,'enabled':active})
    return inventory


def valid_plugin_inventory(value):
    return isinstance(value,list) and all(isinstance(plugin,dict)
        and set(plugin)==_FIELDS|_STATUS and _valid_metadata(plugin)
        and all(plugin[field] is None or type(plugin[field]) is bool for field in _STATUS)
        and (plugin['enabled'] is not True or plugin['installed'] is True) for plugin in value)
