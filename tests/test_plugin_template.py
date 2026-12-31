"""Check the portable example without installing it into a live profile."""

import json
from pathlib import Path
import unittest

from maple.plugin_manifest import load_plugin_manifest


TEMPLATE = Path(__file__).resolve().parents[1] / "templates/plugin"


class PluginTemplateTest(unittest.TestCase):
    def test_native_and_maple_metadata_select_the_same_package(self):
        entry, = load_plugin_manifest(TEMPLATE / "manifest.json")
        market = json.loads((TEMPLATE / ".agents/plugins/marketplace.json").read_bytes())
        plugin, = market["plugins"]
        self.assertEqual(plugin["name"], entry["id"])
        package = f"./modules/{entry['id']}"
        self.assertEqual(plugin["source"], {"source": "local", "path": package})
        descriptor = json.loads((TEMPLATE / package / ".codex-plugin/plugin.json").read_bytes())
        self.assertEqual(descriptor["name"], entry["id"])
        skills = TEMPLATE / package / descriptor["skills"]
        self.assertTrue((skills / "studio-hours/SKILL.md").is_file())
