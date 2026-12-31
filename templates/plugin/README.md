# Studio Hours

This example plugin answers questions about the regular hours of a fictional
workshop. It needs Python 3.10 or newer. It works offline without credentials,
external services, schedules or persistent data.

## Try the helper

From the root of the plugin, run

```sh
python3 modules/studio-hours/skills/studio-hours/scripts/hours.py 2030-01-05
```

The result should be `2030-01-05 10:00-14:00 (Toronto local time)`.
January 6 should be closed. An invalid date should fail without guessing.

## Make your own plugin

Copy this entire directory, including hidden files, into a new repository.
Replace the example hours and [skill](modules/studio-hours/skills/studio-hours/SKILL.md)
with your own procedure, verification and fallback. Use a distinct skill
directory and matching skill name to avoid collisions with other plugins.

Keep one plugin ID in these places as you rename the example.

| File or directory | Purpose |
| --- | --- |
| [manifest.json](manifest.json) | Maple catalog entry. Set `id`, display `name`, `add_on` and `description`. |
| `modules/<id>/` | Self-contained package. Its `skills/` tree contains the guides and helpers the approved worker can use. |
| [plugin.json](modules/studio-hours/.codex-plugin/plugin.json) | Native Codex descriptor. Match `name` to `id` and update the package version. |
| [marketplace.json](.agents/plugins/marketplace.json) | Native discovery. Point the local plugin source at `./modules/<id>` so only the package is installed. |

Start the ID with a lowercase ASCII letter. Use at most 64 lowercase ASCII
letters, digits and hyphens. Keep secrets and deployment settings outside Git.

## Check a committed revision

After committing the standalone plugin, run the following from a Maple checkout
with the plugin inspection command on Linux. Set `plugin` to that repository.

```sh
plugin=/absolute/path/to/studio-hours
python3 -m scripts.plugin_catalog --inspect "$plugin" --revision "$(git -C "$plugin" rev-parse HEAD)"
```

Look for your plugin ID. Resolve descriptor or skill errors before requesting
review. Give the operator the repository and exact commit for approval.
Inspection and native registration do not activate a Maple account or
grant permissions. A deployment must enable the approved package separately.

This directory is licensed under [Apache 2.0](LICENSE). This grant applies
only to the template. Retain the license and mark changes when adapting it.
