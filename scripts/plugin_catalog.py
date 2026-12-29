"""Compile plugin metadata from committed submodule pins."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def inspect_plugin(repository, revision):
    """Inspect a local pin without approving, installing or executing it."""
    from maple.extension_export import export_extension
    from maple.plugin_manifest import load_plugin_manifest

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        export_extension(Path(repository).absolute(), revision, root)
        entries = load_plugin_manifest(root / "manifest.json")
        if not entries:
            raise ValueError("Plugin catalog is empty")
        for item in entries:
            module = root / "modules" / item["id"]
            descriptor = json.loads((module / ".codex-plugin/plugin.json").read_bytes())
            if not isinstance(descriptor, dict) or descriptor.get("name") != item["id"]:
                raise ValueError("Plugin descriptor does not match its catalog ID")
            if not any(p.is_file() for p in (module / "skills").glob("*/SKILL.md")):
                raise ValueError("Plugin has no packaged skills")
        return entries


def catalog():
    def git(repo, *args):
        return subprocess.check_output(['git', '-C', str(repo), *args])

    # Source-only packages can have a deployment-defined tool. Keep it only
    # when the pinned module still ships the script. Never carry schedules over.
    descriptions = {item["id"]: item for item in json.loads((ROOT / "config/plugin-manifest.json").read_bytes())}
    modules = {}
    for line in git(ROOT, 'ls-files', '-s', 'plugins').decode().splitlines():
        entry, path = line.split('\t', 1)
        mode, pin, stage = entry.split()
        if mode != '160000' or stage != '0':
            raise ValueError('Expected resolved plugin gitlinks')
        if git(ROOT / path, 'ls-tree', '--name-only', pin, '--', 'manifest.json'):
            entries = json.loads(git(ROOT / path, 'show', pin + ':manifest.json'))
        else:
            description = descriptions.get(Path(path).name)
            if not description:
                continue
            entries = [{k: description[k] for k in ("id", "name", "description", "add_on")}]
            tools = description.get("tools")
            if tools:
                script = f"modules/{description['id']}/{tools['script']}"
                if git(ROOT / path, 'ls-tree', '--name-only', pin, '--', script).decode().strip() == script:
                    entries[0]["tools"] = tools
        for module in entries:
            name = module['id']
            if name in modules:
                raise ValueError('Duplicate module ID')
            modules[name] = (pin, module)
    return modules


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--check', action='store_true')
    mode.add_argument('--inspect', type=Path, metavar='REPOSITORY',
                      help='Inspect a local plugin checkout without changing the deployment')
    parser.add_argument('--revision', help='Exact plugin commit for --inspect')
    args = parser.parse_args()
    if (args.inspect is None) != (args.revision is None):
        parser.error('--inspect and --revision must be provided together')
    if args.inspect:
        try:
            print(json.dumps(inspect_plugin(args.inspect, args.revision), indent=2))
        except (OSError, ValueError) as error:
            parser.error(str(error))
        return
    modules = catalog()
    metadata = [module for _, module in modules.values()]
    path = ROOT / "config" / "plugin-manifest.json"
    if args.check:
        if json.loads(path.read_bytes()) != metadata:
            raise SystemExit(f'Regenerate {path.name} with python -m scripts.plugin_catalog')
    else:
        path.write_text(json.dumps(metadata, indent=2, ensure_ascii=False)+'\n', encoding='utf-8')


if __name__ == '__main__':
    main()
