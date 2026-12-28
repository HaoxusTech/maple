"""Compile plugin metadata from committed submodule pins."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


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
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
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
