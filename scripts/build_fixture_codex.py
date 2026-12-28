"""Build a pinned Codex fixture using verified official helpers.

This produces a development artifact, not an approved deployment package.
"""

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tarfile
import time

from scripts.normalize_composer_lock import normalize


ROOT=Path(__file__).resolve().parents[1]
OUTPUT_PATCH='patches/codex-unified-output-bootstrap.patch'
APPROVED_SKILLS_PATCH='patches/codex-approved-skills-root.patch'


def fixture_pin(pin, *, output_only=False, approved_skills=False):
    """Select pinned optional patches without changing the repository profile."""
    pin=copy.deepcopy(pin)
    if output_only:
        patches=[entry for entry in pin['fixture_runtime']['patches'] if entry['path']==OUTPUT_PATCH]
        if len(patches)!=1: raise ValueError('The pinned output patch must be present exactly once')
        pin['fixture_runtime']['patches']=patches
    if approved_skills:
        policy=pin.get('approved_skills',{})
        digest=policy.get('patch_sha256')
        if (policy.get('patch')!=APPROVED_SKILLS_PATCH or not isinstance(digest,str)
                or re.fullmatch(r'[0-9a-f]{64}',digest) is None
                or any(entry['path']==APPROVED_SKILLS_PATCH for entry in pin['fixture_runtime']['patches'])):
            raise ValueError('The approved-skills patch must be pinned exactly once')
        pin['fixture_runtime']['patches'].append({'path':APPROVED_SKILLS_PATCH,'sha256':digest,'unidiff_zero':False})
    return pin


def digest(path):
    with Path(path).open('rb') as stream: return hashlib.file_digest(stream,'sha256').hexdigest()


def inventory(directory):
    directory=Path(directory).resolve(strict=True); result={}
    for path in directory.rglob('*'):
        if path.is_file():
            if not path.resolve(strict=True).is_relative_to(directory): raise ValueError('Package file escapes its directory')
            result[str(path.relative_to(directory))]=digest(path)
    return result


def outside_repository(path):
    path=Path(path).resolve()
    if any((parent/'.git').exists() for parent in (path,*path.parents)):
        raise ValueError('Build artifacts must be outside Git checkouts')
    return path


def prepare(source,archive,build,pin):
    """Prepare an isolated checkout and official helper inventory once."""
    fixture=pin['fixture_runtime']; release=pin['platforms'][fixture['platform']]
    source=Path(source).resolve(strict=True); archive=Path(archive).resolve(strict=True)
    if source.stat().st_uid!=os.geteuid(): raise ValueError('Source checkout must be owned by the build account')
    if digest(archive)!=release['sha256']: raise ValueError('Official helper archive checksum mismatch')
    revision=subprocess.check_output(['git','-C',str(source),'rev-parse','HEAD'],text=True).strip()
    if revision!=pin['source_revision']: raise ValueError('Source checkout differs from the pinned revision')
    for entry in fixture['patches']:
        if digest(ROOT/entry['path'])!=entry['sha256']: raise ValueError('Fixture patch checksum mismatch')
    build.mkdir(mode=0o700,parents=True,exist_ok=False)
    checkout=build/'source'; package=build/'package'
    subprocess.run(['git','clone','--no-hardlinks','--quiet',
                    str(source),str(checkout)],check=True)
    subprocess.run(['git','-C',str(checkout),'checkout','--quiet','--detach',pin['source_revision']],check=True)
    for entry in fixture['patches']:
        command=['git','-C',str(checkout),'apply']
        if entry['unidiff_zero']: command.append('--unidiff-zero')
        subprocess.run([*command,str(ROOT/entry['path'])],check=True)
    normalize(checkout)
    subprocess.run(['git','-C',str(checkout),'diff','--check'],check=True)
    subprocess.run(['git','-C',str(checkout),'add','-A'],check=True)
    tree=subprocess.check_output(['git','-C',str(checkout),'write-tree'],text=True).strip()
    package.mkdir(mode=0o700)
    with tarfile.open(archive,'r:gz') as release_archive: release_archive.extractall(package,filter='data')
    official=inventory(package)
    required={'bin/codex','bin/codex-code-mode-host','codex-resources/bwrap','codex-path/rg','codex-package.json'}
    if not required.issubset(official): raise ValueError('Official helper package is incomplete')
    prepared={'pin':pin,'source_tree':tree,'official_files':official,'archive_sha256':release['sha256']}
    (build/'prepared.json').write_text(json.dumps(prepared,indent=2)+'\n')
    return prepared


def verify_prepared(build,pin):
    """Refuse a changed source index, working tree or extracted helper."""
    prepared=json.loads((build/'prepared.json').read_text())
    if prepared['pin']!=pin: raise ValueError('Prepared build uses a different pin')
    for entry in pin['fixture_runtime']['patches']:
        if digest(ROOT/entry['path'])!=entry['sha256']: raise ValueError('Fixture patch checksum mismatch')
    checkout=build/'source'
    tree=subprocess.check_output(['git','-C',str(checkout),'write-tree'],text=True).strip()
    if tree!=prepared['source_tree']: raise ValueError('Prepared source index changed')
    subprocess.run(['git','-C',str(checkout),'diff','--exit-code'],check=True,stdout=subprocess.DEVNULL)
    if subprocess.check_output(['git','-C',str(checkout),'ls-files','--others','--exclude-standard']).strip():
        raise ValueError('Untracked files appeared in prepared source')
    if inventory(build/'package')!=prepared['official_files']: raise ValueError('Prepared helper package changed')
    return prepared


def assemble(build,destination,target,pin,prepared,command,rust_version):
    """Create a new package without replacing an existing destination."""
    binary=target/pin['fixture_runtime']['target']/pin['fixture_runtime']['profile']/'codex'
    actual=subprocess.check_output([str(binary),'--version'],text=True).strip()
    if actual!=f'codex-cli {pin["version"]}': raise ValueError('Built runtime version mismatch')
    destination.mkdir(mode=0o700,parents=False,exist_ok=False)
    incomplete=destination/'MAPLE_BUILD_INCOMPLETE'; incomplete.write_text('Do not deploy this incomplete package.\n')
    shutil.copytree(build/'package',destination,dirs_exist_ok=True)
    shutil.copy2(binary,destination/'bin/codex')
    layout_path=destination/'codex-package.json'; layout=json.loads(layout_path.read_text())
    layout['target']=pin['fixture_runtime']['target']; layout_path.write_text(json.dumps(layout,indent=2)+'\n')
    files=inventory(destination); files.pop('MAPLE_BUILD_INCOMPLETE')
    official=prepared['official_files']
    if files.keys()!=official.keys() or any(files[name]!=value for name,value in official.items()
                                           if name not in ('bin/codex','codex-package.json')):
        raise ValueError('Packaged helpers differ from the verified archive')
    if files['bin/codex']!=digest(binary): raise ValueError('Packaged binary differs from the build')
    manifest={'kind':'maple-fixture-runtime','source_revision':pin['source_revision'],
        'source_tree':prepared['source_tree'],'patches':pin['fixture_runtime']['patches'],
        'helper_archive_sha256':prepared['archive_sha256'],'official_files':prepared['official_files'],
        'files':files,'binary_sha256':files['bin/codex'],'command':command,
        'toolchain':pin['fixture_runtime']['toolchain'],'target':pin['fixture_runtime']['target'],
        'rust_version':rust_version}
    (destination/'maple-fixture-build.json').write_text(json.dumps(manifest,indent=2)+'\n')
    incomplete.unlink()
    return manifest


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination',type=Path)
    parser.add_argument('--source',type=Path,required=True)
    parser.add_argument('--archive',type=Path,required=True)
    parser.add_argument('--build-directory',type=Path,required=True)
    parser.add_argument('--target-directory',type=Path)
    parser.add_argument('--jobs',type=int,default=2)
    parser.add_argument('--prepare-only',action='store_true')
    parser.add_argument('--resume',action='store_true')
    parser.add_argument('--output-only',action='store_true',
                        help='Select the pinned early-output patch')
    parser.add_argument('--approved-skills',action='store_true',
                        help='Include the pinned native approved-skill-root policy patch')
    args=parser.parse_args()
    if platform.system()!='Linux' or platform.machine()!='x86_64': parser.error('Linux x86-64 is required')
    if not 1<=args.jobs<=8: parser.error('Jobs must be between 1 and 8')
    if args.destination.is_symlink(): parser.error('Destination must not be a symbolic link')
    destination=outside_repository(args.destination); build=outside_repository(args.build_directory)
    target=outside_repository(args.target_directory or build/'target')
    if destination.exists() or destination.is_symlink(): parser.error('Destination must be new')
    if destination.is_relative_to(build) or build.is_relative_to(destination): parser.error('Build and destination must be separate')
    if target.is_relative_to(destination): parser.error('Build target must be outside the destination')
    if target==build or target.is_relative_to(build/'source') or target.is_relative_to(build/'package'):
        parser.error('Build target must be separate from source and helpers')
    pin=fixture_pin(json.loads((ROOT/'config/codex.lock.json').read_text()),
                    output_only=args.output_only,approved_skills=args.approved_skills)
    prepared=verify_prepared(build,pin) if args.resume else prepare(args.source,args.archive,build,pin)
    if args.prepare_only:
        print(build/'prepared.json'); return
    native=pin['fixture_runtime']; environment={**os.environ,'CARGO_TARGET_DIR':str(target),
        'CARGO_BUILD_JOBS':str(args.jobs),'CARGO_INCREMENTAL':'0',
        'CODEX_BWRAP_SHA256':prepared['official_files']['codex-resources/bwrap']}
    for name in ('CARGO_BUILD_TARGET','RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS','RUSTC','RUSTC_WRAPPER',
                 'RUSTC_WORKSPACE_WRAPPER','CARGO_BUILD_RUSTC','CARGO_BUILD_RUSTC_WRAPPER',
                 'CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER','CARGO_BUILD_RUSTFLAGS'):
        environment.pop(name,None)
    command=['cargo','+'+native['toolchain'],'build','--locked','-p','codex-cli','--bin','codex',
             '--target',native['target'],'--profile',native['profile']]
    started=time.monotonic()
    rust_version=subprocess.check_output(['rustc','+'+native['toolchain'],'--version'],env=environment,text=True).strip()
    if not rust_version.startswith('rustc '+native['toolchain']+' '): raise ValueError('Rust toolchain differs from the pin')
    subprocess.run(command,cwd=build/'source'/'codex-rs',env=environment,check=True,timeout=1750)
    verify_prepared(build,pin)
    manifest=assemble(build,destination,target,pin,prepared,command,rust_version)
    print(json.dumps({'binary':str(destination/'bin/codex'),'sha256':manifest['binary_sha256'],
                      'elapsed_seconds':round(time.monotonic()-started,2),'scope':'fixture only'}))


if __name__=='__main__': main()
