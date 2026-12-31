"""Bind native skill discovery to a host-approved immutable Git snapshot.

The trusted caller authenticates the GitHub review and selects the workspace
pin. This module reuses the existing exact Git-tree capture; it neither approves
content nor implements skill discovery. Codex remains the skill loader.
"""

import asyncio
from dataclasses import asdict, dataclass, replace
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat

from .governance_requirements_evidence import ACCOUNT_REVIEW, ApprovedRequirements
from .governance_requirements_snapshot import capture, materialize_combined_files
from .plugin_manifest import load_plugin_manifest, package_metadata


MANIFEST='.maple-approved-skills.json'
PATCH='patches/codex-approved-skills-root.patch'
_SHA=re.compile(r'[0-9a-f]{64}\Z')


@dataclass(frozen=True)
class ApprovedSkills:
    directory: Path
    manifest_sha256: str
    revision: str


def _module_files(files, name):
    if not any(entry.path.startswith('modules/') for entry in files):
        return [entry for entry in files if entry.path.startswith('skills/')]

    package=f'modules/{name}/'
    descriptor=next((entry.content for entry in files
                     if entry.path==package+'.codex-plugin/plugin.json'),None)
    try:
        manifest=json.loads(descriptor) if descriptor is not None else None
    except (UnicodeError, json.JSONDecodeError):
        manifest=None
    if not isinstance(manifest,dict) or manifest.get('name')!=name:
        raise ValueError('The selected module has no matching package manifest')
    return [replace(entry,path=entry.path[len(package):]) for entry in files
            if entry.path.startswith(package+'skills/')]


def prepare(repository, approval, parent, *, modules=None, independent=()):
    """Materialize already authenticated approval bytes outside the Sandbox.

    The caller must obtain ``approval`` from the existing review verifier,
    match its revision to the independently selected workspace gitlink, audit
    preparation, and mount the result read-only. A trusted caller may pass
    enabled modules as a mapping of module IDs to (repository, exact approval).
    It must verify those approvals and the principal's selection before calling.
    Never edit an existing result.
    """
    if not isinstance(approval,ApprovedRequirements) or approval.review_provenance!=ACCOUNT_REVIEW:
        raise ValueError('A human-reviewed skill revision is required')
    if independent:
        reserved = load_plugin_manifest(Path(__file__).resolve().parents[1] / "config/plugin-manifest.json")
        if not set(independent) <= set(modules or {}) or set(independent) & {item["id"] for item in reserved}:
            raise ValueError("Independent plugins require distinct IDs outside the deployment catalog")
    snapshot=capture(repository,approval)
    if (any(entry.path==MANIFEST for entry in snapshot.files)
            or not any(entry.path.startswith('skills/') and entry.path.endswith('/SKILL.md')
                       for entry in snapshot.files)):
        raise ValueError('The approved repository must contain an unambiguous skills tree')
    files=[entry for entry in snapshot.files if not entry.path.startswith('modules/')]
    selected={}
    owned={entry.path.split('/')[1].casefold() for entry in files if entry.path.startswith('skills/')}
    for name,(source,accepted) in sorted((modules or {}).items()):
        if (not re.fullmatch(r'[a-z][a-z0-9-]{0,63}',name)
                or not isinstance(accepted,ApprovedRequirements)
                or accepted.review_provenance!=ACCOUNT_REVIEW):
            raise ValueError('A module ID and its approved revision are required')
        module=snapshot if source==repository and accepted==approval else capture(source,accepted)
        skills=_module_files(module.files,name)
        if not any(entry.path.endswith('/SKILL.md') for entry in skills):
            raise ValueError('An enabled module must contain a skills tree')
        names={entry.path.split('/')[1].casefold() for entry in skills}
        if names & owned:
            raise ValueError('Enabled modules cannot share an approved skill directory')
        owned.update(names)
        files.extend(skills)
        selected[name]={'approval':asdict(accepted),'git_snapshot_sha256':module.manifest_sha256,
                        'skills':[entry.path for entry in skills if entry.path.endswith('/SKILL.md')]}
        if name in independent:
            catalog = next((entry.content for entry in module.files if entry.path == "manifest.json"), None)
            if catalog is None or not any(entry.path.startswith("modules/") for entry in module.files):
                raise ValueError("Independent plugins require a catalog and a named package")
            selected[name]["metadata"] = package_metadata(catalog, name)
        role_path = f"modules/{name}/SOUL.md" if any(
            entry.path.startswith("modules/") for entry in module.files) else "SOUL.md"
        role = next((entry.content for entry in module.files if entry.path == role_path), None)
        if role:
            selected[name]["soul"] = role.decode("utf-8").strip()
    metadata={'version':1,'approval':asdict(approval),'git_snapshot_sha256':snapshot.manifest_sha256,
              'root':'skills','files':[{'path':entry.path,'mode':entry.mode,
                  'size':len(entry.content),'sha256':hashlib.sha256(entry.content).hexdigest()}
                  for entry in files]}
    if selected:
        metadata.update(version=2,modules=selected)
    raw=json.dumps(metadata,ensure_ascii=True,allow_nan=False,sort_keys=True,separators=(',',':')).encode()
    if len(raw)>8*1024*1024:
        raise ValueError('Skill manifest exceeds its limit')
    root=materialize_combined_files(tuple(files),parent)
    try:
        # The materializer's private parent keeps this staging directory hidden.
        os.chmod(root,0o700)
        fd=os.open(root/MANIFEST,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o444)
        try:
            with os.fdopen(fd,'wb',closefd=False) as stream:
                stream.write(raw); stream.flush(); os.fsync(stream.fileno())
            os.fchmod(fd,0o444)
        finally: os.close(fd)
        descriptor=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            os.fsync(descriptor); os.fchmod(descriptor,0o555)
        finally: os.close(descriptor)
        return ApprovedSkills(root,hashlib.sha256(raw).hexdigest(),approval.revision)
    except BaseException:
        # All entries came from the validated materializer in private storage.
        for directory,_,_ in os.walk(root): os.chmod(directory,0o700,follow_symlinks=False)
        shutil.rmtree(root)
        raise


async def prepare_current(reader, repository, revision, parent, audit, *, modules=None, independent=()):
    """Prepare a selected workspace pin through the existing GitHub verifier.

    Run only in the trusted operator/InkBox boundary. The reader's configured
    source authenticates GitHub and records complete review observations. The
    caller selects ``revision`` from its independently authenticated workspace
    gitlink. Optional enabled modules map IDs to (reader, repository, revision)
    with the same trusted inputs. List third-party IDs in ``independent`` to
    require named packages and keep host-reserved IDs unavailable to them.
    No pin comes from a writable checkout.
    """
    from .governance_requirements_reader import GitHubRequirementsReader

    async def read_pin(source, pin):
        if (not isinstance(source,GitHubRequirementsReader) or source.audit is not audit
                or not isinstance(pin,str) or re.fullmatch(r'[0-9a-f]{40}',pin) is None):
            raise ValueError('A trusted review reader, workspace pin and shared audit are required')
        accepted=await source.load_current()
        if accepted.revision!=pin:
            raise ValueError('Approved skill revision differs from the selected workspace pin')
        return accepted

    approval=await read_pin(reader,revision)
    accepted_modules={}
    for name,(source,path,pin) in (modules or {}).items():
        accepted_modules[name]=(path,await read_pin(source,pin))
    module_pins={name:accepted.revision for name,(_,accepted) in accepted_modules.items()}
    await audit.record('approved_skills_prepare_requested',json.dumps({
        'revision':revision,'tree':approval.tree,'reviewed_head':approval.reviewed_head,
        'repository_id':approval.repository_id,'pull_number':approval.pull_number,
        'modules':module_pins},separators=(',',':')).encode())
    try:
        result=await asyncio.to_thread(prepare,repository,approval,parent,modules=accepted_modules,
                                       independent=frozenset(independent))
        await audit.record('approved_skills_prepared',json.dumps({
            'revision':result.revision,'manifest_sha256':result.manifest_sha256,
            'directory':str(result.directory),'modules':module_pins},separators=(',',':')).encode())
        return result
    except BaseException as error:
        await audit.record('approved_skills_prepare_failed',json.dumps({'revision':revision,
            'type':type(error).__name__},separators=(',',':')).encode())
        raise


def verify_runtime(binary, pin):
    """Require the pinned policy patch and exact verified package inventory."""
    binary=Path(binary).resolve(strict=True)
    package=binary.parent.parent
    manifest=json.loads((package/'maple-fixture-build.json').read_bytes())
    policy=pin.get('approved_skills',{})
    allowed={entry['path']:entry['sha256'] for entry in pin['fixture_runtime']['patches']}
    allowed[policy.get('patch')]=policy.get('patch_sha256')
    patches=manifest.get('patches')
    if (policy.get('patch')!=PATCH or not isinstance(policy.get('patch_sha256'),str)
            or not _SHA.fullmatch(policy['patch_sha256'])
            or manifest.get('kind')!='maple-fixture-runtime'
            or manifest.get('source_revision')!=pin['source_revision']
            or manifest.get('helper_archive_sha256')!=pin['platforms'][pin['fixture_runtime']['platform']]['sha256']
            or not isinstance(patches,list) or len({entry.get('path') for entry in patches})!=len(patches)
            or sum(entry.get('path')==PATCH for entry in patches)!=1
            or any(entry.get('sha256')!=allowed.get(entry.get('path')) for entry in patches)):
        raise ValueError('Native approved-skill policy is not the pinned package')
    files,official=manifest.get('files'),manifest.get('official_files')
    if (not isinstance(files,dict) or not isinstance(official,dict) or set(files)!=set(official)
            or not {'bin/codex','bin/codex-code-mode-host','codex-resources/bwrap','codex-path/rg'}.issubset(files)
            or files['bin/codex']!=manifest.get('binary_sha256')
            or any(files[name]!=digest for name,digest in official.items()
                   if name not in ('bin/codex','codex-package.json'))):
        raise ValueError('Approved-skill package inventory differs')
    for name,digest in files.items():
        path=(package/name).resolve(strict=True)
        if not path.is_relative_to(package) or not isinstance(digest,str) or not _SHA.fullmatch(digest):
            raise ValueError('Approved-skill package path is invalid')
        with path.open('rb') as stream:
            if hashlib.file_digest(stream,'sha256').hexdigest()!=digest:
                raise ValueError('Approved-skill package checksum differs')


def verify_process_boundary():
    """The native process must inherit the verified worker privilege boundary."""
    status=dict(line.split(':',1) for line in Path('/proc/self/status').read_text(encoding='ascii').splitlines()
                if ':' in line)
    # Scope 1 prevents native tool descendants from attaching to ancestors or
    # siblings with the same UID. Missing/disabled Yama is an unsupported host.
    ptrace_scope=Path('/proc/sys/kernel/yama/ptrace_scope').read_text(encoding='ascii').strip()
    if (ptrace_scope not in ('1','2','3') or status.get('NoNewPrivs','').strip()!='1' or any(
            int(status.get(field,'ffffffffffffffff'),16)&((1<<19)|(1<<21))
            for field in ('CapEff','CapPrm','CapInh','CapAmb','CapBnd'))):
        raise ValueError('Approved skill discovery requires the worker privilege boundary')


def validate(directory, manifest_sha256, owner_uid):
    """Validate the read-only mounted snapshot against trusted launch metadata.

    The expected digest and producer UID come from the host deployment, never
    from workspace data. The host must keep published snapshots immutable.
    """
    root=Path(directory)
    if (not root.is_absolute() or '..' in root.parts or root.resolve(strict=True)!=root
            or not isinstance(manifest_sha256,str) or not _SHA.fullmatch(manifest_sha256)
            or type(owner_uid) is not int or owner_uid<0 or owner_uid==os.geteuid()):
        raise ValueError('A separate trusted skill producer and snapshot digest are required')

    def protected(path, *, directory=False):
        info=path.lstat()
        if (info.st_uid!=owner_uid or not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
                or not os.statvfs(path).f_flag&os.ST_RDONLY
                or stat.S_IMODE(info.st_mode) not in ((0o555,) if directory else (0o444,0o555))
                or not directory and info.st_nlink!=1):
            raise ValueError('Approved skills must be regular entries on a trusted read-only mount')
        return info

    protected(root,directory=True)
    metadata=root/MANIFEST
    if protected(metadata).st_size>8*1024*1024: raise ValueError('Skill manifest exceeds its limit')
    raw=metadata.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=manifest_sha256: raise ValueError('Approved skill manifest differs')
    value=json.loads(raw)
    fields={'version','approval','git_snapshot_sha256','root','files'}
    if (not isinstance(value,dict) or value.get('version') not in (1,2)
            or set(value)!=(fields|{'modules'} if value['version']==2 else fields)
            or value['root']!='skills' or not isinstance(value['files'],list)
            or not 1<=len(value['files'])<=10000):
        raise ValueError('Approved skill manifest is invalid')
    expected={MANIFEST}; parents={root}; total=0
    for entry in value['files']:
        if not isinstance(entry,dict) or set(entry)!={'path','mode','size','sha256'}:
            raise ValueError('Approved skill entry is invalid')
        name=entry['path']
        if (not isinstance(name,str) or len(name)>1024 or len(name.split('/'))>33
                or any(not part or part in ('.','..') or '\\' in part for part in name.split('/'))
                or name.startswith('/') or name in expected or entry['mode'] not in ('100644','100755')
                or type(entry['size']) is not int or not 0<=entry['size']<=8*1024*1024
                or not isinstance(entry['sha256'],str) or not _SHA.fullmatch(entry['sha256'])):
            raise ValueError('Approved skill path or metadata is invalid')
        target=root/name
        if target.resolve(strict=True)!=target:
            raise ValueError('Approved skill paths cannot traverse links')
        parents.update(parent for parent in target.parents if parent==root or root in parent.parents)
        info=protected(target)
        if (info.st_size!=entry['size']
                or stat.S_IMODE(info.st_mode)!=(0o555 if entry['mode']=='100755' else 0o444)):
            raise ValueError('Approved skill size or mode differs')
        fd=os.open(target,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        with os.fdopen(fd,'rb') as stream: content=stream.read(entry['size']+1)
        if len(content)!=entry['size'] or hashlib.sha256(content).hexdigest()!=entry['sha256']:
            raise ValueError('Approved skill contents differ')
        total+=len(content)
        if total>64*1024*1024: raise ValueError('Approved skill tree exceeds its limit')
        expected.add(name)
    seen=set(); count=0
    for current,dirs,files in os.walk(root,followlinks=False):
        path=Path(current); protected(path,directory=True)
        if path not in parents: raise ValueError('Unexpected approved skill directory')
        for name in dirs:
            protected(path/name,directory=True)
        for name in files:
            seen.add((path/name).relative_to(root).as_posix())
        count+=len(dirs)+len(files)
        if count>20000: raise ValueError('Approved skill entry count exceeds its limit')
    if seen!=expected or not (root/'skills').is_dir(): raise ValueError('Approved skill tree differs')
    return root/'skills'


def verified_module_selection(directory, manifest_sha256, owner_uid):
    return sorted(_verified_modules(directory, manifest_sha256, owner_uid))


def verified_profile_catalog(directory, manifest_sha256, owner_uid):
    """Return only the pin and public description for each selected package."""
    modules = _verified_modules(directory, manifest_sha256, owner_uid)
    catalog = {}
    for name, entry in modules.items():
        approval = entry.get("approval")
        if not isinstance(approval, dict):
            raise ValueError("Rebuild the approved profile from its reviewed repository pin")
        catalog[name] = {"repository": approval.get("repository_id"), "revision": approval.get("revision"),
                         "metadata": entry.get("metadata")}
    validate_profile_catalog(catalog)
    return catalog


def validate_profile_catalog(modules):
    """Use the same checks before switch-over and at the host boundary."""
    from .plugin_manifest import valid_package_metadata, valid_plugin_id
    if not isinstance(modules, dict):
        raise ValueError("Verified module selection is invalid")
    for name, entry in modules.items():
        if (not valid_plugin_id(name) or not isinstance(entry, dict)
                or set(entry) != {"repository", "revision", "metadata"}
                or type(entry["repository"]) is not int or entry["repository"] <= 0
                or not isinstance(entry["revision"], str)
                or not re.fullmatch("[0-9a-f]{40}", entry["revision"])):
            raise ValueError("Rebuild the approved profile with the reviewed repository ID and revision")
        item = entry["metadata"]
        if item is not None and (not valid_package_metadata(item) or item["id"] != name):
            raise ValueError("Verified module metadata is invalid")


def verified_chat_profile(directory, manifest_sha256, owner_uid, *, include_metadata=False):
    """Load each enabled package role once from the authenticated manifest."""
    modules = _verified_modules(directory, manifest_sha256, owner_uid)
    roles = tuple(modules[name]["soul"] for name in sorted(modules) if modules[name].get("soul"))
    profile = {name: tuple(module["skills"]) for name, module in modules.items()}, roles
    if include_metadata:
        return (*profile, [entry["metadata"] for entry in modules.values() if "metadata" in entry])
    return profile


def _verified_modules(directory, manifest_sha256, owner_uid):
    """Read the deployment's verified selection before native discovery runs."""
    root=validate(directory,manifest_sha256,owner_uid).parent
    manifest=json.loads((root/MANIFEST).read_bytes())
    modules=manifest.get('modules',{})
    known={entry['path'] for entry in manifest['files'] if entry['path'].endswith('/SKILL.md')}
    if not isinstance(modules,dict):
        raise ValueError('Approved module selection is invalid')
    for name,record in modules.items():
        paths=record.get('skills') if isinstance(record,dict) else None
        if (re.fullmatch(r'[a-z][a-z0-9-]{0,63}',name) is None
                or not isinstance(paths,list) or not paths or
                any(not isinstance(path,str) or path not in known or not path.startswith('skills/')
                    for path in paths)):
            raise ValueError('Approved module selection is invalid')
    return modules


def module_inventory(root, catalog):
    """Match selected pins to the enabled paths reported by the native loader."""
    manifest=json.loads((root/MANIFEST).read_bytes())
    modules=manifest.get('modules',{})
    if not isinstance(catalog,dict) or not isinstance(catalog.get('data'),list) or len(catalog['data'])!=1:
        raise ValueError('Native skill catalog is unavailable')
    entry=catalog['data'][0]
    if not isinstance(entry,dict) or entry.get('errors') or not isinstance(entry.get('skills'),list):
        raise ValueError('Native skill catalog contains discovery errors')
    known_paths={str(root/file['path']) for file in manifest['files']
                 if file['path'].startswith('skills/') and file['path'].endswith('/SKILL.md')}
    enabled=set()
    for skill in entry['skills']:
        if not isinstance(skill,dict) or skill.get('path') not in known_paths:
            raise ValueError('Native skill catalog contains an entry outside the approved profile')
        if skill.get('enabled') is True:
            enabled.add(skill['path'])
    if enabled!=known_paths:
        raise ValueError('Native discovery did not enable the complete approved skill profile')
    result={}
    for module,record in modules.items():
        paths=record.get('skills')
        if not paths or any(str(root/path) not in enabled for path in paths):
            raise ValueError(f'Native discovery did not enable every skill in {module}')
        result[module]=record['approval']['revision']
    return result
