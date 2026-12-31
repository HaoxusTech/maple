# Install a plugin from its own repository

An author can publish the [example package](../../templates/plugin/) in a
separate Git repository. A deployment operator reviews the code and chooses
who may use it. Each person can then enable or disable the installed plugin.
There is no public registry or automatic trust in the author.

## Inspect a candidate on Linux

Run these commands in the Maple checkout with Git and Python 3.11 or newer.
Use a local repository obtained through the trusted deployment process.

```sh
repo=/absolute/path/to/studio-hours
pin=$(git -C "$repo" rev-parse 'HEAD^{commit}')
python3 -m scripts.plugin_catalog --inspect "$repo" --revision "$pin"
```

Expect one entry called **Studio Hours**. Inspection reads committed objects,
ignores working drafts and runs no plugin code. It rejects a branch name,
links, duplicate IDs, mismatched package names and missing skills. It grants
no approval. Review the actual skill instructions, scripts, dependencies,
license and any optional package role in `SOUL.md`.

To try the lifecycle offline, run the following from the same directory.
The test creates separate temporary Git repositories, simulates review
evidence and checks the original and updated profiles. It uses no accounts.

```sh
python3 -m unittest discover -s tests -p test_independent_plugins.py -v
```

## Prepare a worker that enforces approved skills

The stock worker in [first installation](FIRST_INSTALL.md) is sufficient
for the base setup only. Before configuring approved skill volumes, use
a verified development build with the approved-skills patch. The stock
archive lacks the required build manifest and policy.

On Linux x86-64, use the [runtime lock](../../config/codex.lock.json).
Set `CODEX_SOURCE` to a build-account-owned Git checkout of
[Codex](https://github.com/openai/codex) at `source_revision` and
`CODEX_ARCHIVE` to the original Linux-x86_64 release archive from the lock.
Install the pinned Rust toolchain via rustup and the native build
dependencies for that revision. Use new absolute paths outside Git for
`BUILD_DIR` and `APPROVED_PACKAGE`. The latter's parent must exist.
Run from the Maple root with Python 3.12.

```sh
python3 -m scripts.build_fixture_codex "$APPROVED_PACKAGE" \
  --source "$CODEX_SOURCE" --archive "$CODEX_ARCHIVE" \
  --build-directory "$BUILD_DIR" --output-only --approved-skills
python3 - "$APPROVED_PACKAGE" <<'PY'
from pathlib import Path
import sys
from maple.approved_skills import verify_runtime
from maple.tui import runtime_pin

verify_runtime(Path(sys.argv[1]) / "bin/codex", runtime_pin())
print("Approved worker package verified")
PY
```

Stop on either failure. Check the pinned source, official archive, patches
and package inventory before retrying. Keep the entire verified directory,
including `maple-fixture-build.json`, immutable and readable by the service.
After active work finishes, replace the first-install worker argument with
`--worker-package "$APPROVED_PACKAGE"` and keep the original chat package
with `--chat-package "$CODEX_PACKAGE"`. Use these arguments on every restart.
Package verification checks the files and policy pin. It does not certify
the build environment or prove live mount isolation.

## Prepare the user's choices

Run [the approved profile producer](../../maple/approved_skills.py) in the
trusted operator environment. Obtain the **exact** base and plugin pins from
the approved deployment workspace gitlinks. Configure a
`GitHubRequirementsReader` for each repository with its stable repository
ID, protected branch, authorized human reviewer IDs and the same audit sink.
Keep authenticated GitHub access in InkBox. A developer checkout, tag, chat
message or successful inspection cannot replace those inputs.

The following excerpt assumes the deployment supplies those readers, local
object stores, private staging directory and audit sink.

```python
from maple.approved_skills import prepare_current

base = await prepare_current(base_reader, base_repo, base_pin, staging, audit)
studio = await prepare_current(
    base_reader, base_repo, base_pin, staging, audit,
    modules={"studio-hours": (studio_reader, studio_repo, studio_pin)},
    independent={"studio-hours"},
)
```

List every independent package in `independent`. It must use a distinct ID
outside the deployment catalog and a named package under `modules/<id>/`.
The approved view contains selected skills and descriptive metadata. It
cannot add privileged tools, model routes, credentials, jobs or MCP servers
through package metadata. Existing Sandbox, InkBox, audit and applicable
CheckBox controls still apply. A new integration needs separate operator
configuration and review.

Publish each returned `directory` intact to a new immutable volume. Preserve
ownership and modes. Use the returned `manifest_sha256` and trusted producer
UID. The worker must run as a different user. Label each personal volume
with `maple.deployment` set to the deployment namespace, `maple.principal` set
to the principal's worktree ID and `maple.role=approved-skills`.

Configure the shared service with `--approved-skills-volume`,
`--approved-skills-manifest-sha256` and `--approved-skills-uid` for the
base. Add `--installed-optional-module studio-hours` and
`--approved-skill-profiles PATH`. At that trusted host path, map each
eligible verified email to its own array of volumes.

```json
{
  "alex@example.org": [
    {
      "volume": "alex-studio-v1",
      "manifest_sha256": "<studio.manifest_sha256>",
      "uid": 0
    }
  ]
}
```

Before switching Slack, check the base and every configured volume with the
candidate image. Use each volume's recorded digest and owner UID. Set
`sandbox_user` to the deployment's non-root sandbox UID and GID pair.

```sh
docker run --rm --pull=never --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --user "$sandbox_user" \
  --mount "type=volume,source=$volume,target=/approved-skills,readonly,volume-nocopy" \
  --entrypoint python3 "$candidate" -B -c '
import sys
from maple.approved_skills import verified_profile_catalog
print(sorted(verified_profile_catalog("/approved-skills", sys.argv[1], int(sys.argv[2]))))
' "$manifest_sha256" "$owner_uid"
```

Check that each command exits successfully and prints the intended module
names. On failure keep the running service, rebuild incompatible profiles
from reviewed pins and repeat the check. Older profiles may lack the
repository ID. Never infer that ID from a plugin name or edit a signed-off
snapshot in place.

Use one volume per permitted nonempty combination, keeping the same base
and a consistent pin for every shared plugin. Preserve other accounts and
combinations. The empty selection uses the base. Apply the configuration
while idle. Verify that the eligible account can list and enable Studio
Hours, then check the next runtime discovers the approved skill and can
answer a question about the fictional studio. Check an ineligible account
cannot switch it on. Repeat after restarting the service.

## Update, roll back or remove

* **Update** by reviewing the new pin and preparing fresh volumes for
  affected combinations. Preserve the previous volumes, digests and host
  configuration. An unapproved pin or a missing combination must stop the
  change. Never overwrite a mounted snapshot.
* **Roll back** while idle by restoring the previous trusted configuration
  and still-authorized immutable volumes. Verify the old skill and metadata
  return. A revoked approval requires a new review.
* **Disable** through the person's plugin choice. Verify the next idle
  runtime omits the skill and any operator-configured plugin jobs stop.
  In-flight work keeps its existing mount until completion.
* **Remove** by disabling the plugin first, then withdrawing all affected
  personal volumes from the configuration and retiring its optional flag
  when no account uses it. Keep the default and unrelated choices. Check
  pending jobs and user data after restart. Removing a profile does not
  delete stored records, holdings, worktrees or selection history.

The local tests cover temporary repositories and profile behavior. They
do not establish a live Slack conversation, mounted-volume isolation,
production scheduling or recovery of real account data.
