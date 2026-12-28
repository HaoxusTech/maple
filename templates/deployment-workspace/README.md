# Maple deployment workspace

This is the shared deployment workspace. See the
[canonical repository and access map](https://github.com/HaoxusTech/maple#workspaces)
for repository ownership and publication rules. Use `AGENTS.md` for project
guidance, `.agents/skills/` for deployment skills, and the configured paths
for scripts and schedule definitions. Personal profiles and records belong in
the private workspace described by `~/private-workspace/README.md`. Selected reusable text resources are
merged to `main` after session conclusion; a deployment may also configure a
remote. Binary artifacts stay on the persistent volume, outside Git. The
worktree's Git-ignored `.maple/artifacts/` directory is for persistent binary artifacts;
`tmp/` is for temporary outputs. Verify publication content even when ignored.

At session end, a reasoned, evidence-linked retrospective is mandatory.
Preserving useful workspace knowledge and separately proposing safe reusable
skills are strongly encouraged; shared-skill proposals require human review
and merge. Propose governance changes for human review only when clearly
necessary or requested.
Make no proposal when nothing suitable is available. A development allow-all
reviewer does not enforce governance requirements or constitute an assessment.

The worker's operating guidance is in [AGENTS.md](AGENTS.md). Deployment-owned
skills live under `.agents/skills/`; installed extensions remain separate,
pinned resources. Schedule definitions are not active merely because they exist:
Maple must install and confirm them after their dependencies are published.

This repository is distinct from this deployment's protected `maple-governance`
repository. It is not the authoritative audit or transaction store. Never put
credentials, databases, runtime histories or temporary outputs in Git.
