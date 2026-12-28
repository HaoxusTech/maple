# Deployment repository seeds

A Maple deployment uses a shared workspace repository, a separate protected
governance requirements repository and a shared-skills repository. Copy the
contents of `deployment-workspace/` into the workspace and the contents of
`governance-requirements/` into the requirements repository. Configure the
requirements repository as the workspace submodule `governance-requirements/`
and the shared-skills repository as `.agents/shared-skills/`, with their
revisions pinned in the workspace. Deployments select the repository identities
and access policy; governance and shared-skill proposals require human review
and merge.

These are source templates, not an implemented installer: copying them creates
no repository, submodule, protection, approval, policy loading or runtime skill
discovery.

Seed the workspace `AGENTS.md`, README, ignore rules and skill directory while
preserving existing operator content on upgrades. Make deployment-owned skills
discoverable by the supported Codex runtime and keep user instructions intact.
Use the requirements seed only as an unconfigured starting point; it is not an active
or approved policy. Require a human-approved merged rules revision before use.
An optional [dummy development policy](development-governance/README.md) provides a
generic, replaceable starting point for an explicitly configured test deployment;
it does not activate itself or weaken the human-review requirement.
Keep repository identities and credentials outside the templates, and route
external repository access through the governed InkBox path.
