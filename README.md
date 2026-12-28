# Maple

Maple is a Slack assistant for research, coding and private notes. Ask a
question in Slack, follow up in the same conversation, or ask Maple to
investigate a bug and prepare a pull request. Simple questions can be
answered directly. For hands-on work Maple delegates to Codex.

**Source preview.** Start with the offline check below, or try the
[standalone View demo](https://github.com/HaoxusTech/maple-plugin-view#run-locally)
for an interactive example. Read the [license](LICENSE.md) before use.

## Try an offline check

With Git and Python 3.12 installed, run these commands in a terminal.
They require no tokens, Slack workspace or model account.

```sh
git clone https://github.com/HaoxusTech/maple.git
cd maple
python -B -m unittest discover -s tests -p test_governor_schema.py
```

Look for three passing tests and `OK`. They exercise the
[decision parser](maple/governor_schema.py), including how it handles a
rejection without an explanation. They do not start a Slack agent or
verify enforcement.

## First-party plugins

The plugins are available separately under Apache 2.0. Each repository
has its own README and license.

| Plugin | Example | Where to start |
| --- | --- | --- |
| [View](https://github.com/HaoxusTech/maple-plugin-view) | Turn a table into an editable chart. | Try the standalone browser prototype with sample data. |
| [Syrup](https://github.com/HaoxusTech/maple-plugin-syrup) | Track holdings and research a company. | Read the holdings and market research skills. |
| [Chat Persona](https://github.com/HaoxusTech/maple-plugin-chat-persona) | Give Maple a consistent voice in Slack. | Explore the persona and communication guidance. |

These repositories are source snapshots. A deployment selects and enables
the plugin revisions it intends to run. Cloning a plugin does not activate it.

## Inside the runtime

- [Slack ingress](maple/slack_ingress.py) handles incoming events.
  [Identity checks](maple/slack_identity.py) associate a request with a user.
- [Chat](maple/sandbox_chat.py) handles conversation and can delegate to a
  [native worker](maple/live.py) in the Sandbox.
- [InkBox](maple/inkbox_runtime.py) connects the worker to external services.
  The design keeps integration credentials outside the worker.
- [CheckBox](maple/checkbox_service.py) handles review and audit records.
  The [development reviewer](maple/development_reviewer.py) allows requests
  without a policy assessment.

## Workspaces

The [workspace templates](templates/README.md) separate personal records,
shared deployment resources and governance requirements. Keep credentials,
deployment configuration and real user data outside the source tree.
An example policy does not establish approval for a deployment.

## Development status

Local testing has demonstrated Slack replies, delegated work, web reads
and a GitHub pull request. This snapshot has no verified fresh installation
or production deployment. The development configuration allows actions
without policy checks. Use an isolated test environment with sample data.

A working Slack deployment requires a Slack app, Codex access, PostgreSQL,
containers and deployment-specific configuration. This snapshot includes
runtime source, tests, scripts and templates. It excludes private operations
records, internal tooling, historical evidence and the original Git history.
Some integration tests and deployment scripts expect those resources.
Scheduling, multi-user recovery and governance enforcement still need
end-to-end verification.

## License and participation

Maple Core is source-available under the **Maple Community License**.
Personal use, research, education and internal business use are free.
You can build and sell independent plugins. Selling Maple or offering
its capabilities to paying customers requires a separate agreement.
[Ask about commercial terms](https://github.com/HaoxusTech/maple/issues/new?title=Commercial%20licensing)
without posting confidential details.

See the [core license](LICENSE.md), [third-party notices](THIRD_PARTY.md),
[contribution guide](CONTRIBUTING.md) and [private reporting guidance](SECURITY.md).
