# Maple Agent Harness

Safe. Transparent. Accountable.

## What is this

Maple aims to let organizations configure permissions, review actions and inspect outcomes independently of the model that performs the work.

Maple is being built as a persistent personal agent: one that helps you organize tasks, remembers what you choose to share, and carries useful context across conversations.

In Slack, you can ask Maple to research a company, take a private note or investigate a bug and prepare a pull request. Read the [design](docs/human/DESIGN.md) for how Maple separates the work from its review.

## Try an offline check

With Git and Python 3.12, run the following commands without credentials.

```sh
git clone https://github.com/HaoxusTech/maple.git
cd maple
python -B -m unittest discover -s tests -p test_governor_schema.py
```

Expect three passing tests. They check how Maple reads review decisions. They do not start Slack or verify enforcement.

## First-party plugins

- [Syrup](https://github.com/HaoxusTech/maple-plugin-syrup) tracks holdings and researches companies.
- [View](https://github.com/HaoxusTech/maple-plugin-view#run-locally) turns data into editable charts and diagrams. Try its standalone demo.
- [Chat Persona](https://github.com/HaoxusTech/maple-plugin-chat-persona) defines how Maple communicates.

## Development status

Maple is a development preview. A Slack deployment needs a Slack app, Codex access, containers and PostgreSQL. The development reviewer allows every request. Use an isolated test environment with sample data. Full governance and production deployment still need verification.

## License and participation

The [public core](https://github.com/HaoxusTech/maple/blob/main/LICENSE.md) permits free personal and internal business use. Offering Maple as part of a paid product or service requires a separate written agreement. The public first-party plugins use Apache 2.0.

See the [license for this checkout](LICENSE.md), [third-party notices](https://github.com/HaoxusTech/maple/blob/main/THIRD_PARTY.md), [contribution guide](CONTRIBUTING.md) and [security guidance](SECURITY.md).
