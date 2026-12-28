# Maple design

[Maple](../../README.md) separates the model that performs work from the system that authorizes and records it. This document describes the target design. The development reviewer allows every request and performs no governance assessment.

## Our North Star

> Do I trust this AI to talk to my kid?

We prioritize safety and reliability over perceived capability. Make requests easy for the person asking. Carry forward what they already told Maple, ask for missing decisions that matter and explain what actually happened. A queued task needs a result or a clear account of what remains unresolved.

## How Maple handles a request

Suppose someone asks Maple in Slack to investigate a bug and prepare a pull request.

1. [Slack ingress](../../maple/slack_ingress.py) receives the event. The [identity check](../../maple/slack_identity.py) associates it with a verified person. Maple uses that person's existing account.
2. The [chat agent](../../maple/sandbox_chat.py) can answer a simple question directly. For the bug investigation it passes the original request to a [native worker](../../maple/live.py). The intended scope is one persistent session per person and Slack thread. A follow-up in that thread should reach the same session, even while work is in progress.
3. The worker inspects the checkout, makes changes and tests them in the Sandbox. The model chooses how to solve the problem. The harness should avoid hard-coded words or phrases that decide what the person meant or script the answer. An approved skill can supply a required procedure, a tested helper and ways to verify the result.
4. Opening a pull request changes an external system. The proposed action goes through governance review. If approved, [InkBox](../../maple/inkbox_runtime.py) uses the configured integration and returns the observed result. Maple should distinguish a successful review from a confirmed pull request.
5. Maple replies in the original conversation with the result, evidence and remaining limits. Long answers use a short preview and an alternative such as a threaded file.

Restart recovery, concurrent users and delivery after failures need verification in the deployment using them.

## Intelligence and governance

Organizations choose their own permissions, review requirements and standards. The design lets them ask three questions independently of the agent performing the task.

- **Security** — Did the agent exceed the person's permissions or expose data?
- **Factual integrity** — Which claims have evidence, and what remains uncertain?
- **Value alignment** — Did the action follow the standards selected for this deployment?

The runtime separates three responsibilities.

| Component | Responsibility |
| --- | --- |
| Sandbox | Runs chat and worker agents, tools and local workspaces. It should have no direct external network access or integration credentials. |
| InkBox | Holds integration credentials, connects to model providers and external services, and carries approved requests and results. |
| [CheckBox](../../maple/checkbox_service.py) | Reviews governed actions against an independently verified revision of the approved requirements and owns the authoritative audit record. |

Under the target policy, web searches, page reads and downloads through InkBox are audited without individual CheckBox approval. External changes and Sandbox requests to model providers require approval. CheckBox's own model calls have a narrow audited exception so that reviewing an action does not recursively require reviewing the review.

A review records whether an action is allowed, the reason for refusal when applicable and whether it could change governed state. A separate record captures what happened. An approved operation can fail or time out. A timeout can also leave its outcome uncertain.

## Workspace, skills and governance

[Workspace templates](../../templates/README.md) separate personal records, shared resources and governance requirements. Operators select plugin revisions. A person's plugin choice should never grant new permissions. A proposed skill or policy change remains a draft until an authorized person approves the exact revision.

Native sessions own their conversation history. Maple associates each request, workspace change, proposal and observed external effect with the verified person and session. The target audit store is PostgreSQL with deployment-selected retention and scoped read-only access. Credentials belong outside worker-accessible files.

## Retrospectives and shared learning

The intended end-of-session review records material decisions, reasons, evidence and unresolved questions. It runs even when automatic learning is off. A retrospective cannot replace the audit record.

People can save information explicitly. With learning off, there are no automatic learning updates. In suggestion mode a person reviews proposed changes. Governed automatic learning still follows the applicable approval requirements. Reusable skills can be proposed for human review. Learned material cannot authorize actions or replace approved policy.

## Delivery order

1. Verify a functional Slack agent, including delegated work and restart recovery.
2. Complete the governance module using deployment-selected requirements.
3. Verify audit, transparency and decision accountability against observed outcomes.

Local examples establish only the behavior they exercise. The [development reviewer](../../maple/development_reviewer.py) is for isolated testing with synthetic data.
