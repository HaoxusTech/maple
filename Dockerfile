FROM ubuntu:24.04@sha256:68ee22004a9109b44973313b02ff7b1de250f1de0f5ecb628d73f579aaff33ac AS base

ENV DEBIAN_FRONTEND=noninteractive PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates cron curl wget git jq poppler-utils python3 python-is-python3 python3-aiohttp python3-pyte python3-pil python3-venv python3-yaml tzdata w3m \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10000 maple \
    && install -d -o 10000 -g 10000 -m 0700 /workspace /conversation
RUN (printf '%s\n' 'maple-system-v1 ubuntu:24.04@sha256:68ee22004a9109b44973313b02ff7b1de250f1de0f5ecb628d73f579aaff33ac'; \
     dpkg-query -W -f='${binary:Package}=${Version}\n' | LC_ALL=C sort) \
    | sha256sum | cut -d' ' -f1 > /opt/maple-system-base.sha256
WORKDIR /opt/maple
COPY config/slack-sdk-qualification.txt config/slack-sdk-qualification.txt
COPY config/audit-crypto-qualification.txt config/audit-crypto-qualification.txt
COPY config/postgres-qualification.txt config/postgres-qualification.txt
COPY config/mcp-qualification.txt config/mcp-qualification.txt
COPY config/web-http2-qualification.txt config/web-http2-qualification.txt
RUN python3 -m venv --system-site-packages /opt/maple-venv \
    && /opt/maple-venv/bin/pip install --no-cache-dir --only-binary=:all: --require-hashes \
       -r config/slack-sdk-qualification.txt -r config/audit-crypto-qualification.txt \
       -r config/postgres-qualification.txt -r config/web-http2-qualification.txt -r config/mcp-qualification.txt
ENV PATH="/opt/maple-venv/bin:$PATH"
COPY README.md README.md
COPY templates/private-workspace/README.md templates/private-workspace/README.md
COPY config/codex.lock.json config/codex.lock.json
COPY config/plugin-manifest.json config/plugin-manifest.json
COPY docs/agent/SCHEDULED_ALERTS.md docs/agent/SCHEDULED_ALERTS.md
COPY config/*postgres.sql config/
COPY config/checkbox-history-key.sql config/checkbox-history-not-applied-key.sql config/checkbox-history-indexes.sql config/
COPY scripts/bootstrap_postgres.py scripts/bootstrap_postgres.py
COPY scripts/install_checkbox_history_indexes.py scripts/install_checkbox_history_indexes.py
COPY scripts/migrate_shared_slack_postgres.py scripts/migrate_shared_slack_postgres.py
COPY scripts/run_checkbox_service.py scripts/run_checkbox_service.py
COPY scripts/run_checkbox_postgres_audit.py scripts/run_checkbox_postgres_audit.py
COPY scripts/run_chatgpt_plan_gateway.py scripts/run_chatgpt_plan_gateway.py
COPY scripts/run_cgroup_handoff.py scripts/run_cgroup_handoff.py
COPY scripts/run_event_collector.py scripts/run_event_collector.py
COPY scripts/run_inkbox_service.py scripts/run_inkbox_service.py
COPY scripts/run_governance_agent_model_bridge.py scripts/run_governance_agent_model_bridge.py
COPY scripts/run_governance_agent_service.py scripts/run_governance_agent_service.py
COPY scripts/run_gh_executor_service.py scripts/run_gh_executor_service.py
COPY scripts/run_model_bridge.py scripts/run_model_bridge.py
COPY scripts/run_sandbox_service.py scripts/run_sandbox_service.py
COPY scripts/run_shared_slack_service.py scripts/run_shared_slack_service.py
COPY scripts/run_worker_service.py scripts/run_worker_service.py
COPY scripts/run_mapped_worker.py scripts/run_mapped_worker.py
COPY scripts/github_api.py scripts/github_api.py
COPY scripts/gh_cli.py scripts/gh_cli.py
COPY scripts/web_read.py scripts/web_read.py
COPY scripts/session_event.py scripts/session_event.py
COPY scripts/apt.py scripts/apt.py
COPY scripts/submodule_init.py scripts/submodule_init.py
COPY scripts/ensure_local_submodules.py scripts/ensure_local_submodules.py
COPY scripts/decision_note.py scripts/decision_note.py
COPY scripts/governance_history.py scripts/governance_history.py
COPY scripts/governance_evidence.py scripts/governance_evidence.py
COPY scripts/github_publish.py scripts/github_publish.py
COPY scripts/local_git_propose.py scripts/local_git_propose.py
COPY scripts/workspace_main_publish.py scripts/workspace_main_publish.py
COPY scripts/maple-github /usr/bin/maple-github
COPY scripts/maple-gh /usr/bin/gh
COPY scripts/maple-web /usr/bin/maple-web
COPY scripts/maple-event.sh /usr/bin/maple-event
COPY scripts/maple-apt.sh /usr/bin/maple-apt
COPY scripts/maple-submodule /usr/bin/maple-submodule
COPY scripts/maple-decision-note /usr/bin/maple-decision-note
COPY scripts/maple-audit-history /usr/bin/maple-audit-history
COPY scripts/maple-review-evidence /usr/bin/maple-review-evidence
COPY scripts/maple-github-publish /usr/bin/maple-github-publish
COPY scripts/maple-workspace-publish /usr/bin/maple-workspace-publish
COPY scripts/maple-sandbox /usr/bin/maple-sandbox
RUN ln -s /opt/maple/scripts/local_git_propose.py /usr/bin/maple-local-git \
    && chmod 0755 /usr/bin/gh /usr/bin/maple-github /usr/bin/maple-web /usr/bin/maple-event /usr/bin/maple-apt /usr/bin/maple-submodule /usr/bin/maple-decision-note /usr/bin/maple-audit-history /usr/bin/maple-review-evidence /usr/bin/maple-github-publish /usr/bin/maple-local-git /usr/bin/maple-workspace-publish /usr/bin/maple-sandbox \
    && chmod 0755 /opt/maple/scripts/apt.py \
    && install -d -m 0755 /opt/maple/bin \
    && for command in apt apt-get maple-apt pip pip3 npm npx; do ln -s ../scripts/apt.py "/opt/maple/bin/$command"; done
USER maple

FROM base AS runtime
COPY maple/ maple/
USER root
RUN python3 -m compileall -q maple
USER maple
CMD ["python3", "-m", "scripts.run_worker_service", "--help"]

# Both roles use the same committed build context. Only InkBox receives Git.
FROM runtime AS sandbox
ARG MAPLE_REVISION
LABEL org.opencontainers.image.revision=$MAPLE_REVISION maple.role=sandbox

FROM base AS deployment-source
ARG MAPLE_REVISION
USER root
COPY .maple-source.bundle /tmp/source.bundle
RUN git clone --quiet --no-checkout /tmp/source.bundle /opt/maple-source \
    && git -C /opt/maple-source checkout --quiet --detach "$MAPLE_REVISION" \
    && test "$(git -C /opt/maple-source rev-parse HEAD)" = "$MAPLE_REVISION" \
    && git -C /opt/maple-source remote remove origin \
    && chmod -R a-w /opt/maple-source
FROM base AS deployment
ARG MAPLE_REVISION
ARG MAPLE_SANDBOX_IMAGE
LABEL maple.sandbox-image=$MAPLE_SANDBOX_IMAGE
COPY --from=deployment-source /opt/maple-source /opt/maple-source
USER root
RUN git config --system --add safe.directory /opt/maple-source \
    && test -n "$MAPLE_SANDBOX_IMAGE" && printf '%s\n' "$MAPLE_SANDBOX_IMAGE" > /etc/maple-sandbox-image \
    && ln -s /opt/maple-source/maple /opt/maple/maple
USER maple
CMD ["python3", "-m", "scripts.run_worker_service", "--help"]
ENV MAPLE_REVISION=$MAPLE_REVISION
LABEL org.opencontainers.image.revision=$MAPLE_REVISION

FROM runtime AS qualification
COPY config/terminal-viewer.lock.json config/terminal-fit.lock.json config/
COPY tests/ tests/
COPY scripts/ scripts/
USER root
RUN chmod 0755 /opt/maple/scripts/apt.py
USER maple
CMD ["python3", "-m", "unittest", "discover", "-s", "tests", "-v"]

FROM qualification AS terminal-multiplexer-qualification
USER root
RUN apt-get update && apt-get install -y --no-install-recommends tmux=3.4-1ubuntu0.2 && rm -rf /var/lib/apt/lists/*
USER maple

# Keep the default image equivalent to the explicit runtime target.
FROM runtime AS runtime-default
