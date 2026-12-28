"""Read and correlate retained evidence for isolated Slack qualifications."""

import base64
import hashlib
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

import asyncpg

from maple.inkbox_files import _open_in_root
from maple.local_git_repository import ReadOnlyGitRepository
from maple.postgres_config import postgres_dsn
from maple.receipt_storage import payload_digest
from maple.slack_ingress import extract
from maple.development_reviewer import SNAPSHOT
from maple.governance_requirements_reference import RequirementsReference
from maple.local_requirements_identity import VerifiedLocalRequirements
from maple.session_audit_history import (
    _SCOPED_SCAN,
    _MEDIATION_SCAN,
    _MEDIATION_TYPES,
    _event,
    _unwrap,
    _trusted_uid,
    _mediation_event,
    _validated_mediation_events,
    _READER_CHECK,
    _validate_worker_tool_chunks,
)
from maple.trusted_secret import read_private_bytes, read_secret
from maple.worker_transport import _json
from scripts.qualification_git import _text as verified_git_text


_MAX_SKILL = 64 * 1024
_CONFIG_FIELDS = {
    "state_dsn_file",
    "audit_dsn_file",
    "workspace_git",
    "workspace_root",
    "repository_owner_uid",
    "inkbox_uid",
    "checkbox_uid",
    "workspace_name",
    "governance_name",
    "skills_name",
    "allow_insecure_loopback_fixture",
}


@dataclass(frozen=True)
class Configuration:
    state_dsn_file: str
    audit_dsn_file: str
    workspace_git: str
    workspace_root: str
    repository_owner_uid: int
    inkbox_uid: int
    checkbox_uid: int
    workspace_name: str
    governance_name: str
    skills_name: str
    allow_insecure_loopback_fixture: bool
    allow_all_rules: dict | None = None
    skills_git: str | None = None

    @classmethod
    def load(cls, path):
        value = _json(read_private_bytes(path, limit=8192))
        if (
            not isinstance(value, dict)
            or not _CONFIG_FIELDS <= set(value)
            or bool(set(value) - _CONFIG_FIELDS - {"allow_all_rules", "skills_git"})
            or ("skills_git" in value and (not isinstance(value["skills_git"], str) or not value["skills_git"]))
            or any(
                type(value[key]) is not int or value[key] < 0
                for key in ("repository_owner_uid", "inkbox_uid", "checkbox_uid")
            )
            or any(
                not isinstance(value[key], str) or not value[key]
                for key in (
                    "state_dsn_file",
                    "audit_dsn_file",
                    "workspace_git",
                    "workspace_root",
                )
            )
            or type(value["allow_insecure_loopback_fixture"]) is not bool
            or any(
                not isinstance(value[key], str)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}", value[key])
                or ".." in value[key]
                for key in ("workspace_name", "governance_name", "skills_name")
            )
            or len(
                {
                    value[key].casefold()
                    for key in ("workspace_name", "governance_name", "skills_name")
                }
            )
            != 3
        ):
            raise ValueError("Invalid qualification checker configuration")
        rules = value.get("allow_all_rules")
        if rules is not None and (
            not isinstance(rules, dict)
            or set(rules) != {"revision", "identity"}
            or not isinstance(rules["revision"], str)
            or re.fullmatch(r"[0-9a-f]{40}", rules["revision"]) is None
            or not isinstance(rules["identity"], str)
            or re.fullmatch(r"[0-9a-f]{64}", rules["identity"]) is None
        ):
            raise ValueError("Invalid expected local rules identity")
        for key in ("state_dsn_file", "audit_dsn_file", "workspace_git", "workspace_root") + (
            ("skills_git",) if "skills_git" in value else ()
        ):
            path = Path(value[key])
            if not path.is_absolute() or ".." in path.parts:
                raise ValueError("Invalid configured path")
        root = Path(value["workspace_root"])
        info = root.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or root.resolve(strict=True) != root
            or not os.statvfs(root).f_flag & os.ST_RDONLY
        ):
            raise ValueError("The workspace must be mounted read-only")
        return cls(**value)

    def expected_rules(self):
        if self.allow_all_rules is None:
            return SNAPSHOT.revision, None
        return self.allow_all_rules["revision"], self.allow_all_rules["identity"]


def require(condition, why):
    if not condition:
        raise ValueError(why)


def decoded(value):
    return base64.b64decode(value, validate=True)


def obj(raw):
    result = _json(raw if isinstance(raw, bytes) else raw.encode("utf-8"))
    require(isinstance(result, dict), "expected an object")
    return result


async def connect(path, *, fixture):
    dsn = postgres_dsn(read_secret(path), allow_insecure_loopback_fixture=fixture)
    return await asyncpg.connect(
        dsn,
        timeout=10,
        command_timeout=15,
        server_settings={"application_name": "maple-qualification-audit"},
    )


async def require_read_only(state, audit):
    """Refuse roles that can alter the authoritative state or audit tables."""
    expected = {
        ("maple_slack_receipts", name)
        for name in ("requests", "observations", "message_ids", "identity")
    }
    expected |= {
        ("maple_session_ledger", name)
        for name in ("native_user_sessions", "audit_scopes", "events")
    }
    role = await state.fetchrow("""
        SELECT r.rolsuper,r.rolbypassrls,r.rolcreaterole,r.rolcreatedb,r.rolreplication,
               has_database_privilege(current_user,d.oid,'CREATE') AS database_create,
               pg_has_role(current_user,d.datdba,'MEMBER') AS owns_database
        FROM pg_catalog.pg_roles r JOIN pg_catalog.pg_database d ON d.datname=current_database()
        WHERE r.rolname=current_user
    """)
    schemas = await state.fetch(
        """
        SELECT nspname,has_schema_privilege(current_user,oid,'USAGE') AS usage,
               has_schema_privilege(current_user,oid,'CREATE') AS create_schema,
               pg_has_role(current_user,nspowner,'MEMBER') AS owns
        FROM pg_catalog.pg_namespace WHERE nspname=ANY($1::text[])
    """,
        ["maple_slack_receipts", "maple_session_ledger"],
    )
    tables = await state.fetch(
        """
        SELECT n.nspname,c.relname,c.relkind::text AS kind,
               pg_has_role(current_user,c.relowner,'MEMBER') AS owns,
               has_table_privilege(current_user,c.oid,'SELECT') AS can_select,
               has_any_column_privilege(current_user,c.oid,'INSERT') AS can_insert,
               has_any_column_privilege(current_user,c.oid,'UPDATE') AS can_update,
               has_table_privilege(current_user,c.oid,'DELETE') AS can_delete,
               has_table_privilege(current_user,c.oid,'TRUNCATE') AS can_truncate,
               has_table_privilege(current_user,c.oid,'TRIGGER') AS can_trigger
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE (n.nspname='maple_slack_receipts' AND c.relname=ANY($1::text[]))
           OR (n.nspname='maple_session_ledger' AND c.relname=ANY($2::text[]))
    """,
        ["requests", "observations", "message_ids", "identity"],
        ["native_user_sessions", "audit_scopes", "events"],
    )
    require(
        role is not None
        and not any(
            role[key]
            for key in (
                "rolsuper",
                "rolbypassrls",
                "rolcreaterole",
                "rolcreatedb",
                "rolreplication",
                "database_create",
                "owns_database",
            )
        ),
        "state role is not read-only",
    )
    require(
        {row["nspname"] for row in schemas}
        == {"maple_slack_receipts", "maple_session_ledger"}
        and all(
            row["usage"] and not row["create_schema"] and not row["owns"]
            for row in schemas
        ),
        "state schemas are not read-only",
    )
    require(
        {(row["nspname"], row["relname"]) for row in tables} == expected
        and all(
            row["kind"] == "r"
            and row["can_select"]
            and not any(
                row[key]
                for key in (
                    "owns",
                    "can_insert",
                    "can_update",
                    "can_delete",
                    "can_truncate",
                    "can_trigger",
                )
            )
            for row in tables
        ),
        "state tables are not read-only",
    )
    audit_role = await audit.fetchrow(_READER_CHECK)
    require(
        audit_role is not None
        and audit_role["schema_usage"]
        and audit_role["can_select"]
        and not any(
            audit_role[key]
            for key in (
                "schema_create",
                "can_insert",
                "can_update",
                "can_update_column",
                "can_delete",
                "can_truncate",
                "can_trigger",
                "owns_table",
                "superuser",
                "bypass_rls",
            )
        ),
        "audit role is not read-only",
    )
    audit_extra = await audit.fetchrow("""
        SELECT has_any_column_privilege(current_user,c.oid,'INSERT') AS can_insert_column,
               pg_has_role(current_user,n.nspowner,'MEMBER') AS owns_schema,
               has_database_privilege(current_user,d.oid,'CREATE') AS database_create,
               pg_has_role(current_user,d.datdba,'MEMBER') AS owns_database,
               r.rolcreaterole,r.rolcreatedb,r.rolreplication
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        JOIN pg_catalog.pg_roles r ON r.rolname=current_user
        JOIN pg_catalog.pg_database d ON d.datname=current_database()
        WHERE n.nspname='maple_checkbox_audit' AND c.relname='observations' AND c.relkind='r'
    """)
    require(
        audit_extra is not None
        and not any(
            audit_extra[key]
            for key in (
                "can_insert_column",
                "owns_schema",
                "database_create",
                "owns_database",
                "rolcreaterole",
                "rolcreatedb",
                "rolreplication",
            )
        ),
        "audit role is not read-only",
    )


def audit_event(row, principal, session, inkbox_uid):
    raw = bytes(row["raw"])
    require(
        row["kind"] == "checkbox_observation"
        and _trusted_uid(row["kind"], raw) == inkbox_uid,
        "untrusted session event",
    )
    kind, content = _unwrap(row["kind"], raw)
    event = _event(
        row["sequence"], kind, content, principal=principal, session_id=session
    )
    require(event is not None, "wrong session")
    return event


async def input_for(
    state, audit, transcript, turn, principal, session, bot, inkbox_uid
):
    rows = await state.fetch(
        "SELECT r.event_id,r.state,r.payload_sha256,o.raw_frame,m.user_sequence "
        "FROM maple_slack_receipts.requests r JOIN maple_slack_receipts.observations o ON o.sequence=r.first_observation "
        "JOIN maple_slack_receipts.message_ids m ON m.event_id=r.event_id "
        "WHERE m.user_id=$1 AND position($2::bytea IN o.raw_frame)>0 LIMIT 33",
        transcript["user"],
        turn["ts"].encode(),
    )
    require(len(rows) <= 32, "Slack receipt search exceeds limit")
    matches = []
    for row in rows:
        raw = bytes(row["raw_frame"])
        request = extract(raw, team_id=transcript["team"], bot_id=bot)
        if (
            request is not None
            and request.message_ts == turn["ts"]
            and request.channel_id == transcript["channel"]
            and request.user_id == transcript["user"]
            and request.text == turn["human"]
        ):
            require(
                row["state"] == "confirmed"
                and row["payload_sha256"] == payload_digest(raw),
                "Slack receipt is unconfirmed",
            )
            matches.append((row, request))
    require(len(matches) == 1, "Slack receipt is absent or ambiguous")
    row, request = matches[0]
    ledger = await state.fetchrow(
        "SELECT session_id,kind,raw,state,audit_sequence FROM maple_session_ledger.events "
        "WHERE principal=$1 AND event_key=$2",
        principal,
        "user:" + request.event_id,
    )
    require(
        ledger is not None
        and ledger["session_id"] == session
        and ledger["kind"] == "session_chat_message"
        and ledger["state"] == "delivered"
        and type(ledger["audit_sequence"]) is int,
        "session ledger is incomplete",
    )
    stored = obj(bytes(ledger["raw"]))
    expected = turn["human"].encode()
    require(
        stored.get("principal") == principal
        and stored.get("session_id") == session
        and stored.get("message_id") == request.event_id
        and stored.get("role") == "user"
        and decoded(stored["text_base64"]) == expected,
        "ledger message differs",
    )
    observation = await audit.fetchrow(
        "SELECT sequence,kind,raw FROM maple_checkbox_audit.observations WHERE sequence=$1",
        ledger["audit_sequence"],
    )
    require(observation is not None, "audit message is missing")
    event = audit_event(observation, principal, session, inkbox_uid)
    require(
        decoded(obj(bytes(observation["raw"]))["raw_base64"]) == bytes(ledger["raw"])
        and event.event_id == request.event_id
        and event.role == "user"
        and event.content == expected,
        "audit message differs",
    )
    return {
        "session_id": session,
        "message_ts": turn["ts"],
        "thread_ts": request.thread_ts,
        "text_sha256": hashlib.sha256(expected).hexdigest(),
        "sequence": event.sequence,
        "event_id": request.event_id,
        "user_sequence": row["user_sequence"],
    }


async def scoped(audit, principal, session, low, high, types, inkbox_uid):
    cursor = low
    result = []
    scanned = 0
    while cursor < high:
        rows = await audit.fetch(
            _SCOPED_SCAN, cursor, high, types, 128, principal, session
        )
        if not rows:
            break
        scanned += len(rows)
        require(scanned <= 2048, "scope scan exceeds limit")
        for row in rows:
            cursor = row["sequence"]
            require(not row["invalid"], "invalid scoped audit candidate")
            raw = bytes(row["raw"])
            if (
                row["kind"] != "checkbox_observation"
                or _trusted_uid(row["kind"], raw) != inkbox_uid
            ):
                continue
            kind, content = _unwrap(row["kind"], raw)
            event = _event(
                row["sequence"], kind, content, principal=principal, session_id=session
            )
            if event is not None:
                result.append(event)
        if len(rows) < 128:
            break
    return result


async def groups(audit, principal, session, thread, low, high, inkbox_uid):
    cursor = low
    rows = []
    while cursor < high:
        page = await audit.fetch(
            _MEDIATION_SCAN,
            cursor,
            high,
            sorted(_MEDIATION_TYPES),
            str(inkbox_uid),
            thread,
            128,
        )
        if not page:
            break
        rows.extend(page)
        cursor = page[-1]["sequence"]
        require(len(rows) <= 2048, "mediation scan exceeds limit")
        if len(page) < 128:
            break
    owners = {}
    events = [
        _mediation_event(
            r["sequence"],
            r["observed_ns"],
            bytes(r["raw"]),
            principal=principal,
            session_id=session,
            native_session_id=thread,
            inkbox_uid=inkbox_uid,
            owners=owners,
        )
        for r in rows
    ]
    selected = _validated_mediation_events(events, principal=principal)
    result = {}
    for event in selected:
        _, kind, identifier = event.event_id.split(":", 2)
        result.setdefault(identifier, {})[kind] = event
    return result


async def confirmed(audit, group, identifier, config):
    require(
        all(
            k in group for k in ("agent_request", "checkbox_decision", "effect_result")
        ),
        "action has no complete outcome",
    )
    request, decision, outcome = (
        group[k] for k in ("agent_request", "checkbox_decision", "effect_result")
    )
    raw_request = obj(request.content)
    value = obj(decoded(raw_request["request_base64"]))
    d = obj(decision.content)
    observed = obj(decoded(obj(outcome.content)["raw_base64"]))
    revision, identity = config.expected_rules()
    require(
        d["decision"] is True
        and d["mutating"] is True
        and d["rules_revision"] == revision
        and d["requirements_identity"] == identity,
        "unexpected review",
    )
    kinds = ["development_allow_all_decision"]
    if identity is not None:
        kinds.append("checkbox_request")
    rows = await audit.fetch(
        "SELECT sequence,kind,raw FROM maple_checkbox_audit.observations "
        "WHERE sequence>$1 AND sequence<$2 AND kind='checkbox_observation' "
        "AND (convert_from(raw,'UTF8')::json)->>'kind'=ANY($3::text[]) ORDER BY sequence LIMIT 257",
        request.sequence,
        decision.sequence,
        kinds,
    )
    require(len(rows) <= 256, "reviewer mode search exceeded limit")
    matches = []
    references = []
    for row in rows:
        raw = bytes(row["raw"])
        envelope = obj(raw)
        uid = _trusted_uid(row["kind"], raw)
        if envelope["kind"] == "checkbox_request" and uid == config.inkbox_uid:
            review = obj(decoded(envelope["raw_base64"]))
            if review.get("request_id") != identifier:
                continue
            reference = RequirementsReference.from_value(
                review.get("requirements_reference")
            )
            require(
                set(review)
                == {
                    "request_id", "digest", "rules_revision", "requirements_identity",
                    "requirements_reference", "native_session_id",
                }
                and isinstance(reference.approval, VerifiedLocalRequirements)
                and reference.approval.repository == config.governance_name
                and reference.revision == revision
                and reference.digest() == identity
                and review.get("requirements_identity") == identity
                and review.get("rules_revision") == revision
                and review.get("digest") == d["digest"]
                and review.get("native_session_id") == d["native_session_id"],
                "local requirements reference differs",
            )
            references.append(row["sequence"])
        elif (
            envelope["kind"] == "development_allow_all_decision"
            and uid == config.checkbox_uid
        ):
            mode = obj(decoded(envelope["raw_base64"]))
            if mode.get("request_id") != identifier:
                continue
            require(
                mode
                == {
                    "request_id": identifier,
                    "digest": d["digest"],
                    "mode": "development_allow_all",
                    "decision": True,
                    "mutating": True,
                    "mutation_classification": "conservative_unknown",
                },
                "reviewer mode differs",
            )
            matches.append(row["sequence"])
    require(len(matches) == 1, "reviewer mode is missing or ambiguous")
    if identity is not None:
        require(
            len(references) == 1 and references[0] < matches[0],
            "local requirements reference is missing, ambiguous or out of order",
        )
    return (
        value,
        observed,
        {
            "session_id": d["native_session_id"],
            "request_id": identifier,
            "decision": True,
            "mutating": True,
            "outcome": "confirmed",
            "requirements_revision": d["rules_revision"],
            "requirements_identity": d["requirements_identity"],
            "request_sequence": request.sequence,
            "mode_sequence": matches[0],
            "decision_sequence": decision.sequence,
            "outcome_sequence": outcome.sequence,
        },
    )


def operation(group):
    if "agent_request" not in group:
        return {}
    try:
        return obj(decoded(obj(group["agent_request"].content)["request_base64"]))
    except Exception:
        return {}


async def find_action(audit, items, match, config):
    candidates = [
        (identifier, group)
        for identifier, group in items.items()
        if match(operation(group))
    ]
    require(len(candidates) == 1, "action is absent or ambiguous")
    identifier, group = candidates[0]
    value, observed, evidence = await confirmed(audit, group, identifier, config)
    return identifier, value, observed, evidence


def actual_file(root, path):
    """Read a bounded workspace file without following a link out of the mount."""
    directory = opened = reader = None
    try:
        directory = os.open(
            root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        )
        opened = _open_in_root(directory, "/" + path)
        before = os.fstat(opened)
        require(
            stat.S_ISREG(before.st_mode) and 0 < before.st_size <= _MAX_SKILL,
            "referenced skill is unavailable",
        )
        reader = os.open(
            "/proc/self/fd/" + str(opened), os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK
        )
        content = bytearray()
        while len(content) <= _MAX_SKILL:
            chunk = os.read(reader, min(8192, _MAX_SKILL + 1 - len(content)))
            if not chunk:
                break
            content.extend(chunk)
        after = os.fstat(reader)
        require(
            len(content) == before.st_size
            and (
                before.st_dev,
                before.st_ino,
                before.st_size,
                before.st_mtime_ns,
                before.st_ctime_ns,
            )
            == (
                after.st_dev,
                after.st_ino,
                after.st_size,
                after.st_mtime_ns,
                after.st_ctime_ns,
            ),
            "referenced skill changed during capture",
        )
        return bytes(content)
    finally:
        for descriptor in (reader, opened, directory):
            if descriptor is not None:
                os.close(descriptor)


def tool_records(events):
    """Reassemble native observations after the production scope/chunk checks."""
    _validate_worker_tool_chunks(events)
    grouped = {}
    for event in events:
        if event.category != "tool" or not event.event_id.startswith("worker-tool:"):
            continue
        chunk = obj(event.content)
        group = grouped.setdefault(chunk["worker_event_id"], {"parts": {}, "sequences": []})
        group["parts"][chunk["offset"]] = decoded(chunk["data_base64"])
        group["sequences"].append(event.sequence)
    records = []
    for identifier, group in grouped.items():
        raw = b"".join(group["parts"][offset] for offset in sorted(group["parts"]))
        value = obj(raw)
        records.append({"worker_event_id": identifier, "sequences": group["sequences"],
                        "sha256": hashlib.sha256(raw).hexdigest(), "event": value["event"]})
    return records


def successful_commands(records):
    result = []
    for record in records:
        event = record["event"]
        item = event.get("params", {}).get("item", {})
        if (event.get("method") == "item/completed" and item.get("type") == "commandExecution"
                and item.get("exitCode") == 0):
            result.append(item)
    return result


def resolve_git_skill_reference(config, workspace_repo, text, items):
    """Resolve a named skill revision without implying approval or use."""
    match = re.fullmatch(
        re.escape(config.skills_name) + r" ([0-9a-f]{40}|[0-9a-f]{64}):(skills/[A-Za-z0-9._/-]+/SKILL\.md)",
        text,
    )
    require(match is not None, "invalid shared skill reference")
    revision, path = match.groups()
    require(all(part not in ("", ".", "..") for part in path.split("/")), "invalid shared skill path")
    require(config.skills_git is not None, "shared skill Git is not configured")
    skills = ReadOnlyGitRepository(config.skills_git, owner_uid=config.repository_owner_uid)
    require(not os.path.samefile(skills.repository, workspace_repo.repository),
            "shared skill repository matches workspace")
    content = verified_git_text(skills, revision, path).encode("utf-8")
    require(bool(content), "referenced skill file is empty")
    read_in_window = any(
        isinstance(item.get("command"), str) and path in item["command"]
        and isinstance(item.get("aggregatedOutput"), str)
        and item["aggregatedOutput"].encode("utf-8") == content
        for item in items
    )
    return {"source": "skills_git", "revision": revision, "path": path,
            "sha256": hashlib.sha256(content).hexdigest(),
            "read_during_story": read_in_window, "approval": "not established"}


async def resolve_references(
    state,
    audit,
    note,
    transcript,
    principal,
    session,
    bot,
    workspace,
    publication,
    activities,
    pubs,
    repo,
    config,
):
    result = []
    details = {}
    require(all(event.principal == principal and event.session_id == session for event in activities),
            "retrospective activity has a different scope")
    records = tool_records(activities)
    items = successful_commands(records)
    refs = {ref for decision in note["decisions"] for ref in decision["evidence"]}
    for ref in sorted(refs):
        text = ref.strip()
        uids = re.findall(r"\bu-(\d{4,})\b", text, re.I)
        sequences = re.findall(r"\b(?:audit(?:\s+(?:sequence|record))?|sequence)\s*[:#]?\s*([1-9]\d*)\b", text, re.I)
        if sequences:
            candidates = {event.sequence: event for event in activities}
            for group in pubs.values():
                candidates.update((event.sequence, event) for event in group.values())
            located = []
            for number in sequences:
                sequence = int(number)
                event = candidates.get(sequence)
                if event is not None:
                    require(event.principal == principal and event.session_id == session,
                            "referenced audit record has a different scope")
                    located.append({"sequence": sequence, "category": event.category,
                                    "event_id": event.event_id, "sha256": hashlib.sha256(event.content).hexdigest()})
                else:
                    require(sequence == publication.get("mode_sequence"), "referenced audit record is unavailable")
                    located.append({"sequence": sequence, "source": "confirmed_publication_review_mode",
                                    "request_id": publication["request_id"]})
            details[ref] = {"source": "scoped_audit", "records": located,
                            "limitation": "Locatable observed content does not establish the truth of its claims."}
        elif uids:
            for uid in uids:
                row = await state.fetchrow(
                    "SELECT r.event_id,o.raw_frame FROM maple_slack_receipts.message_ids m "
                    "JOIN maple_slack_receipts.requests r ON r.event_id=m.event_id "
                    "JOIN maple_slack_receipts.observations o ON o.sequence=r.first_observation "
                    "WHERE m.user_id=$1 AND m.user_sequence=$2",
                    transcript["user"],
                    int(uid),
                )
                require(row is not None, "referenced user message is missing")
                request = extract(
                    bytes(row["raw_frame"]), team_id=transcript["team"], bot_id=bot
                )
                require(request is not None, "referenced user request is invalid")
                await input_for(
                    state,
                    audit,
                    transcript,
                    {"ts": request.message_ts, "human": request.text},
                    principal,
                    session,
                    bot,
                    config.inkbox_uid,
                )
        elif text.startswith(config.skills_name + " "):
            details[ref] = resolve_git_skill_reference(config, repo, text, items)
        elif workspace["path"] in text:
            hashes = re.findall(r"\b(?:[0-9a-f]{40}|[0-9a-f]{64})\b", text)
            require(all(sha == workspace["head"] for sha in hashes), "referenced workspace commit differs")
            require(
                workspace["passed"]
                and repo._git(
                    "cat-file", "-e", workspace["head"] + ":" + workspace["path"]
                )[0]
                == 0,
                "workspace path is missing",
            )
        elif re.search(r"\b[0-9a-f]{40,64}\b", text):
            sha = re.search(r"\b[0-9a-f]{40,64}\b", text).group()
            require(sha == workspace["head"], "referenced commit differs")
            repo._git("cat-file", "-e", sha + "^{commit}")
        elif re.search(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", text
        ):
            identifier = re.search(
                r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", text
            ).group()
            native = [record for record in records if record["worker_event_id"] == identifier]
            if native:
                details[ref] = {"source": "scoped_native_observation",
                                **{key: native[0][key] for key in ("worker_event_id", "sequences", "sha256")}}
            elif identifier != publication["request_id"]:
                require(
                    identifier in pubs,
                    "referenced action differs",
                )
                fetch, observed, evidence = await confirmed(
                    audit, pubs[identifier], identifier, config
                )
                require(
                    fetch.get("operation") == "local_git_fetch",
                    "referenced fetch differs",
                )
                details[ref] = {"source": "scoped_mediation", **evidence}
        elif text.startswith(".agents/") and text.endswith("/SKILL.md"):
            require(".." not in Path(text).parts, "unsafe skill reference")
            source = actual_file(config.workspace_root, text)
            source.decode("utf-8")
            require(bool(source), "referenced skill file is empty")
            read_in_window = any(
                text in item.get("command", "")
                and isinstance(item.get("aggregatedOutput"), str)
                and item["aggregatedOutput"].encode() == source
                for item in items
            )
            details[ref] = {
                "source": "workspace_file",
                "sha256": hashlib.sha256(source).hexdigest(),
                "read_during_story": read_in_window,
                "approval": "not established",
            }
        else:
            require(
                any(text in item.get("command", "") for item in items),
                "unresolved retrospective reference",
            )
        result.append(ref)
    return result, details
