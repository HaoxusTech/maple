"""Qualify the reader against a disposable local Gitea repository.

The synthetic reviewer is not a human approval for any Maple policy. This
script creates and deletes only uniquely named fixture accounts and repositories.
Run it only on the trusted local operator host, never in the agent Sandbox.
"""

import argparse
import asyncio
import base64
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener
import uuid

from maple.audit_journal import AuditJournal
from maple.checkbox_model import CheckBoxModel
from maple.mediation import CapturedFile, Mediator
from maple.private_storage import private_directory
from maple.rules_reader import GiteaRulesReader


_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\Z")


def private_text(path):
    path = Path(path)
    if not path.is_absolute() or path.is_symlink():
        raise ValueError("Credential files require an absolute private path")
    private_directory(path.parent, require_absolute=True)
    info = path.stat()
    if not path.is_file() or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("Credential files must be owner-only regular files")
    return path.read_text()


def token(path):
    matches = re.findall(r"\b[0-9a-f]{40,}\b", private_text(path), re.IGNORECASE)
    if len(matches) != 1:
        raise ValueError("Credential file must contain one token")
    return matches[0]


async def qualify(args):
    if any(ord(char) < 33 or ord(char) > 126 for char in args.origin):
        raise ValueError("Fixture origin must be a literal loopback HTTP origin")
    parsed = urlsplit(args.origin)
    try:
        local = ipaddress.ip_address(parsed.hostname).is_loopback
        port = parsed.port
    except (TypeError, ValueError):
        raise ValueError("Fixture origin must be a literal loopback HTTP origin") from None
    if (parsed.scheme != "http" or not local or not port or parsed.username is not None
            or parsed.password is not None or parsed.path not in {"", "/"} or parsed.query or parsed.fragment):
        raise ValueError("Fixture origin must be a literal loopback HTTP origin")
    if any(not _NAME.fullmatch(value) for value in (args.owner, args.agent, args.container)):
        raise ValueError("Invalid fixture service or account name")
    askpass = Path(args.git_askpass)
    private_text(askpass)
    owner_password = private_text(args.owner_password_file).strip()
    if not owner_password or ":" in args.owner:
        raise ValueError("Owner credentials are invalid")
    author_token, reader_token = token(args.author_token_file), token(args.reader_token_file)
    if Path(args.audit_directory).exists():
        raise ValueError("Fixture audit directory must not already exist")
    owner_auth = "Basic " + base64.b64encode((args.owner + ":" + owner_password).encode()).decode()
    author_auth = "token " + author_token
    opener = build_opener(ProxyHandler({}))
    origin = args.origin.rstrip("/")

    def api(method, path, *, auth, body=None, expected=(200, 201, 204)):
        payload = None if body is None else json.dumps(body).encode()
        request = Request(origin + "/api/v1" + path, data=payload, method=method,
                          headers={"Authorization": auth, "Content-Type": "application/json"})
        try:
            with opener.open(request, timeout=10) as response:
                status, raw = response.status, response.read()
        except HTTPError as error:
            status, raw = error.code, error.read()
        if status not in expected:
            raise RuntimeError(f"Fixture API {method} {path} returned HTTP {status}")
        return json.loads(raw) if raw else None

    if api("GET", "/version", auth=owner_auth).get("version") != "28.3.0":
        raise RuntimeError("Fixture qualification requires Gitea 28.3.0")
    suffix = uuid.uuid4().hex[:12]
    reviewer = "maple-fixture-" + suffix
    name = "maple-rules-fixture-" + suffix
    base = "/repos/" + args.owner + "/" + name
    docker = (["sudo", "-n"] if args.docker_sudo else []) + ["docker", "exec", args.container, "gitea"]
    user_requested = repo_requested = False
    audit = None
    try:
        # The names are generated for this run and must not preexist before
        # cleanup is allowed to remove either resource.
        api("GET", "/users/" + reviewer, auth=owner_auth, expected=(404,))
        api("GET", base, auth=owner_auth, expected=(404,))
        create_user = [*docker, "admin", "user", "create", "--username", reviewer,
                       "--email", reviewer + "@maple.invalid", "--random-password",
                       "--random-password-length", "48", "--access-token", "--must-change-password=false",
                       "--access-token-scopes", "write:repository,write:issue,read:user"]
        user_requested = True
        result = subprocess.run(create_user, capture_output=True, check=True)
        fixture_tokens = re.findall(rb"\b[0-9a-f]{40,}\b", result.stdout, re.IGNORECASE)
        if len(fixture_tokens) != 1:
            raise RuntimeError("Fixture reviewer token was unavailable")
        reviewer_auth = "token " + fixture_tokens[0].decode("ascii")
        reviewer_id = api("GET", "/users/" + reviewer, auth=owner_auth)["id"]
        repo_requested = True
        repo = api("POST", "/user/repos", auth=owner_auth,
                   body={"name": name, "private": True, "auto_init": True, "default_branch": "main", "readme": "Default"})
        for collaborator in (args.agent, reviewer):
            api("PUT", base + "/collaborators/" + collaborator, auth=owner_auth, body={"permission": "write"})
        api("POST", base + "/branch_protections", auth=owner_auth, body={
            "rule_name": "main", "branch_name": "main", "enable_push": False,
            "enable_merge_whitelist": True, "merge_whitelist_usernames": [reviewer],
            "required_approvals": 1, "enable_approvals_whitelist": True,
            "approvals_whitelist_username": [reviewer], "dismiss_stale_approvals": True,
            "block_admin_merge_override": True})
        api("POST", base + "/branches", auth=author_auth,
            body={"new_branch_name": "fixture-proposal", "old_branch_name": "main"})
        rule_bytes = b"Synthetic fixture policy; this is not actual Maple policy.\n"
        api("POST", base + "/contents/rules.md", auth=author_auth,
            body={"branch": "fixture-proposal", "message": "fixture", "content": base64.b64encode(rule_bytes).decode()})
        pull = api("POST", base + "/pulls", auth=author_auth,
                   body={"head": "fixture-proposal", "base": "main", "title": "Disposable synthetic review"})
        number, head = pull["number"], pull["head"]["sha"]
        # Allow the asynchronous push event to settle before the review; it can
        # otherwise dismiss an approval submitted immediately after PR creation.
        await asyncio.sleep(2)
        api("POST", base + f"/pulls/{number}/reviews", auth=reviewer_auth,
            body={"event": "APPROVED", "commit_id": head, "body": "Synthetic test review only."})
        # The validator requires an approval timestamp strictly before merge.
        await asyncio.sleep(1.2)
        api("POST", base + f"/pulls/{number}/merge", auth=reviewer_auth,
            body={"Do": "merge", "head_commit_id": head})
        with tempfile.TemporaryDirectory(prefix="maple-rules-fixture-") as directory:
            cache = Path(directory) / "cache"
            environment = {"PATH": "/usr/bin:/bin", "HOME": str(Path.home()), "LANG": "C.UTF-8",
                           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                           "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": str(askpass)}
            subprocess.run(["/usr/bin/git", "-c", "credential.helper=", "clone", "--quiet",
                            origin + "/" + args.owner + "/" + name + ".git", str(cache)],
                           env=environment, capture_output=True, check=True)
            config = (cache / ".git/config").read_text()
            if author_token in config or reader_token in config:
                raise RuntimeError("A credential appeared in fixture Git configuration")
            audit = AuditJournal(args.audit_directory)
            reader = GiteaRulesReader(origin, reader_token, audit, owner=args.owner, repository=name,
                                      branch="main", repository_id=repo["id"],
                                      human_reviewers=frozenset({reviewer_id}), cache=cache, allow_local_http=True)
            if (await reader.load_current()).content != rule_bytes:
                raise RuntimeError("Fixture rules bytes changed")
            class FixtureGateway:
                async def complete(self, raw):
                    payload = json.loads(raw)
                    evidence = json.loads(payload["messages"][1]["content"])
                    if ("tools" in payload or evidence["request"] != "fixture request"
                            or evidence["files"][0]["content"] != "fixture file"
                            or rule_bytes.decode() not in payload["messages"][0]["content"]):
                        raise RuntimeError("Fixture model request changed or included tools")
                    return json.dumps({"choices": [{"finish_reason": "stop", "message": {
                        "role": "assistant", "content": '{"decision":true,"explaination":"Fixture approval","mutating":true}'}}]}).encode()

            class FixtureExecutor:
                async def execute(self, material):
                    if material.files[0].content != b"fixture file":
                        raise RuntimeError("Fixture effect content changed")
                    return b"fixture effect result"

            checkbox = CheckBoxModel(FixtureGateway(), audit, model="fixture/model")
            result = await Mediator(audit, reader, checkbox, FixtureExecutor()).handle(
                principal="fixture@example.org", request=b"fixture request", justification=b"fixture justification",
                files=(CapturedFile("/workspace/file", b"fixture file"),))
            if not result.decision or result.output != b"fixture effect result":
                raise RuntimeError("Fixture mediation did not return the confirmed effect")
            print("Gitea 28.3.0 returned a synthetic reviewed merge and the reader captured its exact fixture bytes.")
            print("A tool-free CheckBox adapter and fixture model permitted only the matching fixture effect.")
            print("No real human approval or Maple policy activation occurred.")
    finally:
        try:
            if audit is not None:
                await audit.close()
        finally:
            try:
                if repo_requested:
                    api("DELETE", base, auth=owner_auth, expected=(204, 404))
            finally:
                if user_requested:
                    removed = subprocess.run([*docker, "admin", "user", "delete", "--username", reviewer],
                                             capture_output=True)
                    if removed.returncode:
                        api("GET", "/users/" + reviewer, auth=owner_auth, expected=(404,))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--container", required=True)
    parser.add_argument("--docker-sudo", action="store_true")
    parser.add_argument("--owner", required=True)
    parser.add_argument("--agent", required=True)
    parser.add_argument("--owner-password-file", required=True)
    parser.add_argument("--author-token-file", required=True)
    parser.add_argument("--reader-token-file", required=True)
    parser.add_argument("--git-askpass", required=True)
    parser.add_argument("--audit-directory", required=True)
    asyncio.run(qualify(parser.parse_args()))
