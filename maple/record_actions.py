"""Expose revisioned documents and read-only renderers from enabled plugin manifests through MCP."""

import asyncio
import json
from pathlib import Path
import subprocess
import sys

from jsonschema import Draft202012Validator

from . import board_data
from .action_session import Action, TEXT, conversation_actions, schema
from .view_report import presentation


class Records:
    def __init__(self, catalog, root, enabled):
        self.entries = {}
        self.verifiers = {}
        approved = enabled if isinstance(enabled, dict) else {}
        self.skills = {name: [Path(path).parent.name for path in paths] for name, paths in approved.items()}
        self.enabled = frozenset(enabled)
        reserved = set(conversation_actions(web=True, live_view=True, source=True)) | {
            "run", "plugins", "set_plugin", "read_skill"}
        root = Path(root).resolve()
        self.guides = {}
        for module, paths in approved.items():
            for path in paths:
                guide = root / path
                if (guide.name != "SKILL.md" or not guide.is_relative_to(root / "skills")
                        or guide.resolve() != guide):
                    raise ValueError("Skill outside approved snapshot")
                self.guides[module + "/" + guide.parent.name] = guide
        for module in json.loads(Path(catalog).read_bytes()):
            name = module["id"]
            if name not in self.enabled:
                continue
            for job in module.get("schedules", []):
                if name not in self.skills or not job.get("verify"):
                    continue
                # Bind only to the enabled module's own immutable skills.
                path = Path(job["verify"])
                if (path.is_absolute() or ".." in path.parts or path.suffix != ".py"
                        or not any(path.is_relative_to(Path(skill).parent) for skill in approved[name])):
                    raise ValueError("Verifier outside approved plugin skills")
                script = (root / path).resolve()
                if script == root / path and script.is_file():
                    self.verifiers[name, job["id"]] = script
            spec = module.get("tools")
            if not spec:
                continue
            try:
                script = (root / spec["script"]).resolve(strict=True)
            except FileNotFoundError:
                # Older approved profiles can include a skill without the new action.
                if "render" in spec:
                    continue
                raise
            if not script.is_relative_to(root / "skills") or not script.is_file():
                raise ValueError("Tool outside the installed snapshot")
            if "render" in spec:
                name = spec["render"]
                if name in self.entries or name in reserved:
                    raise ValueError("Plugin action name collision")
                self.entries[name] = (script, spec, True)
                continue
            for operation in ("list", "update"):
                name = spec[operation]
                if name in self.entries or name in reserved:
                    raise ValueError("Plugin action name collision")
                self.entries[name] = (script, spec, operation == "list")

    async def verify(self, plugin, job, due, zone):
        """Only deployment-selected scripts run, inside the user's Sandbox."""
        script = self.verifiers.get((plugin, job))
        if script:
            try:
                process = await asyncio.to_thread(
                    subprocess.run, [sys.executable, "-I", str(script), job, due, zone],
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=20, check=True)
                if len(process.stdout) <= 4096:
                    result = json.loads(process.stdout)
                    if isinstance(result, dict) and result.get("status") in ("verified", "partial", "unverified"):
                        return result
            except (ValueError, OSError, subprocess.SubprocessError):
                pass
        return {"status": "unverified"}

    def __contains__(self, name):
        return name in self.entries or (name == "read_skill" and bool(self.guides))

    def actions(self):
        if self.guides:
            yield "read_skill", Action(
                "Inspect an enabled skill to explain what it does. Describe practical uses in plain language.",
                schema(skill={"enum": sorted(self.guides)}), read_only=True)
        for name, (_, spec, reading) in self.entries.items():
            if "render" in spec:
                subjects = spec["subjects"] if spec["provider"] in self.enabled else []
                label = dict(TEXT, minLength=1)
                fields = schema(subject={"enum": ["custom", "canvas", *subjects]},
                                title=label, unit=label,
                                source=label,
                                prepared=dict(TEXT, pattern="^[0-9a-f]{64}$"),
                                history={"type": "array", "minItems": 3, "maxItems": 300,
                                         "items": schema(date=dict(TEXT, maxLength=10),
                                                         first={"type": "number"}, second={"type": "number"})},
                                chart_type={"enum": ["bar", "donut", "trend"]},
                                reference=schema(label=label, value={"type": "number", "minimum": -1e12,
                                                                    "maximum": 1e12}),
                                rows={"type": "array", "minItems": 1, "maxItems": 300,
                                      "items": schema(label=label, value={"type": "number", "minimum": -1e12,
                                                                         "maximum": 1e12})},
                                **(spec["options"] if subjects else {}))
                fields["required"] = ["subject"]
                yield name, Action(spec["read"], fields, read_only=True)
            elif reading:
                yield name, Action(spec["read"], schema(), read_only=True)
            else:
                fields = {key: TEXT for key in spec["fields"]}
                items = {"type": "array", "items": {"type": "object", "properties": fields,
                                                    "additionalProperties": False}}
                yield name, Action(spec["save"] + " For a new document use revision 'none'.",
                                   schema(revision=TEXT, **{spec["collection"]: items}))

    async def invoke(self, name, args):
        if name == "read_skill":
            path = self.guides[args["skill"]]
            with path.open(encoding="utf8") as guide:
                text = guide.read(12001)
            return {"instructions": text[:12000], "truncated": len(text) > 12000}
        script, spec, reading = self.entries[name]
        command = [sys.executable, "-I", str(script)]
        payload = b""
        if "render" in spec:
            subject = args.get("subject")
            if "prepared" in args:
                if set(args) != {"subject", "prepared"} or subject not in ("custom", "canvas"):
                    return {"error": "Use the original subject and prepared reference only."}
                try:
                    args = await asyncio.to_thread(board_data.load, args["prepared"])
                    contract = dict(self.actions())[name].parameters
                    if subject == "canvas":
                        contract["properties"].update(
                            title=TEXT, source=TEXT, summary=TEXT,
                            program=dict(TEXT, minLength=1),
                            data={"type": "object"},
                        )
                    error = next(Draft202012Validator(contract).iter_errors(args), None)
                    if error:
                        field = next(iter(error.path), "request")
                        return {"error": f"Check prepared {field} against the view_render schema."}
                    if args["subject"] != subject or "prepared" in args:
                        raise ValueError
                    json.dumps(args, allow_nan=False)
                except (OSError, ValueError, RecursionError):
                    return {"error": "Prepared visual unavailable. Prepare it again."}
            elif subject == "canvas":
                return {"error": "Ask the worker for a prepared canvas receipt."}
            if subject == "canvas":
                if set(args) - {"data"} != {"subject", "title", "summary", "source", "program"}:
                    return {"error": "Supply a title, summary, source, program and optional data."}
            elif {"program", "data", "summary"} & args.keys():
                return {"error": "Drawing fields require the canvas subject."}
            elif subject != "custom" and spec["provider"] not in self.enabled:
                return {"error": "The required data provider is disabled."}
            if args.get("chart_type") == "trend":
                if args.get("subject") != "custom" or "history" in args or not args.get("source"):
                    return {"error": "Supply dated custom rows and a source for one trend."}
            elif "reference" in args:
                return {"error": "Only trends support a reference."}
            payload = json.dumps(args, allow_nan=False).encode()
        elif reading:
            command += ["read"]
        else:
            command += ["save", "--expected", args["revision"]]
            key = spec["collection"]
            payload = json.dumps({"schema": spec["schema"], key: args[key]}).encode()
        try:
            process = await asyncio.to_thread(subprocess.run, command, input=payload,
                                              capture_output=True, timeout=30)
            if "render" in spec:
                if process.returncode == 0 and len(process.stdout) <= 32768:
                    result = json.loads(process.stdout)
                    if isinstance(result, dict) and isinstance(result.get("text"), str):
                        return presentation(result, args)
                raise ValueError("Invalid renderer response")
        except (ValueError, OSError, subprocess.TimeoutExpired):
            if "render" not in spec:
                raise
            return {"error": "Chart unavailable. Use verified text only."}
        if process.returncode:
            return {"error": "Document operation was not confirmed. Recheck the current document first."}
        return {"document_result": json.loads(process.stdout)}
