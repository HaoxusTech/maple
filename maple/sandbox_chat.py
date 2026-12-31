"""Isolated, networkless chat entry point. The host supplies a verified profile."""

import argparse
import asyncio
import json
import os
import re
from copy import copy
from pathlib import Path

from .approved_skills import verified_chat_profile
from .conversation import Responses
from .model_relay import ModelRelayClient
from .plugin_manifest import load_plugin_manifest, plugin_inventory
from .record_actions import Records
from .turn_socket import serve


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--uid", type=int, required=True)
    parser.add_argument("--gid", type=int, required=True)
    parser.add_argument("--model", required=True)
    parser.add_argument("--effort")
    parser.add_argument("--shared-chat", action="store_true")
    args = parser.parse_args()
    snapshot = os.environ.get("MAPLE_SKILL_SNAPSHOT")
    root = Path("/approved-skills")
    enabled, roles, metadata = verified_chat_profile(
        root, *json.loads(snapshot), include_metadata=True) if snapshot else ({}, (), [])
    catalog = Path(__file__).resolve().parents[1] / "config" / "plugin-manifest.json"
    plugins = plugin_inventory(load_plugin_manifest(catalog) + metadata, set(enabled), enabled)
    model = Responses(ModelRelayClient("/relay/model.sock", peer_uid=args.uid), args.model, args.effort, roles=roles)
    def route_model(token):
        if not isinstance(token, str) or not re.fullmatch("[a-f0-9]{32}", token):
            raise ValueError("Invalid chat relay")
        scoped = copy(model)
        scoped.relay = ModelRelayClient(Path("/relay") / token, peer_uid=args.uid)
        return scoped

    asyncio.run(serve("/worker/composer.sock", args.uid, args.gid, model, plugins,
                      Records(catalog, root, enabled), route_model=route_model if args.shared_chat else None))


if __name__ == "__main__":
    main()
