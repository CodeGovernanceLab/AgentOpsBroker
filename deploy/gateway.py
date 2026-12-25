#!/usr/bin/env python3
"""Prepare the AI gateway for deployment in a checkout of its public source.

`config` adds the private callers and renders the Wrangler config. `secrets` prints the
vendor and signing keys that are set, for `wrangler secret bulk`; keys that are not set
stay as they are in the Worker. Nothing private is printed otherwise: logs are public.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any, Mapping

VENDOR_KEYS = ("ANTHROPIC_API_KEY", "GEMINI_API_KEY", "OPENAI_API_KEY", "OPENCODE_API_KEY", "DEEPSEEK_API_KEY")


def merge_callers(public: dict, private: dict) -> dict:
    callers = public["callers"] + private["callers"]
    ids = [c["id"] for c in callers]
    bound = [(c["auth"]["repository_id"], c["auth"]["workflow"])
             for c in callers if (c.get("auth") or {}).get("type") == "github_oidc"]
    if len(set(ids)) != len(ids) or len(set(bound)) != len(bound):
        raise SystemExit("duplicate gateway caller")
    return {**public, "callers": callers}


def render(example: str, name: str, kid: str) -> dict[str, Any]:
    lines = (line for line in example.splitlines() if not line.lstrip().startswith("//"))
    config = json.loads("\n".join(lines))
    config["name"] = name
    config["vars"]["GATEWAY_ACTIVE_KID"] = kid
    return config


def secrets(env: Mapping[str, str]) -> dict[str, str]:
    found = {name: env[name] for name in VENDOR_KEYS if env.get(name, "").strip()}
    signing = env.get("GATEWAY_SIGNING_KEYS", "").strip()
    if signing:
        try:
            keys = json.loads(signing)
        except ValueError:
            raise SystemExit("GATEWAY_SIGNING_KEYS must be JSON") from None
        if not isinstance(keys, dict) or not str(keys.get(env.get("GATEWAY_ACTIVE_KID", "")) or "").strip():
            raise SystemExit("GATEWAY_SIGNING_KEYS lacks the active key")
        found["GATEWAY_SIGNING_KEYS"] = signing
    if not found:
        raise SystemExit("no key is set in this environment")
    return found


def main(argv: list[str], env: Mapping[str, str] = os.environ) -> int:
    if argv == ["secrets"]:
        json.dump(secrets(env), sys.stdout)
        return 0
    if len(argv) != 3 or argv[0] != "config":
        print("usage: gateway.py config <source checkout> <callers.json> | secrets", file=sys.stderr)
        return 2
    source, private = Path(argv[1]), Path(argv[2])
    name, kid = (env.get(key, "").strip() for key in ("GATEWAY_WORKER_NAME", "GATEWAY_ACTIVE_KID"))
    if not name or not kid:
        raise SystemExit("GATEWAY_WORKER_NAME and GATEWAY_ACTIVE_KID are required")
    registry = source / "config/gateway-callers.json"
    merged = merge_callers(json.loads(registry.read_text(encoding="utf-8")), json.loads(private.read_text(encoding="utf-8")))
    registry.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8")
    example = (source / "wrangler.gateway.example.jsonc").read_text(encoding="utf-8")
    (source / "wrangler.gateway.json").write_text(json.dumps(render(example, name, kid)), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
