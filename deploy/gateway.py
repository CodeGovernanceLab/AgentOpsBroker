#!/usr/bin/env python3
"""Prepare the AI gateway for deployment in a checkout of its public source.

`config` adds the private callers and renders the Wrangler config. `secrets` prints the
vendor, signing and caller keys that are set, for `wrangler secret bulk`; keys that are
not set stay as they are in the Worker and are named in the log. A caller key that the
workflow does not hand over at all is an error. Nothing private is printed otherwise: logs are public.
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Mapping

VENDOR_KEYS = ("ANTHROPIC_API_KEY", "GEMINI_API_KEY", "OPENAI_API_KEY", "OPENCODE_API_KEY", "DEEPSEEK_API_KEY",
               "SILICONFLOW_API_KEY", "GEMINI_FREE_API_KEY")
SECRET_ENV_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
RESERVED_SECRET_PREFIXES = ("CLOUDFLARE_", "RECORDS_", "GITHUB_", "RUNNER_")
RESERVED_SECRET_NAMES = frozenset({
    "GATEWAY_WORKER_NAME",
    "GATEWAY_ACTIVE_KID",
    "AI_GATEWAY_URL",
    "GATEWAY_SIGNING_KEYS",
    *VENDOR_KEYS,
})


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


def caller_secret_envs(registry: Mapping[str, Any] | None) -> tuple[str, ...]:
    if registry is None:
        return ()
    callers = registry.get("callers")
    if not isinstance(callers, list):
        raise SystemExit("invalid gateway callers config")
    names: list[str] = []
    seen: set[str] = set()
    for caller in callers:
        if not isinstance(caller, dict):
            continue
        auth = caller.get("auth")
        if not isinstance(auth, dict) or auth.get("type") != "machine_secret":
            continue
        env_name = auth.get("secret_env")
        if (
            not isinstance(env_name, str)
            or not SECRET_ENV_RE.fullmatch(env_name)
            or env_name in RESERVED_SECRET_NAMES
            or env_name.startswith(RESERVED_SECRET_PREFIXES)
        ):
            raise SystemExit("invalid machine_secret env name")
        if env_name not in seen:
            seen.add(env_name)
            names.append(env_name)
    return tuple(names)


def unset_keys(env: Mapping[str, str], callers: Mapping[str, Any] | None = None) -> list[str]:
    """Names without a value. Safe to print: the public workflow names every one of them."""
    caller_names = caller_secret_envs(callers)
    missing = sum(name not in env for name in caller_names)
    if missing:
        raise SystemExit(f"deploy-gateway.yml does not hand over the secret of {missing} caller(s)")
    return [name for name in (*VENDOR_KEYS, *caller_names) if name in env and not env[name].strip()]


def secrets(env: Mapping[str, str], callers: Mapping[str, Any] | None = None) -> dict[str, str]:
    names = (*VENDOR_KEYS, *caller_secret_envs(callers))
    found = {name: env[name] for name in names if env.get(name, "").strip()}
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
    if argv and argv[0] == "secrets" and len(argv) in (1, 2):
        callers = json.loads(Path(argv[1]).read_text(encoding="utf-8")) if len(argv) == 2 else None
        unset = unset_keys(env, callers)
        json.dump(secrets(env, callers), sys.stdout)
        if unset:
            print(f"::notice::not set here, unchanged in the Worker: {', '.join(unset)}", file=sys.stderr)
        return 0
    if len(argv) != 3 or argv[0] != "config":
        print("usage: gateway.py config <source checkout> <callers.json> | secrets [callers.json]", file=sys.stderr)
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
