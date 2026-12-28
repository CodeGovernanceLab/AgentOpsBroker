#!/usr/bin/env python3
"""Fetch the private deployment payload, if the Owner approved all of it.

The payload (device policy, repository ids, gateway callers) lives in a private
repository that has no branch protection. This file runs from the protected public
repository, so a push to the private one cannot change the check. Nothing from the
private repository is executed: named JSON files are read out of a bare clone.

Every first-parent commit after BASELINE that touches a payload file must be the merge
commit of a pull request whose latest `owner-approved` event was applied by the Owner
after its final head was pushed. Push times come from GitHub's activity record, because
commit dates are set by the committer. A rewritten `main` is refused, since it could
bring back an older approved payload. A label added after the merge counts, so a
missed approval is repaired by labelling and running again.

Logs are public. Print commit prefixes and pull request numbers only.
"""
from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

BASELINE = "e656022"
BASELINE_TIME = "2026-12-24T01:02:00Z"
OWNER_LOGIN = "Pigbibi"
LABEL = "owner-approved"
SECRET_LIMIT = 5120  # Cloudflare's limit for one Worker secret
MAX_PAGES = 10
PAYLOADS = {
    "broker": ("broker/policy.json", "broker/repo_ids.json", "broker/readonly_targets.json"),
    "gateway": ("gateway/release.json", "gateway/callers.private.json"),
}
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
TARGET_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
DATA_CLASSES = frozenset({"public", "internal", "personal"})
Get = Callable[[str], Any]


class Refused(Exception):
    """A reason not to deploy that is safe to print."""


def github_get(path: str) -> Any:
    req = urllib.request.Request(f"https://api.github.com/{path}", headers={
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {os.environ['RECORDS_READ_TOKEN']}",
        "User-Agent": "agentops-broker-deploy",
    })
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.load(resp)


def git(repo: Path, *args: str) -> str:
    # Git names the private repository in its errors, so they are never shown.
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout


def clone(name: str, token: str, target: Path) -> None:
    basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_COUNT": "1",
           "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
           "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {basic}"}
    subprocess.run(["git", "clone", "--quiet", "--bare", "--single-branch", "--branch", "main",
                    f"https://github.com/{name}.git", str(target)], check=True, capture_output=True, env=env)


def pages(path: str, get: Get) -> list[dict]:
    rows: list[dict] = []
    for page in range(1, MAX_PAGES + 1):
        batch = get(f"{path}{'&' if '?' in path else '?'}per_page=100&page={page}")
        rows += batch
        if len(batch) < 100:
            return rows
    raise Refused("history too long to verify")


def approved_at(events: list[dict]) -> str:
    """Time of the Owner's current approval, or "" when the last label event is not one."""
    labels = [e for e in events if e.get("event") in ("labeled", "unlabeled") and (e.get("label") or {}).get("name") == LABEL]
    if not labels:
        return ""
    last = max(labels, key=lambda e: e["created_at"])
    actor = last.get("actor") or {}
    by_owner = actor.get("type") == "User" and actor.get("login") == OWNER_LOGIN
    return last["created_at"] if last["event"] == "labeled" and by_owner else ""


def pushed_at(name: str, head: dict, get: Get) -> str:
    """When GitHub received the final head on its branch, or "" when it has no record."""
    ref = urllib.parse.quote(f"refs/heads/{head['ref']}", safe="")
    rows = get(f"repos/{name}/activity?ref={ref}&per_page=100")
    return max((row["timestamp"] for row in rows if row.get("after") == head["sha"]), default="")


def problem(name: str, sha: str, get: Get) -> str:
    """Return why a commit may not be deployed, or "" when it may."""
    pulls = [p for p in get(f"repos/{name}/commits/{sha}/pulls") if p.get("merged_at") and p.get("merge_commit_sha") == sha]
    if not pulls:
        return "not merged through a pull request"
    number, head = pulls[0]["number"], pulls[0]["head"]
    approval = approved_at(pages(f"repos/{name}/issues/{number}/events", get))
    if not approval:
        return f"PR #{number} has no {LABEL} from the Owner"
    pushed = pushed_at(name, head, get)
    if not pushed:
        return f"PR #{number}: GitHub has no push record for its final head"
    # Both are GitHub server times in the same UTC format, so they compare as text.
    return "" if approval > pushed else f"PR #{number} changed after the Owner approved it"


def verify(name: str, repo: Path, paths: tuple[str, ...], get: Get) -> int:
    """Refuse unless every payload commit since BASELINE is approved; return their number."""
    for kind in ("force_push", "branch_deletion"):
        rows = get(f"repos/{name}/activity?ref=refs%2Fheads%2Fmain&activity_type={kind}&per_page=100")
        if any(row["timestamp"] > BASELINE_TIME for row in rows):
            raise Refused("the history of main was rewritten")
    try:
        git(repo, "merge-base", "--is-ancestor", BASELINE, "HEAD")
    except subprocess.CalledProcessError:
        raise Refused("main does not contain the baseline commit") from None
    commits = git(repo, "rev-list", "--first-parent", f"{BASELINE}..HEAD", "--", *paths).split()
    problems = [f"{sha[:7]}: {reason}" for sha in commits if (reason := problem(name, sha, get))]
    if problems:
        raise Refused("; ".join(problems))
    return len(commits)


def compact(value: Any) -> str:
    text = json.dumps(value, separators=(",", ":"))
    if len(text.encode()) > SECRET_LIMIT:
        raise Refused(f"a value exceeds the {SECRET_LIMIT}-byte limit of a Worker secret")
    return text


def _require(ok: bool, what: str) -> None:
    if not ok:
        raise Refused(f"{what} has an unexpected shape")


def _is_pos_int(value: Any) -> bool:
    return type(value) is int and value > 0


def _is_repo_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(r, str) and bool(REPO_RE.fullmatch(r)) for r in value)


def _is_valid_https_origin(origin: Any) -> bool:
    if not isinstance(origin, str) or not origin or origin != origin.strip():
        return False
    if any(ch in origin for ch in ("?", "#", "@", " ", "\t", "\r", "\n")):
        return False
    try:
        parsed = urllib.parse.urlsplit(origin)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or parsed.password is not None:
        return False
    if parsed.path or parsed.query or parsed.fragment:
        return False
    return ":" not in parsed.netloc or (port is not None and 1 <= port <= 65535)


def _validate_devices(devices: Any, roles: dict[str, Any]) -> None:
    _require(isinstance(devices, dict) and bool(devices), "policy.json")
    for key_hash, meta in devices.items():
        valid = (
            isinstance(key_hash, str)
            and bool(key_hash.strip())
            and isinstance(meta, dict)
            and isinstance(meta.get("label"), str)
            and bool(meta["label"].strip())
            and isinstance(meta.get("role"), str)
            and meta["role"] in roles
            and "expires" in meta
            and (meta["expires"] is None or _is_pos_int(meta["expires"]))
        )
        _require(valid, "policy.json")


def _validate_write_map(dev: dict[str, Any]) -> set[str]:
    write = dev.get("write")
    _require(isinstance(write, dict), "policy.json")
    check_names = dev.get("checkNames")
    if check_names is not None or write:
        valid_names = (
            isinstance(check_names, list)
            and (bool(check_names) or not write)
            and all(isinstance(name, str) and bool(name.strip()) for name in check_names)
        )
        _require(valid_names, "policy.json")
    check_count = len(check_names) if isinstance(check_names, list) else 0
    for repo_name, indices in write.items():
        valid_entry = (
            isinstance(repo_name, str)
            and bool(REPO_RE.fullmatch(repo_name))
            and isinstance(indices, list)
            and bool(indices)
            and all(type(i) is int and 0 <= i < check_count for i in indices)
        )
        _require(valid_entry, "policy.json")
    return set(write.keys())


def _validate_broker_policy(policy: Any) -> set[str]:
    _require(isinstance(policy, dict), "policy.json")
    roles = policy.get("roles")
    _require(
        isinstance(roles, dict)
        and isinstance(roles.get("developer"), dict)
        and all(isinstance(cfg, dict) for cfg in roles.values()),
        "policy.json",
    )
    _validate_devices(policy.get("devices"), roles)
    dev = roles["developer"]
    write_repos = _validate_write_map(dev)
    granted = set(write_repos)
    for field in ("workflows", "relay", "opsDispatch"):
        value = dev.get(field)
        if value is not None:
            _require(_is_repo_list(value), "policy.json")
            granted.update(value)
    no_workflows = dev.get("noWorkflows")
    if no_workflows is not None:
        _require(_is_repo_list(no_workflows) and set(no_workflows) <= write_repos, "policy.json")
    return granted


def broker_files(policy: Any, ids: Any, targets: Any) -> dict[str, str]:
    """Worker secrets. Validate schema and cross-file parity before uploading."""
    granted = _validate_broker_policy(policy)
    _require(
        isinstance(ids, dict)
        and all(isinstance(k, str) and bool(REPO_RE.fullmatch(k)) and _is_pos_int(v) for k, v in ids.items()),
        "repo_ids.json",
    )
    if set(ids.keys()) != granted:
        raise Refused("repo_ids.json does not match policy.json grants")
    _require(isinstance(targets, dict), "readonly_targets.json")
    origins: set[str] = set()
    for tid, t in targets.items():
        _require(
            isinstance(tid, str)
            and bool(TARGET_ID_RE.fullmatch(tid))
            and isinstance(t, dict)
            and {"origin", "ttl", "data"} <= set(t)
            and _is_valid_https_origin(t["origin"])
            and type(t["ttl"]) is int
            and 30 <= t["ttl"] <= 300
            and t["data"] in DATA_CLASSES,
            "readonly_targets.json",
        )
        origins.add(t["origin"])
    _require(len(origins) == len(targets), "readonly_targets.json")
    public = {tid: {k: t[k] for k in ("origin", "ttl", "data")} for tid, t in sorted(targets.items())}
    return {"POLICY": compact(policy), "REPO_IDS": compact(ids), "READONLY_TARGETS": compact(public)}


def gateway_files(release: Any, private: Any) -> dict[str, str]:
    sha = release.get("aitaskservice_sha") if isinstance(release, dict) else None
    _require(isinstance(sha, str) and bool(re.fullmatch(r"[0-9a-f]{40}", sha)), "release.json")
    _require(isinstance(private, dict) and isinstance(private.get("callers"), list), "callers.private.json")
    return {"release_sha": sha, "callers.json": json.dumps(private)}


def write_payload(repo: Path, target: str, out: Path) -> None:
    try:
        values = [json.loads(git(repo, "show", f"HEAD:{path}")) for path in PAYLOADS[target]]
    except ValueError:  # its message would quote the private file
        raise Refused("a payload file is not valid JSON") from None
    files = {"broker": broker_files, "gateway": gateway_files}[target](*values)
    out.mkdir(mode=0o700, parents=True)
    for name, text in files.items():
        (out / name).write_text(text, encoding="utf-8")


def main(argv: list[str], get: Get = github_get, fetch: Callable = clone) -> int:
    if len(argv) != 2 or argv[0] not in PAYLOADS:
        print(f"usage: records.py {'|'.join(PAYLOADS)} <new directory>", file=sys.stderr)
        return 2
    try:
        name = os.environ["RECORDS_REPOSITORY"]
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "records.git"
            fetch(name, os.environ["RECORDS_READ_TOKEN"], repo)
            count = verify(name, repo, PAYLOADS[argv[0]], get)
            write_payload(repo, argv[0], Path(argv[1]))
            head = git(repo, "rev-parse", "--short=7", "HEAD").strip()
    except Refused as exc:
        print(f"::error::not deploying: {exc}")
        return 1
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.CalledProcessError) as exc:
        print(f"::error::not deploying: the payload could not be verified ({type(exc).__name__})")
        return 1
    print(f"{argv[0]} payload from {head}; {count} commit(s) since {BASELINE} approved")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
