import contextlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import records

HEAD, NAME = "b" * 40, "Org/private-records"
PUSHED = "2026-12-25T00:10:00Z"
AFTER, BEFORE = "2026-12-25T00:11:00Z", "2026-12-25T00:09:00Z"
POLICY = {
    "devices": {"hash": {"label": "workstation", "role": "developer", "expires": None}},
    "roles": {"developer": {"write": {"Org/hidden-app": [0]}, "noWorkflows": [], "checkNames": ["CI"]}},
}
SITE = {"origin": "https://a.example", "ttl": 60, "data": "public", "evidence": {"repo": "Org/hidden-site"}}
FILES = {
    "broker/policy.json": POLICY, "broker/repo_ids.json": {"Org/hidden-app": 5}, "broker/readonly_targets.json": {"a": SITE},
    "gateway/release.json": {"aitaskservice_sha": "c" * 40}, "gateway/callers.private.json": {"callers": [{"id": "hidden-caller"}]},
}


def label(at, login="Pigbibi", kind="User", event="labeled"):
    return {"event": event, "created_at": at, "label": {"name": "owner-approved"}, "actor": {"login": login, "type": kind}}


class RecordsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.repo = self.root / "work"
        self.repo.mkdir()
        self.git("init", "-q", "-b", "main")
        for path, value in FILES.items():
            self.write(path, json.dumps(value))
        self.base = self.commit("base")

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
                              check=True, capture_output=True, text=True).stdout.strip()

    def write(self, path, text):
        target = self.repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", message)
        return self.git("rev-parse", "HEAD")

    def change(self, path="broker/policy.json", value=None):
        self.write(path, json.dumps({**POLICY, "v": 2} if value is None else value))
        return self.commit("hidden title")

    def api(self, events=(), activity=None, merged=True, rewritten=()):
        rows = [{"after": HEAD, "timestamp": PUSHED}] if activity is None else activity

        def get(path):
            if "activity_type=" in path:
                return [{"timestamp": t} for t in rewritten] if "force_push" in path else []
            if path.endswith("/pulls"):
                sha = path.split("/")[-2]
                pull = {"number": 7, "merged_at": PUSHED, "merge_commit_sha": sha, "head": {"ref": "feat/x", "sha": HEAD}}
                return [pull] if merged else []
            if "/activity?" in path:
                self.assertIn("ref=refs%2Fheads%2Ffeat%2Fx", path)
                return rows
            return list(events)
        return get

    def run_main(self, get, target="broker", fetch=None):
        out = self.root / f"out{len(list(self.root.iterdir()))}"
        copy = fetch or (lambda _n, _t, to: subprocess.run(["git", "clone", "-q", "--bare", str(self.repo), str(to)], check=True))
        log = io.StringIO()
        with mock.patch.dict(os.environ, {"RECORDS_REPOSITORY": NAME, "RECORDS_READ_TOKEN": "hidden-token"}), \
                mock.patch.object(records, "BASELINE", self.base), contextlib.redirect_stdout(log):
            code = records.main([target, str(out)], get, copy)
        for private in ("hidden", NAME, "private-records"):
            self.assertNotIn(private, log.getvalue())
        self.assertEqual(out.exists(), code == 0, "a refused payload is never written")
        return code, out, log.getvalue()

    def test_unchanged_payload_can_be_deployed_again(self):
        code, out, _ = self.run_main(self.api())
        self.assertEqual(code, 0)
        self.assertEqual(json.loads((out / "POLICY").read_text()), POLICY)
        self.assertEqual((out / "REPO_IDS").read_text(), '{"Org/hidden-app":5}')
        self.assertEqual(json.loads((out / "READONLY_TARGETS").read_text()), {"a": {"origin": "https://a.example", "ttl": 60, "data": "public"}})
        code, out, _ = self.run_main(self.api(), "gateway")
        self.assertEqual((code, (out / "release_sha").read_text()), (0, "c" * 40))
        self.assertEqual(json.loads((out / "callers.json").read_text()), FILES["gateway/callers.private.json"])

    def test_only_an_owner_label_after_the_final_push_allows_a_deploy(self):
        self.change()
        for events, code in (
            ([label(AFTER)], 0),
            ([label("2026-12-26T02:00:00Z")], 0),  # repaired after the merge
            ([], 1),
            ([label(BEFORE)], 1),
            ([label(AFTER), label("2026-12-25T00:12:00Z", event="unlabeled")], 1),
            ([label(AFTER), label("2026-12-25T00:12:00Z", login="builder[bot]", kind="Bot")], 1),
            ([label(AFTER, login="someone")], 1),
        ):
            with self.subTest(events=events):
                self.assertEqual(self.run_main(self.api(events))[0], code)

    def test_direct_push_missing_push_record_and_api_failure_block(self):
        self.change()
        ok = [label(AFTER)]
        self.assertEqual(self.run_main(self.api(ok, merged=False))[0], 1)
        for activity in ([], [{"after": "d" * 40, "timestamp": PUSHED}]):
            self.assertEqual(self.run_main(self.api(ok, activity))[0], 1)

        def broken(_path):
            raise OSError("hidden network detail")

        self.assertEqual(self.run_main(broken)[0], 1)

        def no_clone(name, _token, _to):
            raise subprocess.CalledProcessError(128, ["git", name])

        self.assertEqual(self.run_main(self.api(ok), fetch=no_clone)[0], 1)

    def test_rewritten_history_is_refused(self):
        self.assertEqual(self.run_main(self.api(rewritten=["2026-12-26T00:00:00Z"]))[0], 1)
        self.assertEqual(self.run_main(self.api(rewritten=["2026-12-01T00:00:00Z"]))[0], 0)
        self.git("checkout", "-q", "--orphan", "other")
        self.commit("unrelated")
        self.git("branch", "-M", "main")
        code, _, log = self.run_main(self.api())
        self.assertEqual(code, 1)
        self.assertIn("baseline", log)

    def test_each_target_checks_its_own_files_only(self):
        self.change("gateway/release.json", {"aitaskservice_sha": "e" * 40})
        self.write("notes.md", "x")
        self.commit("docs")
        self.assertEqual(self.run_main(self.api(merged=False), "broker")[0], 0)
        self.assertEqual(self.run_main(self.api(merged=False), "gateway")[0], 1)

    def test_broken_or_oversized_payload_is_refused(self):
        def dev_policy(**overrides):
            role = {**POLICY["roles"]["developer"], **overrides}
            return {**POLICY, "roles": {"developer": role}}

        for path, value, target in (
            ("broker/policy.json", {"devices": {}, "roles": {"developer": {}}}, "broker"),
            ("broker/policy.json", {**POLICY, "devices": {"hash": {"label": "w", "role": "ghost", "expires": None}}}, "broker"),
            ("broker/policy.json", dev_policy(noWorkflows=["Org/other"]), "broker"),
            ("broker/policy.json", dev_policy(write={"Org/hidden-app": [1]}), "broker"),
            ("broker/policy.json", dev_policy(write={"Org/hidden-app": [-1]}), "broker"),
            ("broker/policy.json", dev_policy(write={"Org/hidden-app": [True]}), "broker"),
            ("broker/policy.json", {**POLICY, "hidden": "x" * 6000}, "broker"),
            ("broker/repo_ids.json", {"Org/hidden-app": True}, "broker"),
            ("broker/repo_ids.json", {}, "broker"),
            ("broker/repo_ids.json", {"Org/hidden-app": 5, "Org/extra-app": 6}, "broker"),
            ("broker/readonly_targets.json", {"a": {"origin": "https://a.example"}}, "broker"),
            ("broker/readonly_targets.json", {"a": {**SITE, "ttl": 15}}, "broker"),
            ("broker/readonly_targets.json", {"a": {**SITE, "ttl": 301}}, "broker"),
            ("broker/readonly_targets.json", {"a": {**SITE, "origin": "http://a.example"}}, "broker"),
            ("broker/readonly_targets.json", {"a": {**SITE, "origin": "https://a.example/path"}}, "broker"),
            ("broker/readonly_targets.json", {"a": {**SITE, "data": "secret"}}, "broker"),
            ("broker/readonly_targets.json", {"a": SITE, "b": SITE}, "broker"),
            ("gateway/release.json", {"aitaskservice_sha": "main"}, "gateway"),
            ("gateway/callers.private.json", [], "gateway"),
        ):
            with self.subTest(path=path, value=value, target=target):
                self.change(path, value)
                self.assertEqual(self.run_main(self.api([label(AFTER)]), target)[0], 1)
                self.change(path, FILES[path])
        self.write("broker/policy.json", "{hidden")
        self.commit("broken")
        self.assertEqual(self.run_main(self.api([label(AFTER)]))[0], 1)

    def test_broker_files_enforces_grant_parity_and_schema(self):
        policy = {
            "devices": {"hash": {"label": "mac", "role": "developer", "expires": 2000000000}},
            "roles": {
                "developer": {
                    "write": {"Org/a": [0]},
                    "noWorkflows": ["Org/a"],
                    "relay": ["Org/r"],
                    "opsDispatch": ["Org/o"],
                    "checkNames": ["CI"],
                },
            },
        }
        ids = {"Org/a": 1, "Org/r": 2, "Org/o": 3}
        out = records.broker_files(policy, ids, {"site": SITE})
        self.assertEqual(json.loads(out["REPO_IDS"]), ids)
        with self.assertRaises(records.Refused):
            records.broker_files(policy, {"Org/a": 1, "Org/r": 2}, {"site": SITE})
        with self.assertRaises(records.Refused):
            records.broker_files(policy, {**ids, "Org/extra": 4}, {"site": SITE})

    def test_unknown_target_is_rejected(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(records.main(["everything", "x"]), 2)


if __name__ == "__main__":
    unittest.main()
