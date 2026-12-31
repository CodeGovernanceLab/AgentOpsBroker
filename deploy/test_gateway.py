import contextlib
import io
import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

import gateway

ROOT = Path(__file__).resolve().parents[1]


def oidc(name, repo=1, workflow="o/r/.github/workflows/a.yml@refs/heads/main"):
    return {"id": name, "auth": {"type": "github_oidc", "repository_id": repo, "workflow": workflow}}


class GatewayTests(unittest.TestCase):
    def test_callers_are_appended_and_duplicates_refused(self):
        public = {"version": 1, "callers": [{"id": "legacy", "managed": False}, oidc("a")]}
        merged = gateway.merge_callers(public, {"callers": [oidc("b", 2)]})
        self.assertEqual([c["id"] for c in merged["callers"]], ["legacy", "a", "b"])
        self.assertEqual(merged["version"], 1)
        for private in ([{"id": "legacy"}], [oidc("b")]):
            with self.assertRaises(SystemExit):
                gateway.merge_callers(public, {"callers": private})

    def test_config_is_written_into_the_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)
            (source / "config").mkdir()
            (source / "config/gateway-callers.json").write_text('{"callers": []}')
            (source / "wrangler.gateway.example.jsonc").write_text('// note\n{"name": "X", "vars": {"GATEWAY_ACTIVE_KID": "Y", "A": "b"}}')
            (source / "callers.json").write_text('{"callers": [{"id": "p"}]}')
            args = ["config", tmp, str(source / "callers.json")]
            with self.assertRaises(SystemExit):
                gateway.main(args, {"GATEWAY_WORKER_NAME": "w"})
            self.assertEqual(gateway.main(args, {"GATEWAY_WORKER_NAME": "w", "GATEWAY_ACTIVE_KID": "k2"}), 0)
            self.assertEqual(json.loads((source / "wrangler.gateway.json").read_text()), {"name": "w", "vars": {"GATEWAY_ACTIVE_KID": "k2", "A": "b"}})
            self.assertEqual(json.loads((source / "config/gateway-callers.json").read_text())["callers"], [{"id": "p"}])

    def test_only_keys_that_are_set_are_uploaded(self):
        signing = '{"k2": "s"}'
        self.assertEqual(gateway.secrets({"OPENAI_API_KEY": "a", "GEMINI_API_KEY": " ", "OTHER": "x"}), {"OPENAI_API_KEY": "a"})
        self.assertEqual(gateway.secrets({"GATEWAY_SIGNING_KEYS": signing, "GATEWAY_ACTIVE_KID": "k2"}), {"GATEWAY_SIGNING_KEYS": signing})
        for env in ({}, {"GATEWAY_SIGNING_KEYS": "no"}, {"GATEWAY_SIGNING_KEYS": signing, "GATEWAY_ACTIVE_KID": "k1"}):
            with self.assertRaises(SystemExit):
                gateway.secrets(env)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            gateway.main(["secrets"], {"OPENAI_API_KEY": "a"})
        self.assertEqual(json.loads(out.getvalue()), {"OPENAI_API_KEY": "a"})

    def test_machine_secret_callers_are_uploaded_only_when_present(self):
        callers = {
            "callers": [
                oidc("oidc-caller"),
                {"id": "legal-advisor-assistant", "auth": {"type": "machine_secret", "secret_env": "LEGAL_ADVISOR_GATEWAY_SECRET"}},
            ]
        }
        self.assertEqual(
            gateway.secrets({"OPENAI_API_KEY": "a"}, callers),
            {"OPENAI_API_KEY": "a"},
        )
        self.assertEqual(
            gateway.secrets({"LEGAL_ADVISOR_GATEWAY_SECRET": "tok-1"}, callers),
            {"LEGAL_ADVISOR_GATEWAY_SECRET": "tok-1"},
        )
        self.assertEqual(
            gateway.secrets({"OPENAI_API_KEY": "a", "LEGAL_ADVISOR_GATEWAY_SECRET": "tok-1"}, callers),
            {"OPENAI_API_KEY": "a", "LEGAL_ADVISOR_GATEWAY_SECRET": "tok-1"},
        )
        for bad_env in ("CLOUDFLARE_API_TOKEN", "GATEWAY_ACTIVE_KID", "RECORDS_READ_TOKEN", "lower_case"):
            with self.subTest(bad_env=bad_env), self.assertRaises(SystemExit):
                gateway.secrets({"OPENAI_API_KEY": "a"}, {"callers": [{"id": "bad", "auth": {"type": "machine_secret", "secret_env": bad_env}}]})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "gateway-callers.json"
            path.write_text(json.dumps(callers), encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(gateway.main(["secrets", str(path)], {"LEGAL_ADVISOR_GATEWAY_SECRET": "tok-2"}), 0)
            self.assertEqual(json.loads(out.getvalue()), {"LEGAL_ADVISOR_GATEWAY_SECRET": "tok-2"})

    def test_deploy_gateway_workflow_cleans_up_active_kid(self):
        text = (ROOT / ".github/workflows/deploy-gateway.yml").read_text(encoding="utf-8")
        self.assertRegex(text, r"unset [^\n]*\bGATEWAY_ACTIVE_KID\b")
        self.assertRegex(text, r"unset [^\n]*\bLEGAL_ADVISOR_GATEWAY_SECRET\b")

    def test_the_workflow_hands_over_and_unsets_the_same_keys(self):
        text = (ROOT / ".github/workflows/deploy-gateway.yml").read_text(encoding="utf-8")
        step = text.split("- name: Upload new keys")[1].split("- name:")[0]
        handed_over = set(re.findall(r"^ {10}(\w+): \$\{\{ secrets\.\1 \}\}$", step, re.M)) - {"CLOUDFLARE_API_TOKEN", "CLOUDFLARE_ACCOUNT_ID"}
        self.assertEqual(handed_over, set(re.search(r"unset (.+)", step)[1].split()))
        self.assertLessEqual({*gateway.VENDOR_KEYS, "PHOTOCULL_GATEWAY_SECRET", "MEDIA_INDEX_GATEWAY_SECRET",
                              "QSL_TELEGRAM_GATEWAY_SECRET"}, handed_over)

    def test_missing_keys_are_named_and_a_forgotten_caller_stops_the_upload(self):
        callers = {"callers": [{"id": "a", "auth": {"type": "machine_secret", "secret_env": "A_GATEWAY_SECRET"}}]}
        env = {"OPENAI_API_KEY": "a", "GEMINI_API_KEY": "", "A_GATEWAY_SECRET": " "}
        self.assertEqual(gateway.unset_keys(env, callers), ["GEMINI_API_KEY", "A_GATEWAY_SECRET"])
        with self.assertRaises(SystemExit) as stopped:
            gateway.unset_keys({"OPENAI_API_KEY": "a"}, callers)
        self.assertNotIn("A_GATEWAY_SECRET", str(stopped.exception))


class PublicLogTests(unittest.TestCase):
    def test_quiet_hides_output_but_keeps_input_exit_status_and_error_codes(self):
        def run(script, stdin=""):
            return subprocess.run([str(ROOT / "deploy/quiet.sh"), "Step", "bash", "-c", script], input=stdin, capture_output=True, text=True)

        good = run("cat; echo https://private.example")
        self.assertEqual((good.returncode, good.stdout, good.stderr), (0, "Step: done\n", ""))
        self.assertEqual(run('test "$(cat)" = secret', "secret").returncode, 0)
        bad = run("echo account 123 private; echo 'denied [code: 10000]' >&2; exit 3")
        self.assertEqual(bad.returncode, 3)
        self.assertIn("[code: 10000]", bad.stdout)
        self.assertNotIn("private", bad.stdout + bad.stderr)

    def test_deployments_run_only_from_main_in_a_protected_environment(self):
        for name, environment in (("deploy-policy", "broker-policy"), ("rotate-readonly-key", "broker-policy"), ("deploy-gateway", "gateway-production")):
            text = (ROOT / f".github/workflows/{name}.yml").read_text(encoding="utf-8")
            with self.subTest(name):
                self.assertIn(f"environment: {environment}\n", text)
                self.assertIn("github.ref == 'refs/heads/main'", text)
                self.assertEqual(re.findall(r"^  (\w+):$", text.split("permissions:")[0], re.M), ["workflow_dispatch"])
                self.assertNotIn("vars.", text)  # values of variables are shown in the log
                calls = text.count("wrangler secret") + text.count("wrangler deploy")
                self.assertEqual(calls, len(re.findall(r"quiet(?:\.sh)?\"? \S+[^\n]*(?: \\\n[^\n]*)?wrangler (?:secret|deploy)", text)))

    def test_agents_may_not_start_the_key_rotation(self):
        listed = json.loads((ROOT / ".github/governance/autoland.json").read_text(encoding="utf-8"))["ops_dispatch"]
        self.assertEqual(sorted(listed), ["deploy-gateway.yml", "deploy-policy.yml"])


if __name__ == "__main__":
    unittest.main()
