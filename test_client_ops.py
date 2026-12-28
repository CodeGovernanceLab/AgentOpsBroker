"""`ops run` reports the coordinator's answer. No network: GitHub and the broker are stubbed."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error

SOURCE = Path(__file__).with_name("client").read_text(encoding="utf-8")
BOT = {"type": "Bot", "login": "agentops-coordinator[bot]"}


def client():
    """The client's functions without its command dispatch at the end of the file."""
    names = {"__name__": "client"}
    exec(compile(SOURCE[:SOURCE.index("\nif sys.argv[0]")], "client", "exec"), names)
    names["mint"] = lambda *_a, **_k: {"token": "synthetic", "revoked": True, "number": 7}
    return names


class OpsAnswerTests(unittest.TestCase):
    def ask(self, *answers, args=()):
        """Run `ops run`; each answer is a comment list or an HTTP status."""
        names, queue, urls = client(), list(answers), []

        def open_url(req, timeout):
            urls.append(req.full_url)
            answer = queue.pop(0) if len(queue) > 1 else queue[0]
            if isinstance(answer, int):
                raise urllib.error.HTTPError(req.full_url, answer, "", {}, io.BytesIO())
            return io.BytesIO(json.dumps(answer).encode())

        names["u"].build_opener, original = (lambda *_: type("O", (), {"open": staticmethod(open_url)})), names["u"].build_opener
        real_sleep, time.sleep = time.sleep, lambda _s: None
        out, code = io.StringIO(), 0
        try:
            with contextlib.redirect_stdout(out):
                names["relay_ops"](["run", "check.yml", "-R", "example/app", *args])
        except SystemExit as exc:
            code = str(exc)
        finally:
            names["u"].build_opener, time.sleep = original, real_sleep
        return out.getvalue(), code, urls

    def test_done_is_printed_after_waiting(self):
        out, code, urls = self.ask([], 502, [{"user": BOT, "body": "Autoland:\n- `run check.yml` on `main`: done"}])
        self.assertEqual(code, 0)
        self.assertIn("issues/7\n`run check.yml` on `main`: done", out)
        self.assertEqual(set(urls), {"https://api.github.com/repos/example/app/issues/7/comments?per_page=30"})

    def test_refused_and_failed_exit_non_zero(self):
        for line in ("`run check.yml`: refused, not in this repository's list", "`run check.yml` on `main`: failed (422)"):
            out, code, _ = self.ask([{"user": BOT, "body": f"Autoland:\n- {line}\n<!-- state -->"}])
            self.assertIn(line, out)
            self.assertIn("not carried out", code)

    def test_other_authors_are_ignored(self):
        fake = [{"user": {"type": "User", "login": "agentops-coordinator"}, "body": "Autoland:\n- `run check.yml` on `main`: done"}]
        _, code, _ = self.ask(fake, args=("--wait", "1"))
        self.assertIn("no answer yet", code)

    def test_unreadable_answer_and_no_wait_are_not_errors(self):
        out, code, _ = self.ask(403)
        self.assertEqual(code, 0)
        self.assertIn("not readable", out)
        _, code, urls = self.ask([], args=("--wait", "0"))
        self.assertEqual((code, urls), (0, []))


class GhAuthDispatchTests(unittest.TestCase):
    def _run_gh_wrapper(self, argv):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / ".config" / "agentops" / "broker"
            cfg.mkdir(parents=True)
            fake_gh = root / "real-gh"
            fake_gh.write_text("#!/bin/sh\necho RAW_GH:$*\n", encoding="utf-8")
            fake_gh.chmod(0o755)
            (cfg / "gh-path").write_text(str(fake_gh) + "\n", encoding="utf-8")
            (cfg / "url").write_text("https://invalid.example/not-workers\n", encoding="utf-8")
            (cfg / "device").write_text("0" * 64 + "\n", encoding="utf-8")
            gh_link = root / "gh"
            gh_link.symlink_to(Path(__file__).with_name("client").resolve())
            env = {**os.environ, "HOME": str(root)}
            return subprocess.run([str(gh_link), *argv], capture_output=True, text=True, env=env)

    def test_auth_as_subcommand_passes_through_but_argument_value_does_not_bypass(self):
        direct = self._run_gh_wrapper(["auth", "status"])
        self.assertEqual(direct.returncode, 0)
        self.assertIn("RAW_GH:auth status", direct.stdout)

        bypass = self._run_gh_wrapper(["issue", "list", "-R", "example/app", "--search", "auth"])
        self.assertNotEqual(bypass.returncode, 0)
        self.assertNotIn("RAW_GH:", bypass.stdout)
        self.assertIn("AgentOps Builder:", bypass.stderr)


if __name__ == "__main__":
    unittest.main()
