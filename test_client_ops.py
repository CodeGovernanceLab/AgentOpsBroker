"""`ops run` reports the coordinator's answer. No network: GitHub and the broker are stubbed."""
import contextlib
import io
import json
from pathlib import Path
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


if __name__ == "__main__":
    unittest.main()
