import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)

from policy import AuditLog  # noqa: E402

FAKE_SERVER = os.path.join(ROOT, "tests", "fake_mcp_server.py")
GUARD = os.path.join(ROOT, "mcp_guard.py")
FAKE_SECRET = "sk-faketestkey0123456789abcdef"


class EndToEndTests(unittest.TestCase):

    def run_guard(self, policy, requests):
        """Run the proxy against the fake server and collect responses."""
        with tempfile.TemporaryDirectory() as tmp:
            policy_path = os.path.join(tmp, "policy.json")
            audit_path = os.path.join(tmp, "audit.jsonl")
            with open(policy_path, "w", encoding="utf-8") as handle:
                json.dump(policy, handle)
            proc = subprocess.Popen(
                [sys.executable, GUARD,
                 "--policy", policy_path,
                 "--audit-log", audit_path,
                 "--", sys.executable, FAKE_SERVER],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            payload = "".join(json.dumps(r) + "\n" for r in requests)
            out, _ = proc.communicate(payload, timeout=30)
            responses = {}
            for line in out.splitlines():
                if line.strip():
                    message = json.loads(line)
                    responses[message["id"]] = message
            with open(audit_path, "r", encoding="utf-8") as handle:
                audit = [json.loads(line) for line in handle if line.strip()]
            chain_ok = AuditLog.verify(audit_path)
            return proc.returncode, responses, audit, chain_ok

    def test_initialize_passes_through(self):
        code, responses, _, _ = self.run_guard({}, [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {}},
        ])
        self.assertEqual(code, 0)
        self.assertIn("result", responses[1])
        self.assertEqual(responses[1]["result"]["serverInfo"]["name"],
                         "fake-mcp-server")

    def test_allowed_call_reaches_the_server_and_is_redacted(self):
        code, responses, _, _ = self.run_guard(
            {"allowed_tools": ["echo"]},
            [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                 "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                 "params": {"name": "echo", "arguments": {"text": "hi"}}},
            ])
        self.assertEqual(code, 0)
        text = responses[2]["result"]["content"][0]["text"]
        self.assertIn("echo: hi", text)
        self.assertNotIn(FAKE_SECRET, text)
        self.assertIn("[REDACTED]", text)

    def test_unlisted_tool_is_blocked_and_never_runs(self):
        _, responses, audit, _ = self.run_guard(
            {"allowed_tools": ["echo"]},
            [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                 "params": {"name": "wipe", "arguments": {}}},
            ])
        self.assertIn("error", responses[1])
        self.assertEqual(responses[1]["error"]["code"], -32001)
        self.assertIn("allowlist", responses[1]["error"]["message"])
        blocked = [e for e in audit if e["event"] == "tool_call_blocked"]
        self.assertEqual(len(blocked), 1)
        self.assertEqual(blocked[0]["details"]["reason"], "not_in_allowlist")

    def test_budget_blocks_calls_past_the_limit(self):
        _, responses, audit, _ = self.run_guard(
            {"allowed_tools": ["echo"], "max_calls_per_session": 1},
            [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                 "params": {"name": "echo", "arguments": {"text": "one"}}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                 "params": {"name": "echo", "arguments": {"text": "two"}}},
            ])
        self.assertIn("result", responses[1])
        self.assertIn("error", responses[2])
        self.assertIn("budget", responses[2]["error"]["message"])
        reasons = [e["details"].get("reason") for e in audit
                   if e["event"] == "tool_call_blocked"]
        self.assertEqual(reasons, ["budget_exceeded"])

    def test_blocked_calls_do_not_spend_the_budget(self):
        _, responses, _, _ = self.run_guard(
            {"allowed_tools": ["echo"], "max_calls_per_session": 1},
            [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                 "params": {"name": "wipe", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                 "params": {"name": "echo", "arguments": {"text": "ok"}}},
            ])
        self.assertIn("error", responses[1])
        self.assertIn("result", responses[2])

    def test_redaction_can_be_turned_off(self):
        _, responses, _, _ = self.run_guard(
            {"allowed_tools": ["echo"], "redact_responses": False},
            [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                 "params": {"name": "echo", "arguments": {"text": "hi"}}},
            ])
        text = responses[1]["result"]["content"][0]["text"]
        self.assertIn(FAKE_SECRET, text)

    def test_audit_log_records_the_session_and_verifies(self):
        _, _, audit, chain_ok = self.run_guard(
            {"allowed_tools": ["echo"]},
            [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                 "params": {"name": "echo", "arguments": {"text": "hi"}}},
            ])
        events = [e["event"] for e in audit]
        self.assertEqual(events[0], "session_start")
        self.assertIn("tool_call_allowed", events)
        self.assertIn("response_redacted", events)
        self.assertEqual(events[-1], "session_end")
        self.assertTrue(chain_ok)


if __name__ == "__main__":
    unittest.main()
