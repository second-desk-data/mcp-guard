import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from policy import (REDACTION_MARKER, AuditLog, CallBudget, Policy,
                    redact_text, redact_value)


class AllowlistTests(unittest.TestCase):

    def test_no_allowlist_allows_everything(self):
        policy = Policy()
        self.assertTrue(policy.allows("anything"))
        self.assertTrue(policy.allows("delete_everything"))

    def test_allowlist_permits_listed_tools(self):
        policy = Policy(allowed_tools=["read_file", "search_docs"])
        self.assertTrue(policy.allows("read_file"))
        self.assertTrue(policy.allows("search_docs"))

    def test_allowlist_blocks_unlisted_tools(self):
        policy = Policy(allowed_tools=["read_file"])
        self.assertFalse(policy.allows("write_file"))
        self.assertFalse(policy.allows("run_shell"))

    def test_empty_allowlist_blocks_everything(self):
        policy = Policy(allowed_tools=[])
        self.assertFalse(policy.allows("read_file"))

    def test_policy_from_dict(self):
        policy = Policy.from_dict({
            "allowed_tools": ["echo"],
            "max_calls_per_session": 5,
            "redact_responses": False,
        })
        self.assertTrue(policy.allows("echo"))
        self.assertEqual(policy.max_calls_per_session, 5)
        self.assertFalse(policy.redact_responses)

    def test_policy_from_dict_defaults(self):
        policy = Policy.from_dict({})
        self.assertIsNone(policy.allowed_tools)
        self.assertIsNone(policy.max_calls_per_session)
        self.assertTrue(policy.redact_responses)

    def test_policy_from_file(self):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".json", delete=False) as handle:
            json.dump({"allowed_tools": ["a"], "max_calls_per_session": 2},
                      handle)
            path = handle.name
        try:
            policy = Policy.from_file(path)
            self.assertTrue(policy.allows("a"))
            self.assertEqual(policy.max_calls_per_session, 2)
        finally:
            os.unlink(path)


class BudgetTests(unittest.TestCase):

    def test_unlimited_budget_never_runs_out(self):
        budget = CallBudget(None)
        for _ in range(1000):
            self.assertTrue(budget.try_consume())
        self.assertIsNone(budget.remaining)

    def test_budget_allows_up_to_the_limit(self):
        budget = CallBudget(3)
        self.assertTrue(budget.try_consume())
        self.assertTrue(budget.try_consume())
        self.assertTrue(budget.try_consume())

    def test_budget_blocks_past_the_limit(self):
        budget = CallBudget(2)
        self.assertTrue(budget.try_consume())
        self.assertTrue(budget.try_consume())
        self.assertFalse(budget.try_consume())
        self.assertFalse(budget.try_consume())

    def test_zero_budget_blocks_everything(self):
        budget = CallBudget(0)
        self.assertFalse(budget.try_consume())

    def test_remaining_counts_down(self):
        budget = CallBudget(3)
        self.assertEqual(budget.remaining, 3)
        budget.try_consume()
        self.assertEqual(budget.remaining, 2)
        budget.try_consume()
        budget.try_consume()
        self.assertEqual(budget.remaining, 0)
        budget.try_consume()
        self.assertEqual(budget.remaining, 0)


class RedactorTests(unittest.TestCase):

    def test_openai_style_key_is_redacted(self):
        text, count = redact_text("key is sk-abcdef1234567890 ok")
        self.assertNotIn("sk-abcdef1234567890", text)
        self.assertIn(REDACTION_MARKER, text)
        self.assertEqual(count, 1)

    def test_bearer_token_is_redacted(self):
        text, count = redact_text("Authorization: Bearer abc123DEF-._~+/xyz==")
        self.assertNotIn("abc123DEF", text)
        self.assertIn(REDACTION_MARKER, text)
        self.assertEqual(count, 1)

    def test_aws_key_id_is_redacted(self):
        text, _ = redact_text("id AKIAIOSFODNN7EXAMPLE here")
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", text)
        self.assertIn(REDACTION_MARKER, text)

    def test_github_token_is_redacted(self):
        token = "ghp_" + "a" * 36
        text, _ = redact_text("token " + token)
        self.assertNotIn(token, text)
        self.assertIn(REDACTION_MARKER, text)

    def test_long_hex_string_is_redacted(self):
        secret = "0123456789abcdef" * 4
        text, _ = redact_text("digest " + secret)
        self.assertNotIn(secret, text)
        self.assertIn(REDACTION_MARKER, text)

    def test_short_hex_string_is_left_alone(self):
        text, count = redact_text("color #ff00aa and id deadbeef")
        self.assertIn("deadbeef", text)
        self.assertEqual(count, 0)

    def test_plain_text_is_unchanged(self):
        original = "The file has 42 lines and no secrets."
        text, count = redact_text(original)
        self.assertEqual(text, original)
        self.assertEqual(count, 0)

    def test_redact_value_walks_nested_json(self):
        value = {
            "result": {
                "content": [
                    {"type": "text", "text": "token sk-abcdef1234567890"},
                    {"type": "text", "text": "nothing here"},
                ],
                "count": 7,
                "ok": True,
            }
        }
        redacted, count = redact_value(value)
        self.assertEqual(count, 1)
        text = redacted["result"]["content"][0]["text"]
        self.assertIn(REDACTION_MARKER, text)
        self.assertEqual(redacted["result"]["content"][1]["text"],
                         "nothing here")
        self.assertEqual(redacted["result"]["count"], 7)
        self.assertTrue(redacted["result"]["ok"])


class AuditLogTests(unittest.TestCase):

    def setUp(self):
        fd, self.path = tempfile.mkstemp(suffix=".jsonl")
        os.close(fd)
        os.unlink(self.path)

    def tearDown(self):
        if os.path.exists(self.path):
            os.unlink(self.path)

    def read_entries(self):
        with open(self.path, "r", encoding="utf-8") as handle:
            return [json.loads(line) for line in handle if line.strip()]

    def test_append_writes_entries(self):
        log = AuditLog(self.path)
        log.append("session_start", {"server": "fake"})
        log.append("tool_call_allowed", {"tool": "echo"})
        entries = self.read_entries()
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0]["event"], "session_start")
        self.assertEqual(entries[0]["details"]["server"], "fake")
        self.assertEqual(entries[1]["seq"], 1)

    def test_chain_links_each_entry_to_the_previous(self):
        log = AuditLog(self.path)
        log.append("one")
        log.append("two")
        entries = self.read_entries()
        self.assertEqual(entries[1]["prev_hash"], entries[0]["hash"])

    def test_verify_accepts_an_untouched_log(self):
        log = AuditLog(self.path)
        for i in range(5):
            log.append("event_%d" % i)
        self.assertTrue(AuditLog.verify(self.path))

    def test_verify_rejects_an_edited_entry(self):
        log = AuditLog(self.path)
        log.append("tool_call_allowed", {"tool": "echo"})
        log.append("tool_call_allowed", {"tool": "echo"})
        entries = self.read_entries()
        entries[0]["details"]["tool"] = "run_shell"
        with open(self.path, "w", encoding="utf-8") as handle:
            for entry in entries:
                handle.write(json.dumps(entry, sort_keys=True) + "\n")
        self.assertFalse(AuditLog.verify(self.path))

    def test_verify_accepts_a_prefix_of_the_log(self):
        # A chain proves the entries present were not altered. A log cut
        # short at the end is still a valid chain for the entries it holds,
        # which is why the guard also records session end events itself.
        log = AuditLog(self.path)
        log.append("one")
        log.append("two")
        log.append("three")
        entries = self.read_entries()
        with open(self.path, "w", encoding="utf-8") as handle:
            for entry in entries[:2]:
                handle.write(json.dumps(entry, sort_keys=True) + "\n")
        self.assertTrue(AuditLog.verify(self.path))

    def test_verify_rejects_a_gap_in_the_middle(self):
        log = AuditLog(self.path)
        log.append("one")
        log.append("two")
        log.append("three")
        entries = self.read_entries()
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(entries[0], sort_keys=True) + "\n")
            handle.write(json.dumps(entries[2], sort_keys=True) + "\n")
        self.assertFalse(AuditLog.verify(self.path))

    def test_verify_missing_file_is_false(self):
        self.assertFalse(AuditLog.verify(self.path + ".nope"))

    def test_appending_resumes_the_existing_chain(self):
        log = AuditLog(self.path)
        log.append("one")
        log.append("two")
        resumed = AuditLog(self.path)
        resumed.append("three")
        entries = self.read_entries()
        self.assertEqual(len(entries), 3)
        self.assertEqual(entries[2]["seq"], 2)
        self.assertTrue(AuditLog.verify(self.path))


if __name__ == "__main__":
    unittest.main()
