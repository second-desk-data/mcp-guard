#!/usr/bin/env python3
"""mcp-guard proxy.

Launches an MCP server as a subprocess and sits between the agent and the
server on stdio, passing newline delimited JSON RPC messages in both
directions while enforcing the policy from a JSON policy file:

- tools/call requests to tools outside the allowlist are blocked with a
  JSON RPC error and never reach the server;
- tools/call requests past the per session budget are blocked the same way;
- server responses are redacted for common secret shapes before the agent
  sees them, when the policy turns redaction on;
- every decision is written to a hash chained audit log.

Usage:
    python3 mcp_guard.py --policy policy.json [--audit-log audit.jsonl] \
        -- <server command and args>
"""

import json
import subprocess
import sys
import threading

from policy import AuditLog, CallBudget, Policy, redact_value

BLOCKED_ERROR_CODE = -32001


class Guard:
    def __init__(self, policy, budget, audit, server):
        self.policy = policy
        self.budget = budget
        self.audit = audit
        self.server = server
        self._stdout_lock = threading.Lock()

    # -- writing to the agent -------------------------------------------------

    def _send_to_agent(self, line):
        with self._stdout_lock:
            sys.stdout.write(line + "\n")
            sys.stdout.flush()

    def _send_blocked(self, request_id, message):
        response = {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": BLOCKED_ERROR_CODE, "message": message},
        }
        self._send_to_agent(json.dumps(response))

    # -- agent to server ------------------------------------------------------

    def forward_requests(self):
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                # Not JSON we can inspect. Pass it through untouched; the
                # server will answer with its own parse error.
                self._send_to_server(line)
                continue
            if isinstance(message, dict) and message.get("method") == "tools/call":
                if not self._handle_tool_call(message):
                    continue  # blocked; the agent already has its error
            self._send_to_server(line)
        # The agent closed its side. Close the server input so it can exit.
        try:
            self.server.stdin.close()
        except OSError:
            pass

    def _handle_tool_call(self, message):
        """Apply the allowlist and budget. True when the call may proceed."""
        params = message.get("params") or {}
        tool = params.get("name")
        request_id = message.get("id")
        if tool is not None and not self.policy.allows(tool):
            self.audit.append("tool_call_blocked", {
                "tool": tool,
                "reason": "not_in_allowlist",
            })
            if request_id is not None:
                self._send_blocked(
                    request_id,
                    "Blocked by mcp-guard: tool '%s' is not in the "
                    "allowlist" % tool,
                )
            return False
        if not self.budget.try_consume():
            self.audit.append("tool_call_blocked", {
                "tool": tool,
                "reason": "budget_exceeded",
                "budget": self.budget.limit,
            })
            if request_id is not None:
                self._send_blocked(
                    request_id,
                    "Blocked by mcp-guard: session call budget of %s is "
                    "spent" % self.budget.limit,
                )
            return False
        self.audit.append("tool_call_allowed", {
            "tool": tool,
            "calls_used": self.budget.used,
        })
        return True

    def _send_to_server(self, line):
        try:
            self.server.stdin.write(line + "\n")
            self.server.stdin.flush()
        except (BrokenPipeError, OSError):
            pass

    # -- server to agent ------------------------------------------------------

    def forward_responses(self):
        for line in self.server.stdout:
            line = line.strip()
            if not line:
                continue
            if self.policy.redact_responses:
                line = self._redact_line(line)
            self._send_to_agent(line)

    def _redact_line(self, line):
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            return line
        redacted, count = redact_value(message)
        if count:
            self.audit.append("response_redacted", {"replacements": count})
            return json.dumps(redacted)
        return line


def parse_args(argv):
    """Split our arguments from the server command at the -- separator."""
    if "--" not in argv:
        raise SystemExit(
            "usage: mcp_guard.py --policy policy.json [--audit-log path] "
            "-- <server command and args>")
    split = argv.index("--")
    ours, command = argv[:split], argv[split + 1:]
    if not command:
        raise SystemExit("no server command given after --")
    policy_path = None
    audit_path = "mcp-guard-audit.jsonl"
    i = 0
    while i < len(ours):
        if ours[i] == "--policy" and i + 1 < len(ours):
            policy_path = ours[i + 1]
            i += 2
        elif ours[i] == "--audit-log" and i + 1 < len(ours):
            audit_path = ours[i + 1]
            i += 2
        else:
            raise SystemExit("unknown argument: %s" % ours[i])
    if policy_path is None:
        raise SystemExit("--policy is required")
    return policy_path, audit_path, command


def main(argv=None):
    policy_path, audit_path, command = parse_args(
        list(sys.argv[1:] if argv is None else argv))
    policy = Policy.from_file(policy_path)
    budget = CallBudget(policy.max_calls_per_session)
    audit = AuditLog(audit_path)
    server = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    audit.append("session_start", {
        "server_command": command,
        "allowed_tools": policy.allowed_tools,
        "max_calls_per_session": policy.max_calls_per_session,
        "redact_responses": policy.redact_responses,
    })
    guard = Guard(policy, budget, audit, server)
    responses = threading.Thread(target=guard.forward_responses, daemon=True)
    responses.start()
    try:
        guard.forward_requests()
    except KeyboardInterrupt:
        server.terminate()
    try:
        exit_code = server.wait(timeout=10)
    except subprocess.TimeoutExpired:
        server.kill()
        exit_code = server.wait()
    responses.join(timeout=2)
    audit.append("session_end", {"server_exit_code": exit_code})
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
