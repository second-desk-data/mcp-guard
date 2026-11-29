# mcp-guard

A runtime guard that sits between an AI agent and a stdio MCP server.

mcp-guard launches the MCP server as a subprocess and passes JSON RPC messages between the agent and the server in both directions. On the way through, it enforces a policy you write in a small JSON file:

- **Tool allowlist.** Calls to tools that are not on the list are blocked and answered with a JSON RPC error. The call never reaches the server.
- **Per session call budget.** After the budget is spent, further tool calls are blocked for the rest of the session.
- **Secret redaction in responses.** Common secret shapes in server responses, such as API key prefixes, bearer tokens, and long hex strings, are replaced with a `[REDACTED]` marker before the agent sees them.
- **Audit log.** Every session start, allowed call, blocked call, and redaction is appended to a JSON Lines log. Each entry carries a hash of the previous entry, so a log that was edited after the fact fails verification.

## Why this exists

An agent with tool access needs limits at runtime, not only tests before release. A test suite can check what a tool does on the day it is written. It cannot stop the agent from calling a tool it was never supposed to touch, from calling tools thousands of times in a loop, or from reading a secret out of a tool response and repeating it somewhere it does not belong. Those are runtime events, so the guard has to sit in the runtime path, between the agent and the server, where it can say no and keep a record of having said it.

## How it works

The code is split in two parts:

- `policy.py` is the policy engine: the allowlist check, the budget counter, the redactor, and the hash chained audit log. It is importable and fully testable without a live server.
- `mcp_guard.py` is the proxy. It reads a policy file, launches the server command you give it, and applies the policy to the traffic.

## Usage

Write a policy file. This example allows two tools, allows 100 tool calls per session, and turns response redaction on:

```json
{
  "allowed_tools": ["read_file", "search_docs"],
  "max_calls_per_session": 100,
  "redact_responses": true
}
```

Policy fields:

- `allowed_tools`: a list of tool names the agent may call. Omit the field, or set it to `null`, to allow every tool.
- `max_calls_per_session`: the maximum number of tool calls allowed in one session. Omit it, or set it to `null`, for no budget limit.
- `redact_responses`: `true` or `false`. Defaults to `true`.

Then point your agent at mcp-guard instead of at the server directly. Everything after `--` is the server command, exactly as you would normally run it:

```
python3 mcp_guard.py --policy policy.json --audit-log audit.jsonl -- python3 my_mcp_server.py
```

The agent talks to mcp-guard over stdio, in the same newline delimited JSON RPC format it would use with the server. Blocked calls come back as JSON RPC errors with code `-32001` and a message that names the reason: the tool is not on the allowlist, or the session budget is spent.

## Checking the audit log

The audit log is plain JSON Lines, one entry per line. To verify that a log has not been edited, run:

```
python3 -c "from policy import AuditLog; print(AuditLog.verify('audit.jsonl'))"
```

It prints `True` when the hash chain is intact and `False` when any entry was changed, removed, or reordered.

## Honest limits

- **Stdio transport only.** mcp-guard guards servers that speak JSON RPC over standard input and output. It does not cover HTTP or websocket MCP transports.
- **Pattern based redaction is not a guarantee.** The redactor catches common secret shapes. A secret in an unusual format, split across fields, encoded, or spelled out will pass through. Treat redaction as a safety net, not as proof that no secret can leak.
- **The budget counts calls, not cost.** One call can still be expensive or destructive if the tool behind it is. The allowlist is the control that decides which tools exist for the agent at all.
- **The audit log proves tampering, not truth.** The hash chain shows whether the log was altered after writing. It cannot prove the events recorded were the only events that happened if the guard itself was bypassed, so run the server only through the guard.

## Tests

```
python3 -m unittest discover -s tests -v
```

The suite covers every policy component and includes an end to end test that runs the proxy against a small fake stdio MCP server.

## License

MIT. See `LICENSE`.
