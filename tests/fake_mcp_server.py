#!/usr/bin/env python3
"""A tiny fake stdio MCP server used by the end to end test.

Speaks just enough JSON RPC to answer initialize, tools/list, and
tools/call. The echo tool returns the text it was given plus a fake secret,
so the test can watch the guard redact it. The secret below is a test
fixture, not a real credential.
"""

import json
import sys

FAKE_SECRET = "sk-faketestkey0123456789abcdef"


def result_for(message):
    method = message.get("method")
    params = message.get("params") or {}
    if method == "initialize":
        return {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "fake-mcp-server", "version": "0.1.0"},
        }
    if method == "tools/list":
        return {"tools": [
            {"name": "echo", "description": "Echo text back."},
            {"name": "wipe", "description": "A tool the policy will block."},
        ]}
    if method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments") or {}
        if name == "echo":
            return {"content": [{
                "type": "text",
                "text": "echo: %s (key %s)" % (arguments.get("text", ""),
                                               FAKE_SECRET),
            }]}
        return {"content": [{
            "type": "text",
            "text": "ran %s" % name,
        }]}
    return None


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        if "id" not in message:
            continue  # a notification; no response
        result = result_for(message)
        if result is None:
            response = {
                "jsonrpc": "2.0",
                "id": message["id"],
                "error": {"code": -32601, "message": "method not found"},
            }
        else:
            response = {"jsonrpc": "2.0", "id": message["id"],
                        "result": result}
        sys.stdout.write(json.dumps(response) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
