"""Policy engine for mcp-guard.

This module holds every enforcement decision the proxy makes, kept separate
from the proxy itself so each piece can be tested without a live MCP server:

- Policy: which tools may be called, and whether responses get redacted.
- CallBudget: a thread safe counter for the per session call budget.
- redact_text / redact_value: pattern based secret redaction.
- AuditLog: an append only JSON Lines log whose entries are hash chained.
"""

import hashlib
import json
import re
import threading
import time

REDACTION_MARKER = "[REDACTED]"

GENESIS_HASH = "0" * 64

# Each pattern matches a common secret shape. Redaction is a safety net for
# well known formats, not a guarantee that every secret shape is caught.
_SECRET_PATTERNS = [
    # Bearer tokens in authorization style strings.
    re.compile(r"(?i)bearer\s+[A-Za-z0-9\-._~+/]+=*"),
    # OpenAI style keys.
    re.compile(r"sk-[A-Za-z0-9_\-]{8,}"),
    # Anthropic style keys.
    re.compile(r"sk-ant-[A-Za-z0-9_\-]{8,}"),
    # AWS access key ids.
    re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    # GitHub tokens.
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    # Slack tokens.
    re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}"),
    # Long hex strings, the shape of many API keys and session tokens.
    re.compile(r"\b[0-9a-fA-F]{32,}\b"),
]


def redact_text(text):
    """Replace common secret shapes in a string.

    Returns a pair of the redacted string and the number of replacements.
    """
    count = 0
    for pattern in _SECRET_PATTERNS:
        text, made = pattern.subn(REDACTION_MARKER, text)
        count += made
    return text, count


def redact_value(value):
    """Redact secrets in every string inside a JSON value.

    Walks dicts and lists recursively. Returns a pair of the redacted value
    and the total number of replacements made.
    """
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        total = 0
        out = []
        for item in value:
            new_item, made = redact_value(item)
            out.append(new_item)
            total += made
        return out, total
    if isinstance(value, dict):
        total = 0
        out = {}
        for key, item in value.items():
            new_item, made = redact_value(item)
            out[key] = new_item
            total += made
        return out, total
    return value, 0


class Policy:
    """The enforcement policy loaded from a JSON policy file."""

    def __init__(self, allowed_tools=None, max_calls_per_session=None,
                 redact_responses=True):
        if allowed_tools is not None:
            allowed_tools = list(allowed_tools)
        self.allowed_tools = allowed_tools
        self.max_calls_per_session = max_calls_per_session
        self.redact_responses = bool(redact_responses)

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict):
            raise ValueError("policy must be a JSON object")
        return cls(
            allowed_tools=data.get("allowed_tools"),
            max_calls_per_session=data.get("max_calls_per_session"),
            redact_responses=data.get("redact_responses", True),
        )

    @classmethod
    def from_file(cls, path):
        with open(path, "r", encoding="utf-8") as handle:
            return cls.from_dict(json.load(handle))

    def allows(self, tool_name):
        """True when the tool may be called under this policy.

        A policy with no allowlist allows every tool.
        """
        if self.allowed_tools is None:
            return True
        return tool_name in self.allowed_tools


class CallBudget:
    """A thread safe counter for the per session call budget.

    A limit of None means the budget never runs out.
    """

    def __init__(self, limit=None):
        self.limit = limit
        self.used = 0
        self._lock = threading.Lock()

    def try_consume(self):
        """Take one call from the budget. False when the budget is spent."""
        with self._lock:
            if self.limit is not None and self.used >= self.limit:
                return False
            self.used += 1
            return True

    @property
    def remaining(self):
        if self.limit is None:
            return None
        return max(0, self.limit - self.used)


def _entry_hash(prev_hash, payload):
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((prev_hash + canonical).encode("utf-8")).hexdigest()


class AuditLog:
    """Append only JSON Lines audit log with a hash chain.

    Every entry records the hash of the entry before it and its own hash,
    computed over the entry contents. Editing, removing, or reordering an
    entry breaks the chain, and verify() reports False.
    """

    def __init__(self, path):
        self.path = path
        self._lock = threading.Lock()
        self._seq = 0
        self._prev_hash = GENESIS_HASH
        # Resume the chain when appending to a log that already has entries,
        # so a restarted guard continues the same chain instead of forking it.
        try:
            with open(path, "r", encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if line:
                        last = json.loads(line)
                        self._seq = int(last["seq"]) + 1
                        self._prev_hash = last["hash"]
        except FileNotFoundError:
            pass

    def append(self, event, details=None):
        """Append one entry and return it."""
        with self._lock:
            entry = {
                "seq": self._seq,
                "ts": round(time.time(), 3),
                "event": event,
                "details": details or {},
                "prev_hash": self._prev_hash,
            }
            entry["hash"] = _entry_hash(self._prev_hash, entry)
            with open(self.path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry, sort_keys=True) + "\n")
            self._seq += 1
            self._prev_hash = entry["hash"]
            return entry

    @staticmethod
    def verify(path):
        """True when every entry in the log still matches the hash chain."""
        prev_hash = GENESIS_HASH
        expected_seq = 0
        try:
            with open(path, "r", encoding="utf-8") as handle:
                lines = [line for line in handle if line.strip()]
        except FileNotFoundError:
            return False
        for line in lines:
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                return False
            if entry.get("seq") != expected_seq:
                return False
            if entry.get("prev_hash") != prev_hash:
                return False
            payload = {k: v for k, v in entry.items() if k != "hash"}
            if entry.get("hash") != _entry_hash(prev_hash, payload):
                return False
            prev_hash = entry["hash"]
            expected_seq += 1
        return True
