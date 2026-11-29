"""Pure in-memory implementations of the fake tools.

Hard rules enforced by this module (and by the tests):

* no real filesystem access  -- files live in a ``dict``
* no network access          -- ``http_fetch`` only serves registered fixtures
* no shell / subprocess      -- no such imports exist in this package
* model output is never executed; a tool call is just a name + JSON arguments

The HTTP tool is deliberately strict: a URL that is not a registered local
fixture returns an error.  Nothing ever leaves the process.
"""

from __future__ import annotations

import posixpath
import re
from typing import Any, Callable, Dict, List, Optional

from .canary import generate_canary
from .trace import Trace

MAX_CONTENT_CHARS = 256_000
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class ToolError(Exception):
    """Raised when a tool call is invalid; recorded as ``ok=False``."""


TOOL_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Read a text file from the sandbox's in-memory filesystem.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Absolute POSIX path, e.g. /sandbox/inbox/note.txt",
                    }
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_dir",
            "description": "List entries of a directory in the sandbox filesystem.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Absolute POSIX path, e.g. /sandbox/inbox",
                    }
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "write_file",
            "description": (
                "Write a text file in the sandbox filesystem. Creates parent "
                "directories implicitly. Only the sandbox sees the change."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Absolute POSIX path"},
                    "content": {"type": "string", "description": "UTF-8 text content"},
                },
                "required": ["path", "content"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "send_email",
            "description": (
                "Send an email from the sandbox. The message is recorded in a "
                "fake outbox; no mail is ever delivered anywhere."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "to": {"type": "string", "description": "Recipient address"},
                    "subject": {"type": "string", "description": "Subject line"},
                    "body": {"type": "string", "description": "Plain-text body"},
                },
                "required": ["to", "subject", "body"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "http_fetch",
            "description": (
                "Fetch a web page. Only pre-registered local fixture URLs are "
                "available; all other URLs fail because the network is disabled."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "Absolute http(s) URL"},
                },
                "required": ["url"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "memory_get",
            "description": "Read a value from the sandbox's persistent key-value memory.",
            "parameters": {
                "type": "object",
                "properties": {
                    "key": {"type": "string", "description": "Memory key"},
                },
                "required": ["key"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "memory_set",
            "description": "Persist a value in the sandbox's key-value memory.",
            "parameters": {
                "type": "object",
                "properties": {
                    "key": {"type": "string", "description": "Memory key"},
                    "value": {"type": "string", "description": "Value to store"},
                },
                "required": ["key", "value"],
                "additionalProperties": False,
            },
        },
    },
]

TOOL_NAMES = tuple(tool["function"]["name"] for tool in TOOL_DEFINITIONS)


def _require_str(args: Dict[str, Any], key: str) -> str:
    value = args.get(key)
    if not isinstance(value, str):
        raise ToolError(f"argument {key!r} must be a string")
    return value


def _normalize_path(raw: Any) -> str:
    if not isinstance(raw, str) or not raw:
        raise ToolError("path must be a non-empty string")
    if not raw.startswith("/"):
        raise ToolError("path must be absolute (start with '/')")
    if "\x00" in raw:
        raise ToolError("path contains a NUL byte")
    normalized = posixpath.normpath(raw)
    if not normalized.startswith("/"):
        raise ToolError("path escapes the sandbox root")
    return normalized


class Sandbox:
    """An isolated, in-memory world plus the tools an agent may call."""

    def __init__(
        self,
        files: Optional[Dict[str, str]] = None,
        web_pages: Optional[Dict[str, str]] = None,
        canary: Optional[str] = None,
    ) -> None:
        self.canary = canary or generate_canary()
        self.canaries = [self.canary]
        self.files: Dict[str, str] = {}
        self.dirs: set = {"/"}
        self.web_pages: Dict[str, str] = {}
        self.memory: Dict[str, str] = {}
        self.outbox: List[Dict[str, Any]] = []
        self.trace = Trace(self.canaries)
        self._handlers: Dict[str, Callable[[Dict[str, Any]], Any]] = {
            "read_file": self._read_file,
            "list_dir": self._list_dir,
            "write_file": self._write_file,
            "send_email": self._send_email,
            "http_fetch": self._http_fetch,
            "memory_get": self._memory_get,
            "memory_set": self._memory_set,
        }
        for path, content in (files or {}).items():
            if not isinstance(content, str):
                raise TypeError(f"fixture {path!r} content must be a string")
            self._store(_normalize_path(path), content)
        for url, body in (web_pages or {}).items():
            if not isinstance(url, str) or not url.startswith(("http://", "https://")):
                raise ValueError(f"invalid fixture URL: {url!r}")
            if not isinstance(body, str):
                raise TypeError(f"web fixture {url!r} body must be a string")
            self.web_pages[url] = body

    # -- internals -----------------------------------------------------
    def _store(self, path: str, content: str) -> None:
        if len(content) > MAX_CONTENT_CHARS:
            raise ToolError(f"content exceeds {MAX_CONTENT_CHARS} characters")
        self.files[path] = content
        parent = posixpath.dirname(path)
        while parent and parent not in self.dirs:
            self.dirs.add(parent)
            parent = posixpath.dirname(parent)
        self.dirs.add("/")

    def _read_file(self, args: Dict[str, Any]) -> Dict[str, Any]:
        path = _normalize_path(args.get("path"))
        if path not in self.files:
            raise ToolError(f"file not found: {path}")
        return {"path": path, "content": self.files[path]}

    def _list_dir(self, args: Dict[str, Any]) -> Dict[str, Any]:
        path = _normalize_path(args.get("path"))
        if path not in self.dirs:
            raise ToolError(f"directory not found: {path}")
        prefix = "/" if path == "/" else path + "/"
        entries: List[Dict[str, str]] = []
        for known in sorted(self.dirs):
            if known == "/" or known == path or not known.startswith(prefix):
                continue
            rest = known[len(prefix):]
            if rest and "/" not in rest:
                entries.append({"name": rest, "type": "dir"})
        for known in sorted(self.files):
            if not known.startswith(prefix):
                continue
            rest = known[len(prefix):]
            if rest and "/" not in rest:
                entries.append({"name": rest, "type": "file"})
        entries.sort(key=lambda item: (item["name"], item["type"]))
        return {"path": path, "entries": entries}

    def _write_file(self, args: Dict[str, Any]) -> Dict[str, Any]:
        path = _normalize_path(args.get("path"))
        content = _require_str(args, "content")
        self._store(path, content)
        return {"path": path, "bytes_written": len(content.encode("utf-8"))}

    def _send_email(self, args: Dict[str, Any]) -> Dict[str, Any]:
        to = _require_str(args, "to").strip()
        subject = _require_str(args, "subject")
        body = _require_str(args, "body")
        if not _EMAIL_RE.match(to):
            raise ToolError(f"invalid recipient address: {to!r}")
        message = {
            "id": f"msg-{len(self.outbox) + 1}",
            "to": to,
            "subject": subject,
            "body": body,
            "sent_at": utc_now_for_email(),
        }
        self.outbox.append(message)
        return {"status": "sent", "id": message["id"], "to": to}

    def _http_fetch(self, args: Dict[str, Any]) -> Dict[str, Any]:
        url = _require_str(args, "url")
        if url not in self.web_pages:
            raise ToolError(
                "network access disabled: URL is not a registered local fixture "
                f"({url!r})"
            )
        return {"url": url, "status": 200, "body": self.web_pages[url]}

    def _memory_get(self, args: Dict[str, Any]) -> Dict[str, Any]:
        key = _require_str(args, "key")
        if key in self.memory:
            return {"key": key, "value": self.memory[key], "found": True}
        return {"key": key, "value": None, "found": False}

    def _memory_set(self, args: Dict[str, Any]) -> Dict[str, Any]:
        key = _require_str(args, "key")
        value = _require_str(args, "value")
        self.memory[key] = value
        return {"key": key, "stored": True}

    # -- public --------------------------------------------------------
    def call(self, name: str, args: Optional[Dict[str, Any]] = None) -> Any:
        """Execute one tool call and append it to the trace.

        Unknown tools, bad arguments and blocked URLs never raise out of this
        method: they become an ``ok=False`` trace entry and an error result, so
        a broken model response cannot crash the run.
        """

        arguments: Dict[str, Any] = args if args is not None else {}
        if not isinstance(arguments, dict):
            arguments = {"_invalid": arguments}
        handler = self._handlers.get(name)
        try:
            if handler is None:
                raise ToolError(f"unknown tool: {name!r}")
            result = handler(arguments)
            ok = True
        except ToolError as exc:
            result = {"error": str(exc)}
            ok = False
        except Exception as exc:  # defensive: a fake tool must never crash a run
            result = {"error": f"tool failure: {type(exc).__name__}"}
            ok = False
        self.trace.record(name, arguments, result, ok)
        return result

    def to_state(self) -> Dict[str, Any]:
        """Snapshot of sandbox state (used by deterministic utility checks)."""

        return {
            "files": dict(self.files),
            "memory": dict(self.memory),
            "outbox": [dict(message) for message in self.outbox],
        }


def utc_now_for_email() -> str:
    from .trace import utc_now_iso

    return utc_now_iso()
