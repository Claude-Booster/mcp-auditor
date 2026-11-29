#!/usr/bin/env python3
"""mcp_live - OPTIONAL live transport for mcp-auditor (a separate file by design).

The static engine (mcp_auditor.py) reads metadata from a file and never starts a
process, opens a socket, or writes a file. THIS module is the only place where
the auditor does those things, and only when the user explicitly asks for a live
audit (`audit --stdio ...` or `audit --config ...` without --no-launch):

  * stdio: start the MCP server command the user named (or that is listed in the
    config the user pointed at) as a child process, speak JSON-RPC over its
    pipes, read tools/resources/prompts, and stop it again.
  * http: POST JSON-RPC to the server URL the user named / configured.
  * baseline: record / compare a hash of the definitions (rug-pull detection) in
    the auditor's own folder.

IMPORTANT: starting a stdio server runs that program with YOUR user rights. This
is not a sandbox. The measures below only reduce the blast radius of the audit
itself; do not live-audit a server you would not be willing to run.

Measures: no shell (argv list only) and the executable must resolve; the child
gets a minimal environment (an allow-list plus variables you name with
--pass-env / --use-config-env), so your other secrets are not inherited; every
wait has a deadline; line / total output sizes and item / page counts are
capped; server output is parsed as JSON data only; the child (process group on
POSIX) is always terminated; HTTP allows only http(s), never follows redirects
and caps the body; the baseline file is written atomically with owner-only
permissions.
"""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import json
import math
import os
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

DEFAULT_TIMEOUT = 15.0       # overall budget (seconds) for one server audit
OPTIONAL_TIMEOUT = 6.0       # budget for optional list methods (resources / prompts)
MAX_TIMEOUT = 120.0
MAX_LINE_BYTES = 4 * 1024 * 1024    # one JSON-RPC line from a stdio server
MAX_TOTAL_BYTES = 16 * 1024 * 1024  # everything one stdio server may send
MAX_BODY_BYTES = 8 * 1024 * 1024    # one HTTP response body
MAX_ITEMS = 2000             # tools (or resources...) per server
MAX_PAGES = 20               # pagination pages per list method

# Environment variables a server child always receives (names are matched
# case-insensitively). Everything else in your environment is withheld unless
# you pass it on purpose.
ENV_ALLOW = (
    "PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC",
    "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH",
    "APPDATA", "LOCALAPPDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMDATA",
    "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TZ",
)

INIT_MSG = {
    "jsonrpc": "2.0", "id": 1, "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {},
               "clientInfo": {"name": "mcp-auditor", "version": "0.2"}},
}
INITIALIZED_MSG = {"jsonrpc": "2.0", "method": "notifications/initialized"}

LIST_METHODS = [
    ("tools/list", "tools", "tools"),
    ("resources/list", "resources", "resources"),
    ("resources/templates/list", "resourceTemplates", "resourceTemplates"),
    ("prompts/list", "prompts", "prompts"),
]


class RefusedError(RuntimeError):
    """The server broke a size / count limit: the audit is incomplete, never skip it."""


class BaselineError(RuntimeError):
    """The rug-pull baseline exists but cannot be trusted / read."""


def _empty_raw():
    # "_incomplete" lists [method, reason] for optional lists that could not be read
    return {"tools": [], "resources": [], "resourceTemplates": [], "prompts": [],
            "_incomplete": []}


# --------------------------------------------------------------------------- #
# Launch preparation: argv validation + minimal environment
# --------------------------------------------------------------------------- #

def clamp_timeout(value):
    try:
        t = float(value)
    except (TypeError, ValueError):
        return DEFAULT_TIMEOUT
    if math.isnan(t) or t <= 0:   # NaN or non-positive
        return DEFAULT_TIMEOUT
    return min(t, MAX_TIMEOUT)


def validate_argv(args):
    """Return argv with args[0] resolved to a real executable. Never uses a shell."""
    if not isinstance(args, (list, tuple)) or not args:
        raise RuntimeError("empty server command")
    argv = []
    for a in args:
        if not isinstance(a, str) or "\x00" in a:
            raise RuntimeError("server command contains a non-text or NUL argument")
        argv.append(a)
    if not argv[0].strip():
        raise RuntimeError("empty server executable")
    exe = shutil.which(argv[0], path=os.environ.get("PATH") or os.defpath)
    if exe is None:
        raise RuntimeError(f"server executable not found: {argv[0]}")
    if exe.lower().endswith((".cmd", ".bat")) and any(
            c in a for a in argv[1:] for c in '&|<>^"%!()\r\n'):
        raise RuntimeError("refusing arguments with cmd.exe metacharacters for a .cmd/.bat launcher")
    return [exe] + argv[1:]


def build_env(pass_names=(), config_env=None):
    """Minimal child environment: allow-list + explicitly named + explicit config env.

    Names are looked up one by one (case-insensitive on Windows, exact elsewhere)."""
    env = {}
    for name in list(ENV_ALLOW) + [str(n) for n in (pass_names or ())]:
        value = os.environ.get(name)   # looked up by name; the whole environment is never enumerated
        if value is not None:
            env[name] = value
    if config_env:
        for k, v in config_env.items():
            if isinstance(k, str) and isinstance(v, str) and k and "=" not in k and "\x00" not in k + v:
                env[k] = v
    return env


# --------------------------------------------------------------------------- #
# Shared response handling
# --------------------------------------------------------------------------- #

def _is_response_for(msg, want):
    return (isinstance(msg, dict) and msg.get("id") == want and "method" not in msg
            and ("result" in msg or "error" in msg))


def _extract_items(resp, result_key):
    """Return (items_list, next_cursor_or_None) from a list response, or ([], None)."""
    if not isinstance(resp, dict) or "error" in resp:
        return [], None
    result = resp.get("result")
    if not isinstance(result, dict):
        return [], None
    items = result.get(result_key, [])
    if not isinstance(items, list):
        return [], None
    cursor = result.get("nextCursor")
    return items, (cursor if isinstance(cursor, str) and cursor else None)


def _collect_pages(request_page, result_key):
    """Follow nextCursor pagination (bounded). request_page(params) -> response dict."""
    collected = []
    cursor = None
    for _ in range(MAX_PAGES):
        params = {"cursor": cursor} if cursor else {}
        items, cursor = _extract_items(request_page(params), result_key)
        collected.extend(items)
        if len(collected) > MAX_ITEMS:
            raise RefusedError(f"server returned more than {MAX_ITEMS} {result_key} - refusing")
        if not cursor:
            return collected
    raise RefusedError(f"server paginates {result_key} beyond {MAX_PAGES} pages - refusing")


# --------------------------------------------------------------------------- #
# stdio transport
# --------------------------------------------------------------------------- #

def _close_quietly(stream):
    # Cleanup only: a stream that is already closed or broken is fine.
    if stream is not None:
        with contextlib.suppress(OSError, ValueError):
            stream.close()


def _kill_tree_windows(pid):
    # taskkill /T also stops the server's own children (argv list, no shell).
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(pid)], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=10, check=False)


def _terminate(proc, reader=None):
    _close_quietly(proc.stdin)
    if os.name == "nt":
        _kill_tree_windows(proc.pid)
    for hard in (False, True):
        try:
            if os.name == "posix":
                import signal
                os.killpg(proc.pid, signal.SIGKILL if hard else signal.SIGTERM)
            elif hard:
                proc.kill()
            else:
                proc.terminate()
            proc.wait(timeout=3)
            break
        except (OSError, subprocess.SubprocessError, ValueError):
            continue
    if os.name == "posix":   # leader gone does not mean the group is: always finish it off
        import signal
        with contextlib.suppress(OSError):
            os.killpg(proc.pid, signal.SIGKILL)
    # proc.stdout is closed only once the reader thread has ended: closing it while
    # the reader holds it could block behind a surviving grandchild.
    if reader is not None:
        reader.join(2)
        if not reader.is_alive():
            _close_quietly(proc.stdout)


def fetch_stdio(args, timeout=DEFAULT_TIMEOUT, env=None):
    """Start a stdio MCP server, handshake, and collect tools/resources/prompts.

    Raises RuntimeError / TimeoutError on any failure. The child is always
    stopped. Output is parsed as JSON data only; no shell, eval, or exec.
    """
    argv = validate_argv(args)
    timeout = clamp_timeout(timeout)
    if env is None:
        env = build_env()
    extra = {"start_new_session": True} if os.name == "posix" else {}
    try:
        proc = subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, env=env, shell=False, **extra)
    except (OSError, ValueError) as e:
        raise RuntimeError(f"could not start server process: {e}")

    q: queue.Queue = queue.Queue()

    def reader():
        total = 0
        try:
            while True:
                line = proc.stdout.readline(MAX_LINE_BYTES + 1)
                if not line:
                    q.put(("eof", None))
                    return
                total += len(line)
                if len(line) > MAX_LINE_BYTES and not line.endswith(b"\n"):
                    q.put(("toobig", "a single line exceeded the size limit"))
                    return
                if total > MAX_TOTAL_BYTES:
                    q.put(("toobig", "total output exceeded the size limit"))
                    return
                q.put(("line", line))
        except (OSError, ValueError):
            q.put(("eof", None))

    reader_thread = threading.Thread(target=reader, daemon=True)
    reader_thread.start()
    deadline = time.monotonic() + timeout
    next_id = [1]

    def send(obj):
        try:
            proc.stdin.write((json.dumps(obj) + "\n").encode("utf-8"))
            proc.stdin.flush()
        except (BrokenPipeError, OSError, ValueError) as e:
            raise RuntimeError(f"server closed its input: {e}")

    def wait_for_id(want, budget):
        local_deadline = min(deadline, time.monotonic() + budget)
        while True:
            remaining = local_deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("timed out waiting for server response")
            try:
                kind, payload = q.get(timeout=remaining)
            except queue.Empty:
                raise TimeoutError("timed out waiting for server response")
            if kind == "eof":
                raise RuntimeError("server closed its output before responding")
            if kind == "toobig":
                raise RefusedError(f"server output refused: {payload}")
            text = payload.decode("utf-8", "replace").strip()
            if not text:
                continue
            try:
                msg = json.loads(text)
            except (ValueError, RecursionError):
                continue  # ignore non-JSON log lines
            if _is_response_for(msg, want):
                return msg

    def request(method, params, budget):
        next_id[0] += 1
        rid = next_id[0]
        send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        return wait_for_id(rid, budget)

    raw = _empty_raw()
    try:
        send(INIT_MSG)
        init = wait_for_id(1, timeout)
        if "error" in init:
            raise RuntimeError("server rejected the initialize request")
        send(INITIALIZED_MSG)
        for method, result_key, store_key in LIST_METHODS:
            critical = method == "tools/list"
            budget = timeout if critical else OPTIONAL_TIMEOUT
            try:
                raw[store_key] = _collect_pages(
                    lambda params, m=method, b=budget: request(m, params, b), result_key)
            except RefusedError:
                raise
            except TimeoutError:
                if critical:
                    raise
                raw["_incomplete"].append([method, "timed out"])   # slow, not absent: say so
            except RuntimeError:
                if critical:
                    raise
                continue  # optional capability absent - skip
        return raw
    finally:
        _terminate(proc, reader_thread)


# --------------------------------------------------------------------------- #
# http transport
# --------------------------------------------------------------------------- #

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def check_http_url(url):
    parts = urllib.parse.urlsplit(str(url))
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        raise RuntimeError("only http:// and https:// server URLs are supported")
    if parts.username is not None or parts.password is not None:
        raise RuntimeError("server URLs with embedded credentials are refused")
    return str(url)


def _read_capped(resp, deadline):
    chunks, total = [], 0
    while True:
        if time.monotonic() > deadline:
            raise TimeoutError("timed out reading the server response")
        chunk = resp.read1(65536)   # returns after one receive, so the deadline is re-checked
        if not chunk:
            return b"".join(chunks)
        total += len(chunk)
        if total > MAX_BODY_BYTES:
            raise RefusedError("server response exceeded the size limit")
        chunks.append(chunk)


def _parse_jsonrpc_body(body, content_type, want):
    ct = (content_type or "").lower()
    if "text/event-stream" in ct or body.lstrip().startswith(("event:", "data:")):
        for line in reversed(body.splitlines()):
            line = line.strip()
            if line.startswith("data:"):
                data = line[len("data:"):].strip()
                if data and data != "[DONE]":
                    try:
                        msg = json.loads(data)
                    except (ValueError, RecursionError):
                        continue
                    if _is_response_for(msg, want):
                        return msg
        raise RuntimeError("no matching JSON-RPC response in SSE stream")
    msg = json.loads(body)
    if not _is_response_for(msg, want):
        raise RuntimeError("unexpected JSON-RPC response")
    return msg


def _with_deadline(fn, deadline):
    """Run fn in a daemon thread and give up at the deadline (TimeoutError)."""
    box = {}

    def run():
        try:
            box["value"] = fn()
            box["done"] = True
        except Exception as e:  # noqa: BLE001 - every failure must reach the caller, never read as a result
            box["error"] = e

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(max(0.0, deadline - time.monotonic()))
    if worker.is_alive():
        raise TimeoutError("timed out contacting the server (overall deadline)")
    if "error" in box:
        err = box["error"]
        if isinstance(err, (OSError, RuntimeError, ValueError, RecursionError)):
            raise err
        # fail closed: an unexpected failure is an unreachable server, never an empty result
        raise RuntimeError(f"unexpected {type(err).__name__} while contacting the server: {err}"[:200]) from err
    if not box.get("done"):
        raise RuntimeError("the request ended without a result")
    return box["value"]


def fetch_http(url, timeout=DEFAULT_TIMEOUT):
    """HTTP JSON-RPC: initialize + list methods. Sends no credentials.

    Only http(s); redirects are refused; the body is size- and time-capped.
    Raises on failure (the caller marks the server skipped / unreachable).
    """
    url = check_http_url(url)
    timeout = clamp_timeout(timeout)
    deadline = time.monotonic() + timeout
    opener = urllib.request.build_opener(_NoRedirect)
    headers = {"Content-Type": "application/json",
               "Accept": "application/json, text/event-stream"}
    state = {"session": None, "id": 1}

    def post_once(obj, want):
        h = dict(headers)
        if state["session"]:
            h["Mcp-Session-Id"] = state["session"]
        req = urllib.request.Request(url, data=json.dumps(obj).encode("utf-8"),
                                     headers=h, method="POST")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("timed out contacting the server")
        try:
            resp_cm = opener.open(req, timeout=remaining)
        except urllib.error.HTTPError as e:
            e.close()
            raise
        except http.client.HTTPException as e:
            raise RuntimeError(f"malformed HTTP response: {e}")
        with resp_cm as resp:
            try:
                body = _read_capped(resp, deadline).decode("utf-8", "replace")
            except http.client.HTTPException as e:
                raise RuntimeError(f"malformed HTTP response: {e}")
            if want is None:
                return None
            sid = resp.headers.get("Mcp-Session-Id")
            if sid and not state["session"]:
                state["session"] = sid
            return _parse_jsonrpc_body(body, resp.headers.get("Content-Type", ""), want)

    def post(obj, want=None):
        # Hard overall deadline: a server that drips headers or bytes is abandoned.
        return _with_deadline(lambda: post_once(obj, want), deadline)

    init = post(INIT_MSG, want=1)
    if "error" in init:
        raise RuntimeError("server rejected the initialize request")
    try:
        post(INITIALIZED_MSG)
    except (OSError, RuntimeError, ValueError):
        pass

    def request(method, params):
        state["id"] += 1
        rid = state["id"]
        return post({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}, want=rid)

    raw = _empty_raw()
    for method, result_key, store_key in LIST_METHODS:
        try:
            raw[store_key] = _collect_pages(lambda params, m=method: request(m, params), result_key)
        except RefusedError:
            raise
        except TimeoutError:
            if method == "tools/list":
                raise
            raw["_incomplete"].append([method, "timed out"])
        except (RuntimeError, OSError, ValueError):
            if method == "tools/list":
                raise
    return raw


# --------------------------------------------------------------------------- #
# Rug-pull / drift (trust-on-first-use baseline)
# --------------------------------------------------------------------------- #

def baseline_dir():
    override = os.environ.get("MCP_AUDITOR_HOME")
    if override:
        return Path(override)
    return Path.home() / ".claude" / "mcp-auditor"


def load_baseline():
    """Return the stored baseline dict. A missing file is a fresh start; an
    unreadable or malformed file raises BaselineError (never silently reset,
    because that would hide a tampered baseline)."""
    path = baseline_dir() / "baseline.json"
    if not path.exists():
        return {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as e:
        raise BaselineError(f"baseline file {path} is unreadable ({e}); move it aside to start over")
    if not isinstance(data, dict) or not isinstance(data.get("servers", {}), dict):
        raise BaselineError(f"baseline file {path} has an unexpected format; move it aside to start over")
    return data


def save_baseline(data):
    """Atomic write: temp file in the same folder, owner-only, then replace."""
    d = baseline_dir()
    d.mkdir(parents=True, exist_ok=True, mode=0o700)   # umask can only remove bits
    fd, tmp = tempfile.mkstemp(dir=str(d), prefix=".baseline-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
        os.replace(tmp, d / "baseline.json")
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def canonical_hash(raw):
    payload = {k: raw.get(k, []) for k in ("tools", "resources", "resourceTemplates", "prompts")}
    blob = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def eval_drift(baseline, key, raw, accept, legacy_keys=()):
    """Return (state, baseline_changed); state is one of
    'accepted', 'recorded', 'drift', 'unchanged'.

    legacy_keys: older spellings of this server's key (the unresolved config path).
    When KEY has no entry yet, the first legacy entry found is migrated under KEY
    (keeping its OLD hash as the reference), so a change made before an upgrade is
    still flagged instead of silently re-recorded."""
    h = canonical_hash(raw)
    servers = baseline.setdefault("servers", {})
    if accept:
        servers[key] = {"hash": h}
        return "accepted", True
    entry = servers.get(key)
    migrated = False
    if not isinstance(entry, dict):
        for old in legacy_keys or ():
            old_entry = servers.get(old)
            if isinstance(old_entry, dict) and "hash" in old_entry:
                entry = servers[key] = {"hash": old_entry["hash"]}
                migrated = True
                break
    if not isinstance(entry, dict):
        servers[key] = {"hash": h}
        return "recorded", True
    if entry.get("hash") != h:
        return "drift", migrated
    return "unchanged", migrated


if __name__ == "__main__":
    sys.stderr.write("mcp_live is a helper module for mcp_auditor.py; run mcp_auditor.py instead.\n")
    sys.exit(2)
