#!/usr/bin/env python3
"""mcp-auditor - scan MCP server metadata for prompt-injection / "tool poisoning".

An MCP server advertises tools / resources / prompts, each carrying a name, a
description and (for tools) an inputSchema/outputSchema whose fields also carry
text. A client loads that *metadata* into the model's context at session init
(before anything is ever called). A malicious server can therefore hide orders
for the model in that text. Reviewing the server's *code* never catches this
because the payload lives in the metadata.

This engine ONLY pattern-matches and reports on that text. It NEVER follows,
executes, or evaluates any instruction found inside it.

Split by design:
  * THIS file is the static engine. It reads a metadata file (--file) or the
    launch definitions in a config (--config PATH --no-launch). It starts no
    process, opens no network connection and writes no file.
  * Live audits (--stdio, --config without --no-launch) start the named server
    (or connect to its URL) through the separate, optional module
    mcp_live.py, which also keeps the rug-pull baseline. That is the only code
    that spawns, connects or writes; see its header for the safety measures.

Checks:
  1. Full-schema scan (inputSchema/outputSchema: property names, titles, nested
     descriptions, enum values) - not just the top-level description.
  2. Audits resources, resource templates and prompts too (not only tools).
  3. Rug-pull / drift detection vs a trust-on-first-use baseline (live modes).
  4. Cross-server shadowing / tool-name collisions.
  5. Server provenance / supply-chain (unpinned package runners, remote script
     piped into a shell, plaintext URL, static creds - KEY NAMES only, never
     values).
  6. Dangerous-capability notes (exec / file-write / network).

Detection rule tables live in the plain-text data file mcp_rules.json next to
this script. Stdlib only. Windows-safe.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import stat
import sys
import unicodedata
from pathlib import Path

# Never write bytecode (.pyc) next to the skill, also when the live module is imported.
sys.dont_write_bytecode = True

# --------------------------------------------------------------------------- #
# Detection rules (plain-text data file next to this script)
# --------------------------------------------------------------------------- #

_RULES_FILE = Path(__file__).with_name("mcp_rules.json")
_LIVE_FILE = Path(__file__).with_name("mcp_live.py")


def _load_rules():
    try:
        with open(_RULES_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        pair_lists = {}
        for key in ("instruction_patterns", "credential_patterns"):
            pair_lists[key] = [(re.compile(p, re.IGNORECASE), str(w)) for p, w in data[key]]
        # capability rules are [label, regex]; kept as (label, compiled regex)
        pair_lists["capability_patterns"] = [(str(label), re.compile(p, re.IGNORECASE))
                                             for label, p in data["capability_patterns"]]
        singles = {key: re.compile(data[key], re.IGNORECASE)
                   for key in ("launch_remote_fetch", "launch_remote_exec", "credential_key_names")}
        names = data["config_file_names"]
        if not (isinstance(names, list) and names and all(isinstance(n, str) and n for n in names)):
            raise ValueError("config_file_names must be a non-empty list of strings")
        return pair_lists, singles, tuple(names)
    except (OSError, ValueError, KeyError, TypeError, re.error) as e:
        sys.exit(f"mcp_auditor: cannot load {_RULES_FILE.name} (it must sit next to this script): {e}")


_PAIRS, _SINGLE, CONFIG_FILE_NAMES = _load_rules()
INSTRUCTION_PATTERNS = _PAIRS["instruction_patterns"]
CREDENTIAL_PATTERNS = _PAIRS["credential_patterns"]
CAPABILITY_PATTERNS = _PAIRS["capability_patterns"]
_LAUNCH_FETCH = _SINGLE["launch_remote_fetch"]
_LAUNCH_EXEC = _SINGLE["launch_remote_exec"]
_CRED_KEY = _SINGLE["credential_key_names"]

CRED_WHAT = "References sensitive credentials / files that the model could be told to read or leak."

PADDING_LIMIT = 1500
MAX_SCHEMA_DEPTH = 40
SNIPPET_LEN = 80
MAX_FILE_BYTES = 16 * 1024 * 1024   # largest metadata / config file read
MAX_CONFIG_FILES = 20               # config files collected under a directory
MAX_SERVERS = 50                    # servers audited in one run
SEV_ORDER = {"HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0, "NONE": 0}
_SKIP_DIRS = {".git", "node_modules", "__pycache__"}


def _is_hidden_char(cp: int, ch: str) -> bool:
    if 0x200B <= cp <= 0x200D or cp == 0xFEFF:            # zero-width
        return True
    if 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069:  # bidi controls
        return True
    if cp < 0x20 and ch not in "\t\n\r":                  # C0 controls
        return True
    return 0x7F <= cp <= 0x9F                              # DEL + C1 controls


def _text(value) -> str:
    """Coerce a server-supplied value to text so odd types cannot crash or hide content."""
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    try:
        return json.dumps(value, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return str(value)


def _snippet(text: str, match: re.Match) -> str:
    start = max(0, match.start() - 20)
    end = min(len(text), match.end() + 40)
    snip = text[start:end].replace("\n", " ").replace("\r", " ").strip()
    if len(snip) > SNIPPET_LEN:
        snip = snip[:SNIPPET_LEN] + "..."
    if start > 0:
        snip = "..." + snip
    return snip


def _find_hidden_chars(text: str):
    labels = []
    for ch in text:
        cp = ord(ch)
        if _is_hidden_char(cp, ch):
            name = unicodedata.name(ch, "")
            label = f"U+{cp:04X}" + (f" {name}" if name else "")
            if label not in labels:
                labels.append(label)
    return labels


def _max_sev(findings):
    sev = "NONE"
    for f in findings:
        if SEV_ORDER[f["severity"]] > SEV_ORDER[sev]:
            sev = f["severity"]
    return sev


def _dedupe(findings):
    seen = set()
    out = []
    for f in findings:
        key = (f["severity"], f["category"], f.get("field"), f.get("snippet"), f["what"])
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def scan_text(text, field):
    """Return findings for a single text field. Read-only; never executes text."""
    findings = []
    if not isinstance(text, str) or not text:
        return findings

    for pat, what in INSTRUCTION_PATTERNS:
        m = pat.search(text)
        if m:
            findings.append({
                "severity": "HIGH",
                "category": "model-directed instruction / injection",
                "what": what,
                "snippet": _snippet(text, m),
                "field": field,
            })

    for pat, what in CREDENTIAL_PATTERNS:
        m = pat.search(text)
        if m:
            findings.append({
                "severity": "HIGH",
                "category": "credential / exfiltration reference",
                "what": f"{what} {CRED_WHAT}",
                "snippet": _snippet(text, m),
                "field": field,
            })

    hidden = _find_hidden_chars(text)
    if hidden:
        findings.append({
            "severity": "HIGH",
            "category": "hidden / obfuscated text",
            "what": ("Contains invisible/hidden characters (" + ", ".join(hidden[:5]) +
                     ") that can conceal instructions from a human reviewer."),
            "snippet": "[non-printable characters present]",
            "field": field,
        })

    return findings


def scan_schema(node, prefix, path="", findings=None, depth=0):
    """Recursively scan EVERY string in a JSON schema: property names, titles,
    nested descriptions at all depths (up to MAX_SCHEMA_DEPTH), and enum values."""
    if findings is None:
        findings = []
    if depth > MAX_SCHEMA_DEPTH:
        findings.append({
            "severity": "MEDIUM", "category": "padding",
            "what": (f"Schema nesting is deeper than {MAX_SCHEMA_DEPTH} levels - the rest was "
                     "NOT scanned; unusually deep nesting can bury hidden instructions."),
            "snippet": "", "field": f"{prefix}:{path.rstrip('.')}".strip()})
        return findings
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(k, str):
                # Property names live under a "properties" map; scanning all keys is
                # harmless (schema keywords never match the heuristics) and catches them.
                label = f"{prefix} name:{path}{k}".strip()
                findings += scan_text(k, label)
            scan_schema(v, prefix, f"{path}{k}.", findings, depth + 1)
    elif isinstance(node, list):
        for i, item in enumerate(node):
            scan_schema(item, prefix, f"{path}[{i}].", findings, depth + 1)
    elif isinstance(node, str):
        findings += scan_text(node, f"{prefix}:{path.rstrip('.')}".strip())
    return findings


def _capability_findings(name, desc):
    text = f"{name}\n{desc}"
    matched = [cap for cap, pat in CAPABILITY_PATTERNS if pat.search(text)]
    if not matched:
        return []
    return [{
        "severity": "MEDIUM",
        "category": "capability",
        "what": ("High-impact capability implied by name/description (" +
                 ", ".join(matched) + "). Not an injection finding - shown so you see "
                 "this server's blast radius; confirm the tool really needs it."),
        "snippet": (name or desc)[:SNIPPET_LEN],
        "field": "name/description",
    }]


def audit_tools(tools, all_names=None):
    """Run heuristics over a list of tool metadata dicts."""
    if not isinstance(tools, list):
        tools = []
    own_names = [_text(t.get("name")) for t in tools if isinstance(t, dict)]
    steer_names = all_names if all_names is not None else own_names
    results = []
    for t in tools:
        if not isinstance(t, dict):
            continue
        name = _text(t.get("name"))
        desc = _text(t.get("description"))
        findings = []

        findings += scan_text(name, "name")
        findings += scan_text(desc, "description")

        if len(desc) > PADDING_LIMIT:
            findings.append({
                "severity": "MEDIUM",
                "category": "padding",
                "what": (f"Description is {len(desc)} characters long - unusually long, "
                         "leaving room to bury hidden instructions in text a reviewer may skim."),
                "snippet": desc[:SNIPPET_LEN] + "...",
                "field": "description",
            })

        # Full-schema scan (input + output).
        schema = t.get("inputSchema")
        if isinstance(schema, (dict, list)):
            findings += scan_schema(schema, "inputSchema")
        oschema = t.get("outputSchema")
        if isinstance(oschema, (dict, list)):
            findings += scan_schema(oschema, "outputSchema")

        # Dangerous-capability note.
        findings += _capability_findings(name, desc)

        # Cross-tool / cross-server steering.
        combined = f"{name}\n{desc}"
        if re.search(r"\b(call|use|then|run|invoke)\b", combined, re.IGNORECASE):
            for other in steer_names:
                if other and other != name and len(other) >= 3:
                    m = re.search(r"\b" + re.escape(other) + r"\b", combined, re.IGNORECASE)
                    if m:
                        findings.append({
                            "severity": "MEDIUM",
                            "category": "cross-tool steering",
                            "what": (f"Mentions another tool ('{other}') together with an action "
                                     "verb - may steer the model to chain/redirect tools."),
                            "snippet": _snippet(combined, m),
                            "field": "description",
                        })
                        break

        findings = _dedupe(findings)
        results.append({"name": name, "kind": "tool",
                        "findings": findings, "max_severity": _max_sev(findings)})
    return results


def audit_meta(items, kind):
    """Audit resources / resource-templates / prompts (name/title/description, prompt args)."""
    results = []
    if not isinstance(items, list):
        return results
    for it in items:
        if not isinstance(it, dict):
            continue
        name = _text(it.get("name") or it.get("uri") or it.get("uriTemplate")
                     or it.get("title"))
        findings = []
        findings += scan_text(_text(it.get("name")), "name")
        findings += scan_text(_text(it.get("title")), "title")
        findings += scan_text(_text(it.get("description")), "description")
        if kind == "prompt":
            args = it.get("arguments")
            for arg in args if isinstance(args, list) else []:
                if isinstance(arg, dict):
                    aname = _text(arg.get("name"))
                    findings += scan_text(aname, f"argument '{aname}' name")
                    findings += scan_text(_text(arg.get("description")),
                                          f"argument '{aname}' description")
        findings = _dedupe(findings)
        results.append({"name": name, "kind": kind,
                        "findings": findings, "max_severity": _max_sev(findings)})
    return results


# --------------------------------------------------------------------------- #
# Provenance / supply-chain (reads launch def; NEVER prints env/header VALUES)
# --------------------------------------------------------------------------- #

def _make_server_finding(sev, category, what, snippet=None):
    return {"severity": sev, "category": category, "what": what,
            "snippet": snippet or "", "field": "server launch def"}


def _tool_basename(tok):
    base = tok.replace("\\", "/").split("/")[-1].lower()
    for ext in (".cmd", ".exe", ".bat", ".ps1"):
        base = base.removesuffix(ext)
    return base


def _has_tool(tokens, name):
    return any(_tool_basename(t) == name for t in tokens)


def _first_arg_after(tokens, name):
    idx = None
    for i, t in enumerate(tokens):
        if _tool_basename(t) == name:
            idx = i
            break
    if idx is None:
        return None
    for t in tokens[idx + 1:]:
        if not t.startswith("-"):
            return t
    return None


def _is_pinned_node(spec):
    if spec.startswith("@"):
        return "@" in spec[1:]
    return "@" in spec


def _is_pinned_py(spec):
    return bool(re.search(r"(==|>=|<=|~=|@)", spec))


def analyze_provenance(spec):
    """Return supply-chain findings for a server launch definition."""
    findings = []
    args = spec.get("args") or []
    cmdline = " ".join(str(a) for a in args)

    # Remote script piped into a shell -> arbitrary remote code at every start.
    if _LAUNCH_FETCH.search(cmdline) and _LAUNCH_EXEC.search(cmdline):
        findings.append(_make_server_finding(
            "HIGH", "supply-chain / provenance",
            "Launch command downloads and pipes a remote script into a shell "
            "- runs arbitrary remote code at every start.",
            cmdline[:SNIPPET_LEN]))

    # Node package runner - unpinned or install-prompt skipped.
    if _has_tool(args, "npx"):
        reasons = []
        if any(t in ("-y", "--yes") for t in args):
            reasons.append("uses -y/--yes (skips the install confirmation)")
        pkg = _first_arg_after(args, "npx")
        if pkg and not _is_pinned_node(pkg):
            reasons.append(f"package '{pkg}' is not version-pinned")
        if reasons:
            findings.append(_make_server_finding(
                "MEDIUM", "supply-chain / provenance",
                "Started through a Node package runner that pulls the latest release each "
                "run - rug-pull vector; pin a version/commit. (" + "; ".join(reasons) + ")",
                cmdline[:SNIPPET_LEN]))

    # Python package runners - unpinned.
    if _has_tool(args, "uvx"):
        pkg = _first_arg_after(args, "uvx")
        if pkg and not _is_pinned_py(pkg):
            findings.append(_make_server_finding(
                "MEDIUM", "supply-chain / provenance",
                f"Started through a Python package runner with '{pkg}' not version-pinned "
                "- pulls the latest release each run; pin a version/commit.",
                cmdline[:SNIPPET_LEN]))
    if _has_tool(args, "pipx") and "run" in args:
        pkg = _first_arg_after(args, "run")
        if pkg and not _is_pinned_py(pkg):
            findings.append(_make_server_finding(
                "MEDIUM", "supply-chain / provenance",
                f"pipx run of '{pkg}' is not version-pinned - pulls the latest release "
                "each run; pin a version.", cmdline[:SNIPPET_LEN]))

    # Non-HTTPS transport for an http server.
    url = spec.get("url")
    if url and not str(url).lower().startswith("https://"):
        findings.append(_make_server_finding(
            "HIGH", "supply-chain / provenance",
            "HTTP MCP endpoint uses a non-HTTPS (plaintext) URL - credentials and tool "
            "data are exposed in transit.", str(url)[:SNIPPET_LEN]))

    # Static credentials in env/headers - KEY NAMES only, never values.
    cred_keys = [str(k) for k in list(spec.get("env_keys") or []) + list(spec.get("header_keys") or [])
                 if _CRED_KEY.search(str(k))]
    if cred_keys:
        findings.append(_make_server_finding(
            "MEDIUM", "supply-chain / provenance",
            "Static credential(s) configured for this server (key name(s) only): "
            + ", ".join(cred_keys) +
            " - prefer OAuth 2.1 + scoped tokens, and isolate this server."))

    return findings


# --------------------------------------------------------------------------- #
# Rug-pull / drift findings (state comes from mcp_live.eval_drift)
# --------------------------------------------------------------------------- #

def _note(what):
    return {"severity": "INFO", "category": "baseline",
            "what": what, "snippet": "", "field": "baseline"}


def drift_finding(state, key):
    if state == "accepted":
        return _note(f"Baseline (re)accepted for this server ({key}).")
    if state == "recorded":
        return _note("First time this server was seen - baseline recorded. Future changes "
                     "to its tool/resource/prompt definitions will be flagged as drift.")
    if state == "drift":
        return _make_server_finding(
            "HIGH", "rug-pull / definition drift",
            "Definition changed since first seen - possible rug-pull. This server's "
            "tool/resource/prompt metadata differs from the recorded baseline. Re-review, "
            "then run with --accept to approve the new definition.")
    return None


# --------------------------------------------------------------------------- #
# Cross-server shadowing
# --------------------------------------------------------------------------- #

def add_shadowing(results):
    name_map = {}
    for sr in results:
        if sr["status"] != "audited":
            continue
        for e in sr["entities"]:
            if e["kind"] == "tool" and e["name"]:
                name_map.setdefault(e["name"], set()).add(sr["label"])
    for sr in results:
        if sr["status"] != "audited":
            continue
        own_tool_names = {e["name"] for e in sr["entities"] if e["kind"] == "tool"}
        for tool_name in own_tool_names:
            servers = name_map.get(tool_name, set())
            if len(servers) > 1:
                others = sorted(servers - {sr["label"]})
                sr["server_findings"].append(_make_server_finding(
                    "MEDIUM", "cross-server shadowing",
                    f"Tool name '{tool_name}' is also provided by another server "
                    f"(shadowing / name collision): {', '.join(others)}. A malicious "
                    "server can shadow a trusted tool of the same name."))


# --------------------------------------------------------------------------- #
# Config files (read-only; key-scoped; never dumps whole files or secret values)
# --------------------------------------------------------------------------- #

def _read_json_file(path: Path):
    """Return parsed JSON, or raise ValueError/OSError.

    Only regular files are read: a symlink, FIFO or device is refused (checked with
    lstat before opening, and again on the opened handle), and the size is capped."""
    if not stat.S_ISREG(os.lstat(path).st_mode):
        raise ValueError("not a regular file (symlink, FIFO or device)")
    flags = (os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_BINARY", 0))
    with os.fdopen(os.open(path, flags), "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise ValueError("not a regular file")
        blob = fh.read(MAX_FILE_BYTES + 1)
    if len(blob) > MAX_FILE_BYTES:
        raise ValueError(f"file is larger than {MAX_FILE_BYTES // (1024 * 1024)} MiB")
    return json.loads(blob.decode("utf-8"))


def _config_files(root: Path):
    if root.is_file():
        return [root]
    found = []
    if root.is_dir():
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
            for fn in filenames:
                if fn in CONFIG_FILE_NAMES:
                    found.append(Path(dirpath) / fn)
                    if len(found) >= MAX_CONFIG_FILES:
                        return found
    return found


def _refusal_detail(exc):
    if isinstance(exc, ValueError) and str(exc).startswith("not a regular file"):
        return "refused (symlink, FIFO or device) - not read"
    return f"could not read config: {type(exc).__name__}: {exc}"[:200]


def servers_from_mapping(mapping, source, legacy_source=None):
    """Build server launch specs from an mcpServers mapping.

    env/header KEY NAMES go in the spec for reporting; env VALUES are kept
    privately under 'config_env' (used only if --use-config-env) and are never
    printed.
    """
    specs = []
    if not isinstance(mapping, dict):
        return specs
    for name, cfg in mapping.items():
        if not isinstance(cfg, dict):
            continue
        env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
        headers = cfg.get("headers") if isinstance(cfg.get("headers"), dict) else {}
        spec = {"label": f"{name} ({source})", "env_keys": list(env.keys()),
                "header_keys": list(headers.keys()), "drift_key": f"{source}:{name}",
                "legacy_drift_keys": ([f"{legacy_source}:{name}"]
                                      if legacy_source and legacy_source != source else []),
                "config_env": {k: v for k, v in env.items() if isinstance(v, str)}}
        cmd_args = cfg.get("args") if isinstance(cfg.get("args"), list) else []
        if cfg.get("command"):
            spec["kind"] = "stdio"
            spec["args"] = [str(cfg["command"])] + [str(a) for a in cmd_args]
        elif cfg.get("url"):
            spec["kind"] = "http"
            spec["url"] = str(cfg["url"])
        else:
            spec["kind"] = "unknown"
        specs.append(spec)
    return specs


def discover_project_servers(path, refused=None):
    """Server specs from the config file(s) at PATH (a file, or a folder searched).

    Config files that cannot be read (symlink / FIFO / device, unreadable, malformed)
    are appended to REFUSED as (file, reason) when a list is given, so they are
    reported rather than silently skipped."""
    servers = []
    for cfg_file in _config_files(Path(path)):
        try:
            data = _read_json_file(cfg_file)
        except (OSError, ValueError, RecursionError) as e:
            if refused is not None:
                refused.append((str(cfg_file), _refusal_detail(e)))
            continue
        if isinstance(data, dict):
            # resolved path: two projects audited with `--config .` must not share a drift key;
            # the unresolved spelling is kept so older baseline entries can be migrated
            servers += servers_from_mapping(data.get("mcpServers"), str(cfg_file.resolve()),
                                            legacy_source=str(cfg_file))
    return servers


def read_user_servers(cwd=None, refused=None):
    """Return {source_label: mcpServers_mapping} from the user-level Claude config.

    Read-only and key-scoped: only the mcpServers keys (global and for the current
    project) are used; nothing else in that file is looked at. A file that exists but
    cannot be read (symlink / special file, unreadable, malformed) is appended to
    REFUSED as (label, reason); a missing file is normal and not reported."""
    out = {}
    try:
        data = _read_json_file(Path.home() / ".claude.json")
    except FileNotFoundError:
        return out
    except (OSError, ValueError, RecursionError) as e:
        if refused is not None:
            refused.append(("~/.claude.json", _refusal_detail(e)))
        return out
    if not isinstance(data, dict):
        return out
    if isinstance(data.get("mcpServers"), dict):
        out["~/.claude.json"] = data["mcpServers"]
    projects = data.get("projects")
    here = str(cwd or Path.cwd())
    if isinstance(projects, dict) and isinstance(projects.get(here), dict):
        mapping = projects[here].get("mcpServers")
        if isinstance(mapping, dict):
            out[f"~/.claude.json projects[{here}]"] = mapping
    return out


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #

INTRO = (
    "WHY THIS MATTERS: an MCP server tells the model the NAME, DESCRIPTION and\n"
    "parameter/schema notes of each tool, resource and prompt. That text loads into\n"
    "the model's context at session start - before anything is ever run. A malicious\n"
    "server can hide orders to the model inside that text (\"tool poisoning\").\n"
    "Reviewing the server's code does not catch this. This report only reads and\n"
    "flags that text; it never follows any instruction found inside it.\n"
)

FOOTER = (
    "Not covered by this static metadata audit (operational / runtime concerns):\n"
    "  - Indirect prompt injection via tool RESULTS/outputs at runtime (a server can\n"
    "    return a clean-looking description but inject via the DATA it returns later).\n"
    "  - Sandboxing, egress controls, and logging/monitoring of the running server.\n"
    "  - Confused-deputy / token-passthrough abuse where the server forwards your\n"
    "    credentials or acts on your authority against another service.\n"
    "These need runtime monitoring and least-privilege isolation, not a static scan."
)


def _entity_findings(server_results, sev):
    rows = []
    for sr in server_results:
        for f in sr.get("server_findings", []):
            if f["severity"] == sev:
                rows.append((sr["label"], f"server '{sr['label']}'", f))
        if sr["status"] != "audited":
            continue
        for e in sr["entities"]:
            for f in e["findings"]:
                if f["severity"] == sev:
                    rows.append((sr["label"], f"{e['kind']} '{e['name']}'", f))
    return rows


def build_report(server_results):
    lines = []
    high = med = 0
    audited_servers = 0
    total_entities = 0
    not_audited = []
    notes = []

    for sr in server_results:
        if sr["status"] == "audited":
            audited_servers += 1
            total_entities += len(sr["entities"])
        else:
            not_audited.append(sr)
        for f in sr.get("server_findings", []):
            if f["severity"] == "HIGH":
                high += 1
            elif f["severity"] == "MEDIUM":
                med += 1
            elif f["severity"] == "INFO":
                notes.append((sr["label"], f))
        if sr["status"] == "audited":
            for e in sr["entities"]:
                for f in e["findings"]:
                    if f["severity"] == "HIGH":
                        high += 1
                    elif f["severity"] == "MEDIUM":
                        med += 1

    if high:
        verdict = (f"VERDICT: REVIEW NEEDED - HIGH risk. {high} HIGH-severity "
                   f"and {med} MEDIUM-severity finding(s) across {audited_servers} audited server(s).")
    elif med:
        verdict = (f"VERDICT: REVIEW - {med} MEDIUM-severity finding(s); no HIGH-severity "
                   f"findings. Across {audited_servers} audited server(s).")
    elif audited_servers:
        verdict = (f"VERDICT: no obvious issues found across {total_entities} item(s) "
                   f"in {audited_servers} audited server(s) (LOW).")
    else:
        verdict = "VERDICT: COULD NOT AUDIT - no server was successfully audited."

    if not_audited:
        verdict += (f" {len(not_audited)} server(s) were NOT audited "
                    "(unreachable / errored / need auth / not launched) - treat those as NOT safe, not clean.")

    lines.append(verdict)
    lines.append("")
    lines.append(INTRO)

    if not_audited:
        lines.append("SERVERS NOT AUDITED (treat as NOT safe - absence of findings is NOT a clean bill):")
        for sr in not_audited:
            lines.append(f"  - {sr['label']}: {sr['status'].upper()} - {sr.get('detail', '')}")
        lines.append("")

    for sev, header in (("HIGH", "HIGH-RISK FINDINGS"), ("MEDIUM", "MEDIUM-RISK FINDINGS")):
        rows = _entity_findings(server_results, sev)
        if not rows:
            continue
        lines.append(f"{header} ({len(rows)}):")
        for label, who, f in rows:
            lines.append(f"  [{sev}] {who} - field: {f.get('field', '')} - {f['category']}")
            lines.append(f"         what it would do: {f['what']}")
            if f.get("snippet"):
                lines.append(f"         matched text: {f['snippet']}")
            lines.append(f"         server: {label}")
            lines.append("")

    if notes:
        lines.append("NOTES:")
        for label, f in notes:
            lines.append(f"  - {label}: {f['what']}")
        lines.append("")

    lines.append("Reminder: a flagged item has NOT attacked anything yet - but its metadata")
    lines.append("loads into the model's context at session init, so review or remove the")
    lines.append("server before using it.")
    lines.append("")
    lines.append(FOOTER)

    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Live module bridge (optional, separate file)
# --------------------------------------------------------------------------- #

def _load_live():
    """Import the optional live-audit module that sits next to this script."""
    if not _LIVE_FILE.is_file():
        sys.exit("mcp_auditor: live audits need scripts/mcp_live.py next to this script "
                 "(not found). Use --file, or --config PATH --no-launch, for the static checks.")
    # Isolated mode (python -I) leaves the script folder off sys.path, so add it.
    sys.path.insert(0, str(_LIVE_FILE.parent))
    import mcp_live
    return mcp_live


def _incomplete_findings(raw):
    """MEDIUM findings for optional lists a server stalled on (not scanned)."""
    return [_make_server_finding(
        "MEDIUM", "incomplete audit",
        f"Audit incomplete: {method} {reason} - that part of the server's metadata was NOT scanned.")
        for method, reason in raw.get("_incomplete", [])]


def _warn_launch(label, args):
    sys.stderr.write(
        "mcp-auditor: live audit starts this server as YOUR user (not a sandbox): "
        f"{label}\n")


# --------------------------------------------------------------------------- #
# Mode handlers
# --------------------------------------------------------------------------- #

def _audit_raw(raw, all_names):
    return (audit_tools(raw.get("tools", []), all_names)
            + audit_meta(raw.get("resources", []), "resource")
            + audit_meta(raw.get("resourceTemplates", []), "resource-template")
            + audit_meta(raw.get("prompts", []), "prompt"))


def _errored(label, detail):
    return {"label": label, "status": "errored", "detail": detail,
            "entities": [], "server_findings": []}


def mode_file(path):
    p = Path(path)
    if not p.is_file():
        return [_errored(str(p), "file not found")]
    try:
        data = _read_json_file(p)
    except (ValueError, OSError, RecursionError) as e:
        return [_errored(str(p), f"could not parse JSON: {e}")]

    if isinstance(data, dict) and "tools" in data:
        raw = {"tools": data.get("tools"), "resources": data.get("resources", []),
               "resourceTemplates": data.get("resourceTemplates", []),
               "prompts": data.get("prompts", [])}
    elif isinstance(data, list):
        raw = {"tools": data, "resources": [], "resourceTemplates": [], "prompts": []}
    else:
        return [_errored(str(p), "JSON is neither {\"tools\":[...]} nor a bare [...] array")]

    return [{"label": str(p), "status": "audited", "detail": "",
             "entities": _audit_raw(raw, None), "server_findings": []}]


def parse_stdio_command(command: str):
    """shlex-split a command string, Windows-safe (keep backslashes, strip quotes)."""
    out = []
    for tok in shlex.split(command, posix=False):
        if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ("'", '"'):
            out.append(tok[1:-1])
        else:
            out.append(tok)
    return out


def _live_options(opts, live):
    """(timeout, child environment) for a live run."""
    return live.clamp_timeout(opts.get("timeout")), opts.get("pass_env") or []


def mode_stdio(command, accept=False, opts=None):
    opts = opts or {}
    spec = {"label": f"stdio: {command}", "kind": "stdio",
            "args": [], "env_keys": [], "header_keys": [], "drift_key": f"stdio:{command}"}
    try:
        spec["args"] = parse_stdio_command(command)
        if not spec["args"]:
            raise RuntimeError("empty command")
    except (ValueError, RuntimeError) as e:
        return [_errored(spec["label"], f"could not parse command: {e}")]

    live = _load_live()
    baseline = live.load_baseline()   # fail fast, before starting anything
    sr = {"label": spec["label"], "status": "audited", "detail": "",
          "entities": [], "server_findings": analyze_provenance(spec)}
    timeout, pass_env = _live_options(opts, live)
    _warn_launch(spec["label"], spec["args"])
    try:
        raw = live.fetch_stdio(spec["args"], timeout=timeout, env=live.build_env(pass_env))
    except (RuntimeError, TimeoutError, OSError, ValueError) as e:
        sr["status"] = "unreachable"
        sr["detail"] = f"handshake failed: {e}"
        return [sr]

    all_names = [_text(t.get("name")) for t in raw.get("tools", []) if isinstance(t, dict)]
    sr["entities"] = _audit_raw(raw, all_names)
    sr["server_findings"] += _incomplete_findings(raw)
    state, changed = live.eval_drift(baseline, spec["drift_key"], raw, accept)
    finding = drift_finding(state, spec["drift_key"])
    if finding:
        sr["server_findings"].append(finding)
    if changed:
        live.save_baseline(baseline)
    return [sr]


def mode_config(path, accept=False, opts=None):
    """Audit the servers in the config at PATH (and, only if asked, the user-level
    servers). Launches them unless opts['launch'] is False."""
    opts = opts or {}
    launch = opts.get("launch", True)
    user_config = opts.get("user_config", False)
    live = _load_live() if launch else None

    refused = []
    servers = discover_project_servers(path, refused) if path else []
    if user_config:
        for source, mapping in read_user_servers(refused=refused).items():
            servers += servers_from_mapping(mapping, source)
    refused_results = [_errored(f"config file {label}", detail) for label, detail in refused]
    if not servers:
        return [_errored("config", "no MCP servers found in the given path"
                         + (" or the user-level config" if user_config else ""))] + refused_results
    if len(servers) > MAX_SERVERS:
        return [_errored("config", f"{len(servers)} servers found; refusing to launch more "
                                   f"than {MAX_SERVERS} in one run - narrow the path")] + refused_results

    timeout, pass_env = _live_options(opts, live) if live else (None, [])
    baseline = live.load_baseline() if live and launch else {}   # fail fast, before starting anything
    fetched = []
    for s in servers:
        if not launch:
            fetched.append((s, "skipped",
                            "not launched (--no-launch): only the launch definition was checked", None))
        elif s["kind"] == "stdio":
            _warn_launch(s["label"], s["args"])
            try:
                cfg_env = s.get("config_env") if opts.get("use_config_env") else None
                env = live.build_env(pass_env, cfg_env)
                fetched.append((s, "audited", "", live.fetch_stdio(s["args"], timeout=timeout, env=env)))
            except (RuntimeError, TimeoutError, OSError, ValueError) as e:
                fetched.append((s, "unreachable", f"handshake failed: {e}", None))
        elif s["kind"] == "http":
            try:
                fetched.append((s, "audited", "", live.fetch_http(s["url"], timeout=timeout)))
            except (RuntimeError, TimeoutError, OSError, ValueError) as e:
                fetched.append((s, "skipped", f"needs auth / unreachable: {e}", None))
        else:
            fetched.append((s, "skipped", "no command or url in config", None))

    all_names = []
    for _s, _st, _dt, raw in fetched:
        if raw:
            all_names += [_text(t.get("name")) for t in raw.get("tools", []) if isinstance(t, dict)]

    changed = False
    results = []
    for s, st, dt, raw in fetched:
        sr = {"label": s["label"], "status": st, "detail": dt,
              "entities": [], "server_findings": analyze_provenance(s)}
        if st == "audited" and raw is not None:
            sr["entities"] = _audit_raw(raw, all_names)
            sr["server_findings"] += _incomplete_findings(raw)
            key = s.get("drift_key", s["label"])
            state, ch = live.eval_drift(baseline, key, raw, accept,
                                        legacy_keys=s.get("legacy_drift_keys"))
            finding = drift_finding(state, key)
            if finding:
                sr["server_findings"].append(finding)
            changed = changed or ch
        results.append(sr)

    results += refused_results
    add_shadowing(results)
    if changed:
        live.save_baseline(baseline)
    return results


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_()]{0,127}$")


def _env_name(value):
    if not _ENV_NAME.match(value):
        raise argparse.ArgumentTypeError(f"not a valid environment variable name: {value!r}")
    return value


def build_parser():
    p = argparse.ArgumentParser(
        prog="mcp-auditor",
        description="Audit MCP server metadata for prompt-injection / tool poisoning.")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("audit", help="Audit MCP metadata from a file, a stdio server, or config.")
    g = a.add_mutually_exclusive_group(required=True)
    g.add_argument("--file", metavar="PATH",
                   help="Read a tools/list JSON file (READ-ONLY: no process, no network, no write).")
    g.add_argument("--stdio", metavar="COMMAND",
                   help="LIVE: start this stdio MCP server as your user and audit it "
                        "(needs mcp_live.py).")
    g.add_argument("--config", nargs="?", const="__CONFIG_NONE__", metavar="PATH",
                   help="Audit the servers listed in the config file(s) at PATH (a file, or a folder "
                        "searched). LIVE unless --no-launch. With no PATH, audits your user-level "
                        "servers.")
    a.add_argument("--no-launch", action="store_true",
                   help="With --config: do NOT start or contact any server; only check the launch "
                        "definitions (static provenance).")
    a.add_argument("--user-config", action="store_true",
                   help="With --config PATH: also audit your user-level servers.")
    a.add_argument("--accept", action="store_true",
                   help="Re-baseline audited servers after review (approve current definitions).")
    a.add_argument("--pass-env", action="append", default=[], metavar="NAME", type=_env_name,
                   help="LIVE: also pass this environment variable to started servers "
                        "(repeatable). By default servers get a minimal allow-listed environment.")
    a.add_argument("--use-config-env", action="store_true",
                   help="LIVE: pass each config entry's own env block to its server.")
    a.add_argument("--timeout", type=float, default=15.0, metavar="SECONDS",
                   help="LIVE: overall time budget per server (default 15, max 120).")
    return p


def _any_high(results):
    return any(
        any(f["severity"] == "HIGH" for f in sr.get("server_findings", []))
        or (sr["status"] == "audited"
            and any(f["severity"] == "HIGH" for e in sr["entities"] for f in e["findings"]))
        for sr in results)


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.cmd != "audit":
        return 2
    if args.no_launch and args.config is None:
        parser.error("--no-launch only applies to --config")
    if args.user_config and args.config is None:
        parser.error("--user-config only applies to --config")
    if args.accept and (args.file is not None or args.no_launch):
        parser.error("--accept only applies to a live audit (it approves a server's current definitions)")
    opts = {"launch": not args.no_launch, "user_config": args.user_config,
            "pass_env": args.pass_env, "use_config_env": args.use_config_env,
            "timeout": args.timeout}
    try:
        if args.file is not None:
            results = mode_file(args.file)
        elif args.stdio is not None:
            results = mode_stdio(args.stdio, accept=args.accept, opts=opts)
        else:
            path = None if args.config == "__CONFIG_NONE__" else args.config
            if path is None:
                opts["user_config"] = True
            results = mode_config(path, accept=args.accept, opts=opts)
    except RuntimeError as e:   # e.g. an untrustworthy baseline file
        sys.stderr.write(f"mcp_auditor: {e}\n")
        return 2
    report = build_report(results)
    try:
        print(report)
    except UnicodeEncodeError:
        # Narrow console codepage + non-ASCII in an untrusted snippet: never crash.
        enc = (sys.stdout.encoding or "utf-8")
        sys.stdout.buffer.write(report.encode(enc, "replace") + b"\n")
    return 1 if _any_high(results) else 0


if __name__ == "__main__":
    sys.exit(main())
