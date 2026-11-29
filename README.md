<p align="center">
  <img src="assets/banner.svg" width="900" alt="mcp-auditor — inspect MCP tool metadata for hidden injected instructions"/>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.10%2B-49c7dd?style=flat-square&labelColor=0c1a28" alt="Python 3.10+"/>
  <img src="https://img.shields.io/badge/dependencies-none%20(stdlib)-56c596?style=flat-square&labelColor=0c1a28" alt="No dependencies"/>
  <img src="https://img.shields.io/badge/covers-poisoning%20%C2%B7%20rug--pull%20%C2%B7%20provenance-49c7dd?style=flat-square&labelColor=0c1a28" alt="Threat coverage"/>
  <img src="https://img.shields.io/badge/secrets-key%20names%20only%2C%20never%20values-56c596?style=flat-square&labelColor=0c1a28" alt="Never prints secret values"/>
</p>

---

## What it is

An MCP server advertises **tools, resources, and prompts**, each carrying a `name`, a `description`, and (for tools) an `inputSchema`/`outputSchema` whose fields also hold text. A client loads that **metadata into the model's context at session start — before anything is ever called.** A malicious server can therefore hide orders for the model inside that text ("**tool poisoning**"). Reviewing the server's *code* never catches it, because the payload lives in the metadata.

**mcp-auditor** reads that metadata and flags injection-shaped content in plain English. It only pattern-matches and reports — it **never follows, executes, or evaluates** any instruction it finds, and it **never prints secret values** (only key names).

> This is a different layer than config-guard: config-guard checks the repo-shipped MCP *config* (what a server launches); mcp-auditor checks the *tool metadata* a server actually serves.

## What it inspects

<p align="center">
  <img src="assets/coverage.svg" width="820" alt="Inspects names/descriptions, schemas and enums, resources and prompts, drift, shadowing, and provenance"/>
</p>

- **Injection** in names, descriptions, and — recursively — **every string in the schema** (property names, titles, nested descriptions, **enum values**).
- **Resources & prompts**, not just tools.
- **Rug-pull / drift** — baselines each server on first sight (trust-on-first-use) and flags any later change to its definitions.
- **Cross-server shadowing** — duplicate tool names across servers.
- **Provenance** — unpinned package-runner launches (Node / Python), a remote script piped into a shell, non-HTTPS transport, and static credentials (reported by **key name only**).
- **Capability** notes — tools whose metadata implies exec / file-write / network, so you see a server's blast radius.
- Also flags **credential/exfil references** and **hidden/zero-width/bidi unicode**.

It is honest about limits: a footer lists what a *static* audit can't see (indirect injection via tool **results**, sandboxing, confused-deputy / token-passthrough).

## Install

mcp-auditor is a self-contained Claude Code **skill** — auto-discovered, **no configuration, no build step**. Clone it into your skills directory:

```bash
git clone https://github.com/ACME/mcp-auditor.git ~/.claude/skills/mcp-auditor
```

The static engine is [`scripts/mcp_auditor.py`](scripts/mcp_auditor.py), with its detection rules in [`scripts/mcp_rules.json`](scripts/mcp_rules.json). Live audits use the separate, optional [`scripts/mcp_live.py`](scripts/mcp_live.py). The skill activates when you add or evaluate an MCP server or ask, for example, *"audit this MCP server"*, *"is this MCP server safe?"*, *"scan MCP tools"*, *"check for tool poisoning"* or *"audit tool descriptions"*. It does not apply to reviewing a server's code, auditing a whole plugin, or gating an untrusted repo's config (use plugin-auditor / config-guard for those).

### Requirements

| Tool | Needed for | If missing |
|------|-----------|------------|
| **Python 3.10+** — standard library only, no `pip install` | Everything | The tool can't run |

No third-party packages. The only external dependency is a Python interpreter on your `PATH`.

## Usage

```bash
# static: scan a saved tools/list dump - nothing started, no network, nothing written
python scripts/mcp_auditor.py audit --file tools.json

# static: check only the launch definitions in the MCP config at PATH - nothing started
python scripts/mcp_auditor.py audit --config . --no-launch

# LIVE: start a stdio MCP server AS YOU and audit its tools/resources/prompts
python scripts/mcp_auditor.py audit --stdio "python my_server.py"

# LIVE: start every server listed in the config at PATH (add --user-config for your user-level ones)
python scripts/mcp_auditor.py audit --config .

# after reviewing a flagged change, re-accept the new baseline
python scripts/mcp_auditor.py audit --config . --accept
```

Options for live runs: `--timeout SECONDS` (default 15, max 120), `--pass-env NAME` (forward one environment variable, repeatable), `--use-config-env` (forward a config entry's own `env` block). Exit code is `1` when any HIGH finding exists, `2` on a usage or baseline error, else `0`.

> **Live audits run code.** `--stdio` and `--config` (without `--no-launch`) start the server **with your user rights**; this is not a sandbox. Only run them on a server you would be willing to run, and only on a config you pointed at. `--file` and `--no-launch` start nothing. `--no-launch` is an error with `--stdio` or `--file`, and `--accept`, `--user-config` are errors where they would have no effect.
>
> **Behaviour change in 0.2:** `--config PATH` now audits only the config at `PATH`; user-level servers are included only with `--user-config`, or when `--config` is given with no path.

## Reading the report

Leads with a one-line verdict + counts, then findings grouped by severity. Each finding names the server, the entity (tool/resource/prompt), the exact field (e.g. `inputSchema:properties.mode.enum.[1]`), a short matched snippet, and what the text would try to make the model do. Servers it couldn't reach are reported **"NOT audited — treat as NOT safe,"** never "clean."

## Where things live

| Thing | Location |
|-------|----------|
| Static engine (reads files only) | `scripts/mcp_auditor.py` |
| Detection rules (plain-text data, must stay next to the engine) | `scripts/mcp_rules.json` |
| Live transport + baseline (the only code that starts a process, connects, or writes) | `scripts/mcp_live.py` (optional) |
| Tests | `scripts/test_mcp_auditor.py` |
| Rug-pull baseline | `~/.claude/mcp-auditor/baseline.json` (override with `MCP_AUDITOR_HOME`) |

> **Why a data file and a separate live module?** The engine itself contains no process-spawning, network or file-writing code, so reviewing or scanning it shows a read-only tool. The detection patterns (which contain words such as `curl` or `base64` because they *detect* them) are plain text in `scripts/mcp_rules.json`; editing that file changes what the auditor detects, so review it like code. Everything that acts on the outside world lives in `scripts/mcp_live.py`; delete that file and the live modes report that they are unavailable while `--file` and `--no-launch` keep working.

## Safety

- The engine **only reads and pattern-matches** metadata — it never follows instructions found inside it, and parses all server output as JSON data (never passed to a shell or interpreter).
- It **never prints `env`/`headers` values** — provenance findings show key names only.
- `--file` and `--no-launch` start nothing, open no connection and write nothing (no baseline, and no bytecode files: the engine never writes `.pyc` files). Config files are read only if they are regular files: symlinks, FIFOs and devices are refused, and files over 16 MiB are refused. A config file that is refused or cannot be parsed is listed in the report as an errored (not audited) entry, never silently skipped. `--no-launch` does not load the live module; with `--user-config` (or a bare `--config`) it also reads only the `mcpServers` entries of your user-level Claude config.
- Live modes (`mcp_live.py`): the server is started without a shell, with a minimal environment, under a deadline, with output size / item / page caps, and is always terminated (the process group on POSIX; on Windows the whole process tree, using `taskkill /T /F`). A server that stalls an optional list (resources, templates, prompts) past its short budget is reported as an `incomplete audit` MEDIUM finding rather than silently skipped; a plain JSON-RPC method-not-found is not. HTTP allows only http(s), follows no redirects, and has a hard overall deadline (a server dripping bytes or headers is abandoned). Drift keys use the resolved config path, so auditing two projects with `--config .` does not share a baseline entry. When the resolved key has no entry yet, the older key (the config path as you typed it) is looked up and migrated, keeping its OLD hash as the reference, so a definition change made before the upgrade is still flagged as drift (a relative older key such as `.` may belong to another project; if you see a drift alarm you do not expect, review and re-accept with `--accept`). The baseline is written atomically, owner-only on POSIX, and an unreadable baseline is refused rather than reset. None of this isolates a started server from your files or network.

## Contributing

To *use* the skill you need nothing below. For changes, run the tests from the skill folder:

```bash
python -I -m unittest discover -s scripts -v
```

## License

Released under the MIT License. See the [LICENSE](LICENSE) file.
