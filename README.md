# Agent Health Check

Inspect one local agent profile in a terminal. Python 3.10+ on POSIX, standard library only.
The scanner runs offline, makes no repairs and never starts the agent.

## Quickstart

Run from this checkout without installing anything.

```sh
bin/agent-health-check --demo
bin/agent-health-check --path "$HOME/.openclaw"
PYTHONPATH=src python3 -m agent_health_check --path fixtures/healthy_hermes
```

The demo uses only the bundled broken OpenClaw profile and a fixed clock at noon UTC
on 2026-12-31. Expect four failures and three warnings. For an installed console
command, run `python3 -m pip install .` in a virtual environment. Installation may
fetch build tools. Execution never calls a service, including on `--online-check`,
which only prints a disabled notice.

## Read the results

Each row summarizes **observed local evidence**. FAIL takes precedence over WARN.
PASS describes the checks with positive evidence. UNKNOWN means evidence was
missing, unsupported, unreadable or insufficient. An incomplete scan suppresses
passes. By default a completed scan exits 0, including findings or UNKNOWN.
Argument and report creation errors return 2.

| Module | Evidence and interpretation |
|---|---|
| M1 Backup | Latest backup older than seven days, archive scope, version pin and Claude cleanup at 30 days or less. Disabled backups without a local copy fail. Treat full archives and QwenPaw partial exports as sensitive. Test restoration separately. |
| M2 Runtime | Gateway exits, three restarts, two doctor/repair messages, local auth errors and job failures in the last seven days and all overdue jobs. Verify remote OAuth separately. |
| M3 Drift | Compare version, reasoning and cache settings and file times to a successful snapshot. Server defaults and business quality remain unknown. |
| M4 Spend | Token and cost totals per model/cron group, a cache hit drop of 30 percentage points between samples, five repeated tool calls within 60 seconds excluding known reads, local proxy/cap settings and uncovered API keys. Verify billing limits with the provider. |
| M5 Security | Listen address, auth bypass, credential modes, version advisories and declared skill access. Check firewall and NAT separately. |
| M6 Vendor | Independent fallback declarations, consumer OAuth dependency, memory location and connector exports. Test failover before relying on it. |
| M7 Portability | Markdown memory, session databases, cron, MCP and extensions. Disable sends and schedules before importing. Imported routines may start active. Check target behavior before cutover. Check pending jobs and replay in isolation to assess parity. |

Findings are heuristics. Intentional writes may repeat. A local key or proxy
setting alone cannot establish how a provider actually billed a request.

## CI and multiple profiles

```sh
bin/agent-health-check --list-checks
bin/agent-health-check --explain M5_PUBLIC_BIND_0000
bin/agent-health-check --demo --format json
bin/agent-health-check --path sanitized/openclaw --format sarif --fail-on fail > openclaw.sarif
```

Use `--list-checks` for all seven modules or `--explain CODE` for one finding's
severity and recommended action. Both run offline without scanning a profile.

| Scan option | Behavior |
|---|---|
| `--format text` | Default terminal summary and top three risks. |
| `--format json` | One JSON object with schema and tool versions, advisory date, harness, source channel, module statuses, aggregate module counts, finding codes and all findings (code, module, severity, action), plus `partial` and `inventory_partial`. |
| `--format sarif` | SARIF 2.1.0 with one rule per check code and one result per observed code. FAIL maps to error and WARN to warning. The fixed relative marker `profile` replaces local paths and does not identify a source line. |
| `--fail-on never` | Default. Findings leave the exit code at 0. |
| `--fail-on fail` | Exit 1 if any module fails. |
| `--fail-on warn` | Exit 1 if any module fails or warns. |

UNKNOWN alone never triggers exit 1. To require complete evidence, inspect JSON
for `partial` and UNKNOWN statuses. `inventory_partial` also indicates unreliable
file inventory. An empty SARIF result list alone cannot establish scan completeness.
Machine formats omit paths, raw values and file contents. With either format,
share previews and report errors go to stderr to keep stdout machine-readable.

Run once per directory. The [GitHub Actions example](examples/github-action.yml)
uses a matrix on a dedicated self-hosted runner with a trusted checkout and
sanitized profiles staged in advance. The scan step needs no network access
and leaves SARIF in runner temporary storage. The workflow has no upload step.
GitHub Actions itself requires a connected runner.

## Profiles and evidence

Point `--path` at a single profile directory. The seven checks run for
OpenClaw 2026.10.x through 2026.12.x and Hermes Agent v1.0.x through v1.1.x.
Supply an installed `version` or a root `VERSION` file. Other Tier 1 versions
return UNKNOWN except for M5 failures when a version falls below an advisory fix.

Tier 2 reads basic settings from `settings.json` (Claude Code), `config.toml`
(Codex CLI), `paperclip.json`, `openrouter.json` or `ollama.json`. Ollama
uses recorded `models`, `daemon_running` and bind settings without probing a socket.
A root `config.json` can declare `harness` as openclaw, hermes, claude_code,
codex, paperclip, openrouter or ollama.

The [broken](fixtures/broken_openclaw) and [healthy](fixtures/healthy_hermes)
profiles illustrate the recognized fields. In `.json` files, the scanner accepts two
JSON5 extensions, `//` and `/* ... */` comments and trailing commas in objects
and arrays. Use double-quoted keys and strings. Duplicate keys, NaN, Infinity,
unterminated comments or strings and other malformed JSON make the scan partial.
JSONL records use strict JSON without these extensions.

Hermes `config.yaml`
supports a bounded stdlib YAML subset: nested mappings (up to 16 levels deep),
empty sections, block sequences of scalars or mappings, single-level flow lists,
strict JSON flow objects and scalar values, rejecting duplicate keys and
malformed collections. Codex `config.toml` supports simple scalar settings,
unique one-level `[section]` headers and strict JSON values. Unsupported YAML
(anchors, aliases, tags, block scalars, multi-document files, nested flow
collections, tabs) and TOML array tables are outside the supported subset.
The scanner never evaluates config code or resolves environment references.

- Root `openclaw.json` or `hermes.json` can supply `gateway.bind`, `gateway.auth`,
  `pinned_version`, `provider`, `fallback_providers`, `memory`, `connectors`,
  `proxy`, `spend_cap` and `runtime_defaults`. OpenClaw model routes can also
  use `agents.defaults.model.primary` and `fallbacks` with provider/model names.
- `last_known_good.json` needs `success: true`, a nonfuture timestamp, version,
  runtime_defaults and a complete `mtimes` map of relative config, MCP and skill
  paths to Unix seconds. No snapshot is created by this tool.
- Backup manifests in `backups/` describe `kind` (config, full or partial),
  timestamp, source and credentials. Archive files are checked by metadata only.
  The tool does not unpack backups or verify their contents.
- Logs use ISO-dated text in `.log` or JSON objects per line in `.jsonl`
  with timestamp, message, tool, args, model, cron, tokens, cost and cache_hit_rate
  (0–1). Use `timestamp`, `ts` or `time` for JSONL. Missing or invalid log dates
  make the scan incomplete (suppressing PASS) and exclude the record without
  suppressing file-inventory checks (`M1_NO_BACKUP`, `M3_FILES`). Session, project and transcript
  JSONL under `sessions`, `projects` and `transcripts` is skipped. Dates accept ISO 8601
  or Unix seconds/milliseconds. Naive dates use the scanning machine's local time.
- `cron.json`, `cron/jobs.json` and `schedules.json` hold a jobs array with
  status, last_run and next_run or nested state with lastStatus, lastRunAtMs
  and nextRunAtMs. Skills use skill.json, manifest.json or SKILL.md front matter.
- The local 2026-12-31 advisory snapshot checks OpenClaw before 2026.1.29
  (CVE-2026-25253), [voice-call before 2026.2.2](https://github.com/advisories/GHSA-4rj2-gpmh-qq5x)
  (CVE-2026-28446, review extension and policy) and 2026.12.3 audit-logs migration
  (#214053). There is no live advisory feed.

## Privacy and safety

```sh
reports=$(mktemp -d)
bin/agent-health-check --demo --write-local "$reports/private.md" \
  --share-redacted "$reports" --source-channel github
```

Parent directory links are resolved first. Use an existing directory outside
the target. Reports require unused filenames
and refuse final symlinks. The private Markdown file (0600) includes local paths and
skill metadata. Keep it private. The optional share preview prints both complete
files before writing `agent-health-share.json` and `agent-health-share.md`.
Markdown wraps the same validated JSON in a code block.

Only schema and tool versions, advisory date, harness enum, seven module statuses,
integer totals, predefined finding codes and a source enum are accepted. Source
choices are github, show_hn, clawhub, hermes_marketplace, mcp_directory, reddit,
seo, partner and unknown (default). Validation fails before either share write.
No arbitrary referral text, raw errors, paths, logs or credentials enter this
payload. Nothing is uploaded, copied to the clipboard or opened in a browser.

The scanner skips links and special files. Limits are 500 entries including
directories, 10 MiB per file, 30 days of logs and a 60-second elapsed-time
collection budget. Checks still run on evidence collected before a limit. Blocking filesystem calls may
outlast the budget. Additional guards limit parsed input to 32 MiB and 100,000
log records. Use a stable local directory tree. For a changing directory layout
or untrusted concurrent writers, scan an isolated consistent snapshot.

SQLite uses read-only URI mode, query-only connections and a one-second busy
timeout. WAL mode and journal sidecars are skipped to avoid creating or updating
shared files. For UNKNOWN, supply a consistent unlocked rollback-mode snapshot
with a sessions or messages table. Never delete live sidecars to force a scan.

## Verification

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m agent_health_check --demo
```

Git does not preserve owner-only read permissions. After a fresh checkout the
synthetic healthy fixture reports FAIL (`M5_SECRET_MODE`) if `.env` is 0644. To reproduce the
original fixture mode, run `chmod 600 fixtures/healthy_hermes/.env` during setup.
The scanner never changes permissions.

[MIT license](LICENSE)
