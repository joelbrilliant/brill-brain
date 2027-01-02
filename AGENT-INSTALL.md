# Install brill-brain (Agent Guide)

This guide is for an AI agent installing `brill-brain` for a person from a pinned GitHub Release. Follow the steps in order. Stop on the first failure and report the exact output.

`brill-brain` keeps a local, zero-model SQLite memory ledger (`brain.sqlite3`) and optional cross-harness session archive (`sessions.sqlite3`) on the person's machine. Your ledger stays local on your machine; only verified snippets recalled by your agent enter its prompt.

**Scope:** Local CLI and IDE harnesses on macOS and Linux (Claude Code, Codex, Antigravity, T3 Code, Cursor, Gemini CLI, Hermes, Grok CLI). It does not connect to browser web chat apps. MCP wiring is read-only and pull-only by default (no automatic per-turn prompt hooks are installed); agents write memories via the `brill-brain remember` CLI.

## 1. Ask for Consent First

Before running any command that installs software or modifies files, summarise in plain words what will happen and wait for a clear yes:

- Download the pinned `v1.1.0` self-extracting installer and verify its SHA-256 checksum against `SHA256SUMS`.
- Preview the exact setup plan from a temporary folder without installing anything first, if they want to inspect planned file changes.
- Install the zero-dependency `brill-brain` CLI locally (offline, without piping remote scripts into `sh` and without fetching packages from PyPI by name).
- Create a local `personal`-scoped SQLite vault named after them in `~/Brains/<first-name>-ledger` (or `~/Brains/my-ledger`, or another name/folder they choose). They can optionally spin up a separate physically isolated `work` vault later with `--scope work`.
- Connect read-only MCP entries for detected agent tools (Codex, Antigravity, T3 Code, Cursor, Claude Code, Gemini CLI, Hermes, Grok).
- Ask whether they want to opt in to indexing local past agent sessions (`--import-sessions`). Historical session import defaults to **off** unless they say yes.

Ask for:
1. Their name (used as the author on confirmed memories).
2. Whether to connect their detected agent tools (`--no-connect` if not).
3. Whether to opt in to past session indexing (`--import-sessions` only if they say yes).

Do **not** run with `--yes` before they say yes.

## 2. Check Machine Prerequisites

Confirm macOS or Linux (`x86_64` or `arm64`), `curl`, Python 3.11+, and `shasum` or `sha256sum`:

```sh
uname -sm
python3 --version
command -v curl shasum sha256sum
```

## 3. Download and Verify the Pinned Release

Work in a clean temporary folder:

```sh
mkdir -p ~/Downloads/brill-brain-v1.1.0 && cd ~/Downloads/brill-brain-v1.1.0
curl -fLO https://github.com/joelbrilliant/brill-brain/releases/download/v1.1.0/install-brill-brain-1.1.0.sh
curl -fLO https://github.com/joelbrilliant/brill-brain/releases/download/v1.1.0/SHA256SUMS
shasum -a 256 -c SHA256SUMS    # on Linux: sha256sum -c SHA256SUMS
```

Stop immediately if checksum verification does not print `install-brill-brain-1.1.0.sh: OK`. Never pipe this file into `sh` from `curl`.

Do **not** run `uvx brill-brain` or `pip install brill-brain` from a package index unless the release explicitly states that official PyPI Trusted Publishing is live.

## 4. Preview Plan, Then Install

To preview the exact planned paths and harness config edits without installing anything:

```sh
sh install-brill-brain-1.1.0.sh --principal "<Person's Name>"
```

Once the person consents, run with `--yes`:

```sh
sh install-brill-brain-1.1.0.sh --yes --principal "<Person's Name>"
```

Optional flags:
- `--name <slug>` (default `<first-name>-ledger`, or `my-ledger` when no name is given)
- `--dir <folder>` (default `~/Brains`)
- `--scope <personal|work|shared>` (default `personal`; use `--scope work` for a separate physical work vault)
- `--no-connect` (skip modifying agent harness configs)
- `--import-sessions` (opt in to indexing past local sessions; off by default)

Setup takes a minute or two, and connected agent tools need a restart before they load the new MCP server.

## 5. Run End-to-End Verification & Print Agent Snippet

Read the actual `brain.instance` path and installed binary path from the setup JSON receipt above, then run `doctor --smoke` and print the copy-pasteable `AGENTS.md` / `CLAUDE.md` snippet:

```sh
BRILL_BIN="$(command -v brill-brain || echo "$HOME/.local/bin/brill-brain")"
BRAIN_DIR="<brain.instance from setup output, e.g. $HOME/Brains/alex-ledger>"
"$BRILL_BIN" doctor --smoke --instance "$BRAIN_DIR"
"$BRILL_BIN" snippet --instance "$BRAIN_DIR"
```

`doctor --smoke` checks SQLite integrity, verifies configured harness configs (and any enabled `[semantic]` model), builds the Table of Contents, drives the MCP stdio server handshake, and runs an isolated temporary `remember -> correct -> MCP recall/silence/search -> forget -> MCP source-redaction` cycle without mutating the person's real vault.

Share the printed `snippet` with the person so they can paste it into their `AGENTS.md`, `CLAUDE.md`, or Cursor rules (connecting MCP exposes the read tools, while the snippet ensures agents reliably check memory and write confirmed updates via CLI).

## 6. Report Results and Undo Steps

Report from actual command output (distinguishing `verified`, `restart_required`, and `incomplete`):

- Installed version, vault scope, and exact `brain.instance` path.
- Which harnesses connected (`restart_required` means restart that tool to load MCP) and which were skipped, conflicted or incomplete.
- Whether past session indexing is off (default) or enabled.
- Exact undo steps from the setup receipt:
  - Disconnect harnesses: copy the exact `undo.disconnect` command printed by setup (properly quoted for spaces).
  - Remove CLI: `rm -rf ~/.local/share/brill-brain ~/.local/bin/brill-brain` (or `uv tool uninstall brill-brain` if installed via `uv`).
  - Brain data stays at `"$BRAIN_DIR"` until the person deletes it themselves (back up first with `"$BRILL_BIN" backup --instance "$BRAIN_DIR" --out <dir>`, which snapshots both `brain.sqlite3` and `sessions.sqlite3` when present).

## 7. Quick Day-1 Verification Test

Suggest they run this 30-second test across two harnesses after restarting:

1. Tell Agent A: **"Remember in my brain that I prefer concise replies with runnable commands."**
2. Open Agent B and ask: **"What are my communication preferences?"**
3. Confirm Agent B recalls the preference via MCP `recall` (and can fetch author/source details via `get`), while staying silent on unrelated questions like **"What are my travel preferences?"**.
