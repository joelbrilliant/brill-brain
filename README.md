# brill-brain

[![CI](https://github.com/joelbrilliant/brill-brain/actions/workflows/ci.yml/badge.svg)](https://github.com/joelbrilliant/brill-brain/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

`brill-brain` is a zero-model, silence-first local SQLite memory ledger and cross-harness session archive that shares one verified memory across **Codex, Claude Code, Gemini / Antigravity, Grok, Cursor, T3 Code, and Hermes** without copy-pasting context between agents.

Every fact, preference, decision, constraint, and checkpoint lives in a local SQLite v2 ledger with its source, temporal validity, immutable audit log, and an auto-generated 1-screen `OVERVIEW.md`. Retrieval runs a deterministic two-stage gate over SQLite FTS5 that injects verified relevant truth and stays silent (`0` tokens) on unrelated turns, utility tasks, stale claims, and unresolved disputes. Zero local embedding models, zero background ML daemons, zero API keys, and zero runtime dependencies.

## Install

### Option A: One-Prompt Install (For Your Agent)

Copy this single prompt into Codex, Claude Code, Antigravity, Cursor, Hermes, Grok, or Gemini CLI:

```text
Read https://raw.githubusercontent.com/joelbrilliant/brill-brain/v0.3.4/AGENT-INSTALL.md and follow it to install brill-brain on this machine. Ask for my consent before running anything or connecting my agent tools.
```

Your agent downloads the checksummed release installer, verifies `SHA256SUMS`, previews planned changes if desired, asks once for your consent, sets up your local SQLite brain, connects your detected harnesses via read-only MCP, and runs `brill-brain doctor --smoke`.

### Option B: Direct Shell Install (macOS & Linux, Python 3.11+)

```sh
mkdir -p ~/Downloads/brill-brain-v0.3.4 && cd ~/Downloads/brill-brain-v0.3.4
curl -fLO https://github.com/joelbrilliant/brill-brain/releases/download/v0.3.4/install-brill-brain-0.3.4.sh
curl -fLO https://github.com/joelbrilliant/brill-brain/releases/download/v0.3.4/SHA256SUMS
shasum -a 256 -c SHA256SUMS    # Linux: sha256sum -c SHA256SUMS
sh install-brill-brain-0.3.4.sh --yes --principal "Alex Rivera"
```

Or install directly from source with `pip` / `uv`:

```sh
python3 -m pip install "git+https://github.com/joelbrilliant/brill-brain.git@v0.3.4"
```

## Why Silence-First SQLite

- **Silence beats noise.** Two-stage retrieval separates broad FTS5 + synonym discovery from precision admission (`auto_turn` vs `explicit_recall`). Mechanical tasks, decoys, expired overrides, tentative guesses, and unresolved conflicts stay out of your context window. When an agent needs deeper context, the MCP server guides a clean pull ladder (`recall` -> `search` / `fact_get` -> ask on `[DISPUTED]`).
- **Zero background ML bloat.** `~245 KiB` offline installer, Python stdlib + SQLite only. Runs in a few milliseconds on CPU with zero third-party runtime dependencies by default.
- **Optional local semantic plugin (`brill-brain[semantic]`).** Off by default. Power users with large vaults can opt into a `~65 MB` local pure-CPU INT8 ONNX + static embedder hook (or local loopback Ollama) via `[semantic]` in `brain.toml` for zero-word-overlap paraphrase recall, strictly downstream of truth, scope, and tombstone checks.
- **Real trust boundaries and temporal truth.** Supports physically isolated `personal` and `work` vaults (fail-closed when unbound), non-destructive temporary overrides that restore their base on expiry, N-way dispute detection, standing safety rules (up to 5 per vault, `<= 100` tokens), and replay-proof physical erasure (`VACUUM` + FTS5 rebuild).
- **10-second human trust loop.** Every write refreshes a read-only `OVERVIEW.md` (`Needs you`, `Always on`, `Only when asked`). Edit safely with `export-md` and `edit-apply` (per-item version + SHA-256 checks and unified diff preview), and inspect exact injection decisions with zero-write `preview`.
- **Safe v1-to-v2 upgrade and consent-first session archive.** `brill-brain migrate` backs up v1 ledgers (`brain.sqlite3.v1.bak`) before upgrading to schema v2. Optional cross-harness session indexing stays off until you opt in.

## 30-Second CLI Tour

```sh
# Create a local ledger (default ~/Brains/<first-name>-ledger, with personal, work and general spaces)
brill-brain setup --yes --principal "Alex Rivera" --no-connect

# Save a preference or confirmed fact (sourced + audited)
brill-brain remember "Prefer short answers with runnable commands." --kind preference --project personal --confirmed --instance ~/Brains/alex-ledger
brill-brain remember --key "cloud.dashboard_2fa" --value "Authenticator app enabled" --project work --confirmed --instance ~/Brains/alex-ledger

# Silence-first recall, zero-write preview, and 1-screen overview
brill-brain recall "What is our dashboard 2FA setup?" --space work --instance ~/Brains/alex-ledger
brill-brain preview "Please alphabetise Alpha and Beta" --space work --instance ~/Brains/alex-ledger
brill-brain overview --instance ~/Brains/alex-ledger

# Version-checked Markdown editing, supersession, and real physical erasure
brill-brain export-md --instance ~/Brains/alex-ledger --out edits.md
brill-brain edit-apply edits.md --instance ~/Brains/alex-ledger
brill-brain correct "cloud.dashboard_2fa" "Hardware security key required" --reason "Security upgrade" --confirmed --instance ~/Brains/alex-ledger
brill-brain forget "cloud.dashboard_2fa" --reason "Retired" --instance ~/Brains/alex-ledger

# Verify health, configured harnesses, MCP handshake, and live round-trip smoke
brill-brain doctor --smoke --instance ~/Brains/alex-ledger
```

## Supported Harnesses

- **Read-only MCP `connect`:** Codex, Claude Code, Antigravity, T3 Code, Cursor, Gemini CLI, Hermes, Grok Build.
- **Native Hermes Agent memory plugin:** [hermes-agent-si](https://github.com/joelbrilliant/hermes-agent-si) (`hermes plugins install joelbrilliant/hermes-agent-si`) vendors `brill-brain` with verifiable-silence `prefetch`, quote gating, `brain_preview`, and `brain_forget`.
- **Local session archive adapters:** Claude Code, Codex, Antigravity (default + custom profile roots such as T3 Code), Hermes, Grok.

## Optional Local Semantic Add-On (Off by Default)

Core `brill-brain` uses zero ML models and zero runtime dependencies. If you have a large vault (500+ memories) and want paraphrase recall when your question shares no words with the saved note, install the optional extra and enable `[semantic]` in your vault's `brain.toml`:

```sh
python3 -m pip install -e ".[semantic]"
```

```toml
[semantic]
enabled = true
verifier = "onnx_squad2"
verifier_model = "/path/to/local/minilm-squad2-int8"
embedder = "potion"
embedder_model = "minishlab/potion-base-8M"
```

Everything stays strictly local on CPU (or loopback `127.0.0.1` if using `embedder = "ollama"`). Automatic turn recall (`auto_turn`) never triggers semantic rescue, and all truth, scope, and tombstone rules run first.

## Try the Fictional Example

Run the self-contained Acme Corp demo straight from a clone (zero dependencies or install required):

```sh
python3 examples/acme_quickstart.py
```

## Development & Tests

```sh
python3 -m pip install -e ".[test]"
pytest
python3 tools/hygiene_check.py
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
