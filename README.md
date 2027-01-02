# brill-brain

[![CI](https://github.com/joelbrilliant/brill-brain/actions/workflows/ci.yml/badge.svg)](https://github.com/joelbrilliant/brill-brain/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

One local SQLite memory ledger and cross-harness session archive shared across **Claude Code, Codex, Gemini CLI, Antigravity, Cursor, T3 Code, Grok CLI, and Hermes** over stdio MCP. Zero runtime dependencies, zero helper LLMs, zero API keys, and silent (`0` tokens) when nothing applies.

**Scope:** Built for **local CLI and IDE agents** on macOS and Linux (Python 3.11+). It does not connect to browser web apps (`chatgpt.com`, `claude.ai`, `gemini.google.com`, `grok.com`). MCP connections are **read-only and pull-only by default** (no background prompt hooks are installed silently); agents write memories via the `brill-brain remember` CLI (or native tools on Hermes via [hermes-agent-si](https://github.com/joelbrilliant/hermes-agent-si)).

```mermaid
graph LR
    A[Claude Code / Codex / Cursor / Gemini / Grok / Hermes] -->|MCP recall, search, preview| B[(local brain.sqlite3)]
    A -->|CLI remember, correct, forget| B
    B --> C[OVERVIEW.md]
    B --> D[sessions.sqlite3]
```

## Install

### Option A: One-Prompt Install (For Your Agent)

Copy this prompt into Claude Code, Codex, Antigravity, Cursor, Hermes, Grok CLI, or Gemini CLI:

```text
Read https://raw.githubusercontent.com/joelbrilliant/brill-brain/v1.1.0/AGENT-INSTALL.md and follow it to install brill-brain on this machine. Ask for my consent before running anything or connecting my agent tools.
```

Your agent downloads the checksummed release installer, verifies `SHA256SUMS`, previews planned changes, asks once for your consent, creates a local `personal` SQLite vault, connects detected harnesses via read-only MCP, prints a short `AGENTS.md`/`CLAUDE.md` snippet, and runs `brill-brain doctor --smoke`.

### Option B: Direct Shell Install (macOS & Linux, Python 3.11+)

```sh
mkdir -p ~/Downloads/brill-brain-v1.1.0 && cd ~/Downloads/brill-brain-v1.1.0
curl -fLO https://github.com/joelbrilliant/brill-brain/releases/download/v1.1.0/install-brill-brain-1.1.0.sh
curl -fLO https://github.com/joelbrilliant/brill-brain/releases/download/v1.1.0/SHA256SUMS
shasum -a 256 -c SHA256SUMS    # Linux: sha256sum -c SHA256SUMS
sh install-brill-brain-1.1.0.sh --yes --principal "Alex Rivera"
```

Or install from GitHub with `pip` / `uv`:

```sh
python3 -m pip install "git+https://github.com/joelbrilliant/brill-brain.git@v1.1.0"
```

## Why Silence-First SQLite

- **Silence beats noise.** Two-stage retrieval separates broad SQLite FTS5 + synonym discovery from precision admission (`auto_turn` vs `explicit_recall`). Mechanical coding prompts, unrelated decoys, expired overrides, tentative guesses, and unresolved disputes inject `0` tokens. When an agent needs deeper context, MCP instructions guide a clean pull ladder (`recall` -> `search` / `records_query` / `fact_get` -> ask on `[DISPUTED]`).
- **Zero background ML bloat.** Roughly `385 KiB` offline installer, Python stdlib + SQLite only. Warm MCP recall runs in a few milliseconds on CPU (cold CLI startup adds Python boot time, roughly `150 ms`) with zero third-party runtime dependencies.
- **Physical personal-vs-work isolation.** `brill-brain setup` creates a bound `personal` vault by default (`~/Brains/<name>-ledger`) so agents recall without scope-flag friction. Need strict separation for employer work? Create a second physically isolated SQLite vault with `brill-brain setup --name work-ledger --scope work --yes --principal "Alex Rivera"`. Before turning on `--import-sessions`, configure **both** sides under `[sessions]` in each `brain.toml`: set `exclude_cwd_prefixes = ["~/Work"]` in your personal vault and `include_cwd_prefixes = ["~/Work"]` in your work vault so chats (and any session missing a working directory) fail closed on both sides.
- **Temporal truth and real erasure.** Non-destructive temporary overrides restore their base on expiry, conflicting claims ingested via `note` (reconciled slots) surface as `[DISPUTED]` pairs, `remember` blocks unconfirmed overwrites of confirmed facts, standing safety constraints require explicit `--triggers` (up to 5 per vault, `<= 100` tokens), and `forget` scrubs SQLite + FTS5 (`VACUUM`) and blocks replay of forgotten claims.
- **10-second human trust loop.** Every write refreshes a read-only `OVERVIEW.md`. Edit safely with `export-md` and `edit-apply` (per-item version + SHA-256 checks and unified diff preview), and inspect exact injection decisions with write-free `preview`.
- **Safe v1-to-v2 upgrade and consent-first session archive.** `brill-brain migrate` backs up v1 ledgers (`brain.sqlite3.v1.bak`) before upgrading to schema v2. Optional 5-harness past session indexing stays off until you pass `--import-sessions`.

## 30-Second CLI Tour

```sh
# Create a bound personal vault at ~/Brains/alex-ledger
brill-brain setup --yes --principal "Alex Rivera" --no-connect

# Save a preference, project fact, and standing safety rule
brill-brain remember "Prefer concise replies with runnable commands." --kind preference --confirmed --instance ~/Brains/alex-ledger
brill-brain remember --key "deploy.staging_url" --value "https://staging.example.com" --project app --confirmed --instance ~/Brains/alex-ledger
brill-brain remember "Never force-push to main or run database migrations without asking." --kind constraint --standing --triggers "force-push,database migrations" --confirmed --instance ~/Brains/alex-ledger

# Silence-first recall, zero-write preview, and 1-screen overview
brill-brain recall "What are my communication preferences?" --instance ~/Brains/alex-ledger
brill-brain preview "Please alphabetise Alpha and Beta" --instance ~/Brains/alex-ledger
brill-brain overview --instance ~/Brains/alex-ledger

# Print a copy-pasteable AGENTS.md / CLAUDE.md snippet for your harnesses
brill-brain snippet --instance ~/Brains/alex-ledger

# Version-checked Markdown editing (edit, preview diff, then commit with --yes), capture-with-receipt, supersession, and real physical erasure
brill-brain capture "Remember that staging deploys run on Thursdays." --instance ~/Brains/alex-ledger
brill-brain export-md --instance ~/Brains/alex-ledger --out edits.md
python3 -c 'from pathlib import Path; p=Path("edits.md"); p.write_text(p.read_text().replace("runnable commands.","runnable commands and short diffs."))'
brill-brain edit-apply edits.md --instance ~/Brains/alex-ledger
brill-brain edit-apply edits.md --yes --instance ~/Brains/alex-ledger
brill-brain correct "deploy.staging_url" "https://preview.example.com" --reason "Moved staging domain" --confirmed --instance ~/Brains/alex-ledger
brill-brain forget "deploy.staging_url" --everywhere --reason user_forget --instance ~/Brains/alex-ledger
rm -f edits.md   # Exported Markdown files sit outside live vault erasure scope

# Import external transcripts in JSONL format and inspect archive status
cat <<'EOF' > transcripts.jsonl
{"session_id":"s_kestrel","started_at":"2027-01-01T10:00:00Z","messages":[{"id":"m1","role":"user","content":"Kestrel uses NATS JetStream for our payment broker queue."}]}
{"session_id":"s_bramble","started_at":"2027-01-01T10:05:00Z","messages":[{"id":"m2","role":"user","content":"Bramble cottage rainwater pump service is due in October."}]}
EOF
brill-brain sessions import transcripts.jsonl --format jsonl --instance ~/Brains/alex-ledger
brill-brain sessions search "payment broker" --instance ~/Brains/alex-ledger

# Verify health, MCP handshake, isolated round-trip recall + silence + redaction smoke
brill-brain doctor --smoke --instance ~/Brains/alex-ledger
```

## Supported Harnesses

- **Read-only MCP `connect`:** Claude Code, Codex, Antigravity, T3 Code, Cursor, Gemini CLI, Hermes, Grok CLI (`connect` prints a manual MCP snippet for `claude`, `codex`, `gemini`, or `grok` if that CLI is not on `PATH`).
- **Agent instructions snippet:** Run `brill-brain snippet --instance <dir>` and paste the 10-line block into `AGENTS.md`, `CLAUDE.md`, or Cursor rules so agents reliably check memory and write confirmed updates via CLI.
- **Native Hermes Agent memory plugin:** [hermes-agent-si](https://github.com/joelbrilliant/hermes-agent-si) (`hermes plugins install joelbrilliant/hermes-agent-si`) vendors `brill-brain` with automatic per-turn `prefetch`, quote gating, `brain_remember`, `brain_preview`, and `brain_forget`.
- **Local session archive adapters:** Claude Code, Codex, Antigravity (default + custom profile roots such as T3 Code), Hermes, Grok.

## What This Doesn't Protect

- **Not a secret vault.** Secret scanners reject common API keys, private keys, JWTs, and database URLs with credentials. Tombstones keep key names (such as `health.meds`) in `redactions` / `content_tombstones` plus per-vault keyed HMACs and SHA-256 hashes of forgotten text to block replay. Do not store passwords, PINs, or low-entropy secrets in memory.
- **Session archive scrubbing is vault-local and linked-first.** On dedicated `personal` or `work` vaults, `brill-brain forget` scrubs `brain.sqlite3` AND any promoted session turns linked from `sessions.sqlite3`, lists unlinked chat turns that still contain the erased value in `erasure_proof.unlinked_session_matches`, and scrubs those too when you pass `--purge-sessions matching` (or `--everywhere`). Shared vaults, sibling vaults, external harness transcripts (Claude Code, Codex, Grok, Hermes, Antigravity), prior backups, and OS/SSD remanence are outside single-vault erasure scope; use `exclude_cwd_prefixes` in `[sessions]` to keep work directories out of personal archives.
- **Prompt context leaves the machine when your agent calls a cloud model.** Your database stays local on disk, and only the verified snippets recalled by your agent enter its model prompt.

## Optional Local Semantic Add-On (Off by Default)

Core `brill-brain` uses zero ML models and zero runtime dependencies. If you want hybrid dense + FTS5 session search over large chat archives (using a ~31 MB local `potion-base-8M` model on CPU), install the slim `[potion]` extra (`numpy`, `safetensors`, `tokenizers` — or `[semantic]` if you also want ONNX verifier support) into the same environment running `brill-brain`, download the model once locally, and enable `[semantic]` in your vault's `brain.toml`:

```sh
# 1. Install [potion] extras into the brill-brain CLI environment
uv tool install --reinstall "brill-brain[potion] @ git+https://github.com/joelbrilliant/brill-brain.git@v1.1.0"
# Or with pip (from GitHub or a local checkout):
# python3 -m pip install "brill-brain[potion] @ git+https://github.com/joelbrilliant/brill-brain.git@v1.1.0"

# 2. Download minishlab/potion-base-8M locally once (~31 MB; brill-brain never downloads models at runtime)
python3 -c "from huggingface_hub import snapshot_download; snapshot_download('minishlab/potion-base-8M', local_dir='~/Brains/models/potion-base-8M')"
```

```toml
[semantic]
enabled = true
embedder = "potion"
embedder_model = "~/Brains/models/potion-base-8M"
verifier = "none"
```

Power users can also adapt frozen `potion-base-8M` to personal codenames and jargon with a vault-local `256 KiB` query matrix (needs at least 2 archived sessions and 2 feedback pairs; wiped automatically whenever `forget` runs):

```sh
brill-brain sessions feedback "payment broker pipeline" import:s_kestrel --instance ~/Brains/alex-ledger
brill-brain sessions feedback "rental property rainwater" import:s_bramble --instance ~/Brains/alex-ledger
brill-brain sessions adapt --instance ~/Brains/alex-ledger
brill-brain sessions search "payment broker pipeline" --instance ~/Brains/alex-ledger
brill-brain sessions adapt --reset --instance ~/Brains/alex-ledger
```

Run `brill-brain doctor --instance ~/Brains/alex-ledger` afterward to confirm `semantic_config` loads cleanly. Everything stays strictly local on CPU (or loopback `127.0.0.1` if using `embedder = "ollama"`). Automatic semantic rescue is disabled so unanswerable queries abstain cleanly, and all truth, scope, and tombstone rules run before any model sees candidates.

## Built-In Streamable HTTP MCP (`serve-http`)

Need remote or cloud harnesses to read one vault over HTTPS (behind Tailscale Funnel, Cloudflare Tunnel, or Caddy)? Generate a SHA-256 client token and run the zero-dependency read-only HTTP MCP server on loopback:

```sh
brill-brain serve-http --init-token remote-agent --auth-file ~/.config/brill-brain/http-auth.json
brill-brain serve-http --instance ~/Brains/alex-ledger --host 127.0.0.1 --port 8768 --auth-file ~/.config/brill-brain/http-auth.json
```

See [docs/CLOUD-AND-REMOTE.md](docs/CLOUD-AND-REMOTE.md) for reverse-proxy, security, and multi-device notes.

## Opt-In Zero-LLM Capture-with-Receipt (Off by Default)

Enable `[capture] enabled = true` in `brain.toml` to allow explicit user cues (such as `"Remember that..."`, `"From now on..."`, `"We decided..."`) via `brill-brain capture --hook` to save strictly into tentative `inbox` with the exact quote, verified session turn link, anti-echo and secret guards, and a concise 1-line receipt. Unreviewed inbox items never pollute default settled recall.

## Benchmarks and Power-User Guides

- **[Benchmarks (`docs/BENCHMARKS.md`)](docs/BENCHMARKS.md):** Offline-verified v1.0 results across LongMemEval-S (470 questions, `90.4%` `all@5` with `potion-base-8M`), PrecisionMemBench, a fresh 72-case held-out truth/expiry/silence gate test (`65/72` vs Hybrid RAG `28/72`), raw-byte physical erasure on disk (`0/20` surviving canaries vs `20/20` in Chroma, Mem0, and MemPalace), and fixed MCP token overhead (`1,491` tokens).
- **[Per-User `potion-base-8M` Adaptation (`docs/PER-USER-ADAPTATION.md`)](docs/PER-USER-ADAPTATION.md):** How power users can adapt frozen local `potion-base-8M` to personal codenames and jargon with a `256 KiB` pure-NumPy residual matrix (`+15.0pp` `hit@1` on unseen paraphrases, `61 ms` CPU train, `54 ms` erasure rebuild, zero forgetting on general queries), plus why unsupervised vault-local IDF did not beat FTS5 + `potion`. Runnable demo: [examples/per_user_potion_adapter.py](examples/per_user_potion_adapter.py).
- **[Running Remotely and in the Cloud (`docs/CLOUD-AND-REMOTE.md`)](docs/CLOUD-AND-REMOTE.md):** Private Tailscale/WireGuard SSH stdio MCP (works today), hardened self-hosted Streamable HTTP MCP for web/mobile agents, multi-tenant cloud architecture notes, and why live SQLite WAL files should never sit inside iCloud Drive or Dropbox.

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
