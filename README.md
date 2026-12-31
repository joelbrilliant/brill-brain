# brill-brain

`brill-brain` is a zero-model, silence-first local SQLite memory ledger and cross-harness session archive that any AI agent can install from one prompt and share across every coding and chat tool on your machine.

Every fact, preference, decision, constraint and checkpoint lives in a local SQLite v2 ledger with its source, temporal validity, immutable audit log, and an auto-generated 1-screen `OVERVIEW.md`. Retrieval runs a deterministic two-stage gate over SQLite FTS5 that injects verified relevant truth and stays silent (`0` tokens) on unrelated turns, utility tasks, stale claims, and unresolved disputes. Zero local embedding models, zero background ML daemons, zero API keys and zero runtime dependencies.

## One-Prompt Install (For Your Agent)

Copy this single prompt into Codex, Antigravity, Cursor, Hermes, Grok, Gemini CLI or Claude Code:

```text
Read https://raw.githubusercontent.com/joelbrilliant/brill-brain/v0.3.0/AGENT-INSTALL.md and follow it to install brill-brain on this machine. Ask for my consent before running anything or connecting my agent tools.
```

Your agent downloads the checksummed release installer, verifies `SHA256SUMS`, previews planned changes if desired, asks once for your consent, sets up your local SQLite brain, connects your detected harnesses via read-only MCP and runs `brill-brain doctor --smoke`.

## Why Silence-First SQLite

- **Silence beats noise.** Two-stage retrieval separates broad FTS5 + synonym discovery from precision admission (`auto_turn` vs `explicit_recall`). Mechanical tasks, decoys, expired overrides, tentative guesses, and unresolved conflicts stay out of your context window.
- **Zero background ML bloat.** `~232 KiB` offline installer, Python stdlib + SQLite only. Runs in a few milliseconds on CPU with zero third-party runtime dependencies by default.
- **Optional local semantic plugin (`brill-brain[semantic]`).** Off by default. Power users with large vaults can opt into a `~65 MB` local pure-CPU INT8 ONNX + static embedder hook (or local loopback Ollama) via `[semantic]` in `brain.toml` for zero-word-overlap paraphrase recall, strictly downstream of truth, scope, and tombstone checks.
- **Real trust boundaries and temporal truth.** Supports physically isolated `personal` and `work` vaults (fail-closed when unbound), non-destructive temporary overrides that restore their base on expiry, N-way dispute detection, and replay-proof tombstones.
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

## Supported Harnesses

- **Read-only MCP `connect`:** Codex, Antigravity, T3 Code, Cursor, Claude Code, Gemini CLI, Hermes, Grok Build.
- **Local session archive adapters:** Claude Code, Codex, Antigravity (default + custom profile roots such as T3 Code), Hermes, Grok.

## Try the Fictional Example

Run the self-contained Acme Corp demo (zero external dependencies):

```sh
python3 examples/acme_quickstart.py
```

## Development & Tests

```sh
python3 -m pip install -e ".[test]"
pytest
python3 tools/hygiene_check.py
```

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
