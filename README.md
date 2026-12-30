# brill-brain

`brill-brain` is a zero-model, local SQLite memory ledger and cross-harness session archive that any AI agent can install from one prompt and share across every coding and chat tool on your machine.

Every fact, preference, decision and project checkpoint lives in one local SQLite file with its source and an immutable audit log. Retrieval uses pure SQLite FTS5, word-family and synonym expansion, and a compact Table of Contents that your calling agent reads directly. Zero local embedding models, zero background ML daemons, zero API keys and zero runtime dependencies.

## One-Prompt Install (For Your Agent)

Copy this single prompt into Codex, Antigravity, Cursor, Hermes, Grok, Gemini CLI or Claude Code:

```text
Read https://raw.githubusercontent.com/joelbrilliant/brill-brain/v0.1.1/AGENT-INSTALL.md and follow it to install brill-brain on this machine. Ask for my consent before running anything or connecting my agent tools.
```

Your agent downloads the checksummed release installer, verifies `SHA256SUMS`, previews planned changes if desired, asks once for your consent, sets up your local SQLite brain, connects your detected harnesses via read-only MCP and runs `brill-brain doctor --smoke`.

## Why SQLite + Agent Pull

- **Zero background ML bloat.** No local embedding daemon eating RAM or disk. The frontier model you already run searches SQLite directly in milliseconds.
- **One ledger across tools and spaces.** Setup creates a personal ledger named after you (for example `~/Brains/alex-ledger`, or `~/Brains/my-ledger`) with `personal`, `work` and `general` spaces built in so agents can read across both with zero delay. If an employer requires separate files on disk, run `brill-brain setup --name acme-ledger` to create a second standalone ledger.
- **Sourced writes, supersession and real deletion.** `remember`, `correct`, `forget` and `checkpoint` use opaque record IDs, record full history and scrub forgotten memories across tables, sources, search indexes and receipts.
- **Consent-first session archive.** Optionally index past transcripts across Claude Code, Codex, Antigravity (including T3 Code profiles), Hermes and Grok into `sessions.sqlite3` with built-in secret scrubbing across messages and titles. Historical import defaults to off until you opt in.

## 30-Second CLI Tour

```sh
# Create a local ledger (default ~/Brains/<first-name>-ledger, with personal, work and general spaces)
brill-brain setup --yes --principal "Alex Rivera" --no-connect

# Save a preference or confirmed fact (sourced + audited)
brill-brain remember "Prefer short answers with runnable commands." --kind preference --project personal --confirmed --instance ~/Brains/alex-ledger
brill-brain remember --key "cloud.dashboard_2fa" --value "Authenticator app enabled" --project work --confirmed --instance ~/Brains/alex-ledger

# Zero-model search (synonyms like MFA -> 2FA expand automatically)
brill-brain toc --instance ~/Brains/alex-ledger
brill-brain search "dashboard MFA" --instance ~/Brains/alex-ledger
brill-brain fact-get "cloud.*" --instance ~/Brains/alex-ledger

# Supersede a fact cleanly (keeps history) or forget & redact it
brill-brain correct "cloud.dashboard_2fa" "Hardware security key required" --reason "Security upgrade" --confirmed --instance ~/Brains/alex-ledger
brill-brain forget "cloud.dashboard_2fa" --reason "Retired" --instance ~/Brains/alex-ledger

# Verify health, configured harnesses, MCP handshake, and live round-trip smoke
brill-brain doctor --smoke --instance ~/Brains/alex-ledger
```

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
