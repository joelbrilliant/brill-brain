# Security Policy

## Architecture & Guarantees

- **Local-only by default.** `brill-brain` stores data solely in local SQLite databases (`0600` permissions) on your machine. Core `brill-brain` makes zero network calls, runs zero background ML daemons, and requires zero API keys.
- **Consent-first installation.** Release installers verify embedded wheel SHA-256 checksums against `SHA256SUMS` before unpacking, preview planned file changes without `--yes`, and never fetch packages by name from PyPI during offline install.
- **Read-only MCP server.** `brill-brain serve` exposes read-only tools only; mutations happen explicitly via audited CLI commands (`write_log`) or version-checked Markdown diffs (`edit-apply`).
- **Secret scrubbing & physical erasure.** Session adapters scrub messages matching common secret/token patterns before indexing. `brill-brain forget` writes replay-blocking tombstones, rebuilds FTS5 shadow tables, and runs `VACUUM` + WAL checkpoint.

## Reporting a Vulnerability

If you discover a security or privacy defect (such as scope isolation bypass, tombstone resurrection, or installer integrity issue), please open a private security advisory on GitHub (`Security` -> `Report a vulnerability` on `joelbrilliant/brill-brain`) rather than a public issue, and include a minimal reproduction using synthetic data.
