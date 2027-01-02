# Session Archive Subtree Invariants (`src/brill_brain/sessions/`)

Load these rules whenever editing any module under `src/brill_brain/sessions/` (`adapters.py`, `db.py`, `matching.py`, `reconcile.py`, `guards.py`, `ingest.py`, `erasure.py`, `search.py`, or the compatibility facade `store.py`).

## Module DAG (Keep Strictly Acyclic)

- `adapters.py`: harness discovery, JSONL parsing, secret redaction.
- `db.py`: SQLite schema, connections (`DEFAULT_SQLITE_TIMEOUT`), reconciled tombstone persistence, shared row deletion & fallback titles.
- `matching.py`: pure key-spec, twin/sibling, title, HMAC canary, and workspace CWD matchers (no DB calls).
- `reconcile.py`: pure deterministic turn-tombstone reconciliation and legacy canonicalisation (depends only on `matching`).
- `guards.py`: ledger-to-session guard loading, mirroring, archive purging, feedback scrubbing, and turn-ref resolution (`db`, `matching`, `reconcile`).
- `ingest.py`, `erasure.py`, `search.py`: independent leaf pipelines (`db`, `matching`, `reconcile`, `guards`).
- `store.py`: thin public & legacy compatibility facade re-exporting symbols from the submodules above.

## Hard Invariants

1. **Workspace isolation fails closed.**
   - Always normalize configured `include_cwd_prefixes` and `exclude_cwd_prefixes` through `_load_session_guard_config(root)` and evaluate rows with `_session_row_workspace_allowed(...)`.
   - When any workspace prefix filter is configured, sessions with missing, empty, or malformed `cwd` / `workspace_uris` metadata MUST be rejected, never admitted.
   - Any sync or import purge of excluded workspaces must delete matching `session_feedback` rows, unlink `<vault>/potion_adapter.npy`, rebuild FTS5, and invalidate semantic caches.

2. **Erasure is physically verifiable and replay-safe.**
   - `forget_session` and `scrub_sessions_for_forget` must remove matching rows from `messages`, `messages_fts`, `sessions`, and `session_feedback`, then rebuild FTS5, `VACUUM`, and checkpoint WAL.
   - Never rely on `ON DELETE CASCADE` on `session_feedback`: `INSERT OR REPLACE INTO sessions` fires `DELETE` triggers in SQLite and would wipe user feedback on ordinary turn appends. Delete feedback explicitly on forget and purge only.
   - `session_fk = "__feedback__"` rows in `erased_phrase_tombstones` store keyed HMACs (including `exact:<hmac>` for short/symbol/emoji text) that gate `session_feedback` and adapter training without hiding unrelated chat turns.
   - When `pending_session_scrubs` is non-empty for a `target_session_id`, `sync_sessions` and `import_sessions_jsonl` defer purging that target session so retry `forget` can collect plaintext canaries and complete raw-byte verification; all read paths remain fail-closed while pending scrubs exist.

3. **Turn identity and multi-twin preservation.**
   - Preserve explicit numeric message IDs (including `0`) and exact same-timestamp twins (`~2`..`~n`) during dedupe, in-place edits, and archive restores.
   - Any change to `reconcile_turn_tombstones` or `_filter_incoming_messages_against_tombstones` must pass fresh vaults AND genuine `v0.3.6` (`50e7ef3`) Claude/Codex upgrade tests without deleting surviving twins or resurrecting edited forgotten turns.

4. **Zero-dependency core & symlink safety.**
   - Keep `sessions/` pure Python stdlib at import time.
   - Validate paths with `reject_vault_symlinks` before opening SQLite files or unlinking derived caches.
