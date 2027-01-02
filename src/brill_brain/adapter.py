"""Vault-local per-user residual query adapter for local `potion-base-8M` embeddings.

Design invariants:
- Pure Python stdlib at import time (`numpy`, `safetensors`, `tokenizers` are imported lazily
  only when training or inspecting an adapter).
- Frozen base model: `potion-base-8M` weights are never modified. Only a tiny vault-local
  `dim x dim` float32 query matrix (`potion_adapter.npy`, 262,272 bytes for dim=256) is fitted
  with InfoNCE + identity L2 regularisation (`l2 * (W - I)`).
- Vault-isolated, workspace-bounded, and race-safe on erasure:
  * Strictly respects configured `include_cwd_prefixes` / `exclude_cwd_prefixes` workspace
    boundaries (excluded sessions never enter feedback or training).
  * Serialises feedback inserts and adapter publication against concurrent `forget()` calls
    via `brain.sqlite3` + `sessions.sqlite3` `BEGIN IMMEDIATE` epoch verification, aborting
    cleanly if any erasure or workspace change occurred mid-run.
  * Physically deleted whenever `forget()` or excluded-workspace purge runs.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
import time
from pathlib import Path
from typing import Any

from brill_brain.config import load_config
from brill_brain.semantic import (
    SemanticPluginError,
    _load_hf_tokenizer,
    _resolve_local_model_dir,
    clear_semantic_cache,
)
from brill_brain.sessions.adapters import contains_secret
from brill_brain.sessions.store import (
    _connect_ro,
    _connect_rw,
    _ledger_session_guards,
    _load_session_guard_config,
    _merge_session_hmacs,
    _session_row_workspace_allowed,
    _sessions_table_cols,
    _text_hits_erased_phrase,
    reconcile_turn_tombstones,
)
from brill_brain.store import (
    StoreError,
    connect_ro as connect_ledger_ro,
    connect_rw as connect_ledger_rw,
    db_path as ledger_db_path,
    reject_vault_symlinks,
    utc_now,
)

ADAPTER_FILENAME = "potion_adapter.npy"
ADAPTER_WS_SIG_KEY = "potion_adapter_ws_sig"
MAX_FEEDBACK_QUERY_CHARS = 2000


def _workspace_policy_dict(root: Path) -> dict[str, Any]:
    """Canonical dict fingerprint of the vault's workspace boundary policy."""
    cfg = load_config(root)
    return {
        "scope": str(getattr(cfg, "scope", "shared") or "shared"),
        "include": list(cfg.sessions.include_cwd_prefixes or ()),
        "exclude": list(cfg.sessions.exclude_cwd_prefixes or ()),
    }


def _workspace_binding_json(policy: dict[str, Any], adapter_sha256: str) -> str:
    """Bind a vault's training-time workspace policy to the exact SHA-256 digest of `potion_adapter.npy`."""
    return json.dumps(
        {
            "adapter_sha256": str(adapter_sha256),
            "scope": str(policy.get("scope") or "shared"),
            "include": list(policy.get("include") or ()),
            "exclude": list(policy.get("exclude") or ()),
        },
        sort_keys=True,
    )


def _fresh_vault_erase_epoch(root: Path) -> tuple[Any, ...]:
    """Read `_vault_erase_epoch` via fresh on-disk file handles (detects late file/inode swaps)."""
    l_ro = connect_ledger_ro(root) if ledger_db_path(root).is_file() else None
    s_ro = _connect_ro(root)
    try:
        return _vault_erase_epoch(root, l_ro, s_ro)
    finally:
        if s_ro is not None:
            s_ro.close()
        if l_ro is not None:
            l_ro.close()


def adapter_path(instance_dir: str | Path) -> Path:
    return reject_vault_symlinks(instance_dir, ADAPTER_FILENAME)


def remove_vault_potion_adapter(instance_dir: str | Path) -> bool:
    """Safely delete `<vault>/potion_adapter.npy` (never following symlinks) and clear cache."""
    root = Path(instance_dir).expanduser().resolve()
    raw_path = root / ADAPTER_FILENAME
    removed = False
    if raw_path.is_symlink():
        raise StoreError(f"refusing symlinked vault adapter: {raw_path}")
    if raw_path.is_file():
        raw_path.unlink()
        removed = True
    clear_semantic_cache(f"sessions:{root}")
    return removed


def _brain_toml_bytes(root: Path) -> bytes:
    """Read raw `brain.toml` bytes (empty if absent) to detect mid-operation workspace config edits."""
    p = root / "brain.toml"
    try:
        if p.is_symlink() or not p.is_file():
            return b""
        return p.read_bytes()
    except OSError:
        return b""


def _vault_erase_epoch(
    root: Path,
    lcon: sqlite3.Connection | None,
    scon: sqlite3.Connection | None,
) -> tuple[Any, ...]:
    """Read an atomic cryptographic fingerprint of vault erasure, session content, and workspace state."""
    cfg = load_config(root)
    toml_raw = _brain_toml_bytes(root)
    ws_sig = (
        str(getattr(cfg, "scope", "shared") or "shared"),
        tuple(cfg.sessions.include_cwd_prefixes or ()),
        tuple(cfg.sessions.exclude_cwd_prefixes or ()),
        hashlib.sha256(toml_raw).hexdigest(),
    )
    h_ledger = hashlib.sha256()
    if lcon is not None:
        max_seq = int(lcon.execute("SELECT COALESCE(MAX(seq), 0) FROM write_log").fetchone()[0])
        h_ledger.update(f"seq:{max_seq}\n".encode("utf-8"))
        for r in lcon.execute(
            "SELECT target_type, target_id, space FROM redactions ORDER BY id ASC"
        ).fetchall():
            h_ledger.update(f"red:{r[0]}|{r[1]}|{r[2]}\n".encode("utf-8"))
        for r in lcon.execute(
            "SELECT target_type, target_id, content_sha256 FROM content_tombstones ORDER BY id ASC"
        ).fetchall():
            h_ledger.update(f"ct:{r[0]}|{r[1]}|{r[2]}\n".encode("utf-8"))
        try:
            cols_ep = {str(c[1]) for c in lcon.execute("PRAGMA table_info(erased_phrase_tombstones)").fetchall()}
            if "session_fk" in cols_ep:
                ep_rows = lcon.execute(
                    "SELECT session_fk, token_count, phrase_hmac FROM erased_phrase_tombstones "
                    "ORDER BY session_fk, token_count, phrase_hmac"
                ).fetchall()
            else:
                ep_rows = [
                    ("", r[0], r[1])
                    for r in lcon.execute(
                        "SELECT token_count, phrase_hmac FROM erased_phrase_tombstones ORDER BY token_count, phrase_hmac"
                    ).fetchall()
                ]
            for r in ep_rows:
                h_ledger.update(f"ep:{r[0]}|{r[1]}|{r[2]}\n".encode("utf-8"))
        except sqlite3.OperationalError:
            pass
        try:
            row = lcon.execute(
                "SELECT value FROM maintenance_state WHERE key = 'pending_session_scrubs'"
            ).fetchone()
            h_ledger.update(f"pend:{str(row[0]) if row is not None else ''}\n".encode("utf-8"))
        except sqlite3.OperationalError:
            pass

    h_sess = hashlib.sha256()
    sp = root / "sessions.sqlite3"
    try:
        st = sp.stat()
        h_sess.update(f"stat:{st.st_dev}:{st.st_ino}:{st.st_size}:{st.st_mtime_ns}\n".encode("utf-8"))
    except OSError:
        h_sess.update(b"stat:missing\n")
    if scon is not None:
        scols = _sessions_table_cols(scon)
        c_expr = "cwds_json" if "cwds_json" in scols else "'[]'"
        a_expr = "adapter_version" if "adapter_version" in scols else "1"
        w_expr = "workspace_version" if "workspace_version" in scols else "0"
        for r in scon.execute(
            f"SELECT id, title, cwd, {c_expr}, updated_at, {a_expr}, {w_expr} FROM sessions ORDER BY id ASC"
        ).fetchall():
            h_sess.update(
                f"s:{r[0]}|{r[1]}|{r[2]}|{r[3]}|{r[4]}|{r[5]}|{r[6]}\n".encode("utf-8", errors="surrogatepass")
            )
        for r in scon.execute(
            "SELECT id, session_fk, seq, msg_key, role, content, timestamp FROM messages ORDER BY id ASC"
        ).fetchall():
            h_sess.update(
                f"m:{r[0]}|{r[1]}|{r[2]}|{r[3]}|{r[4]}|{r[6]}|{r[5]}\n".encode("utf-8", errors="surrogatepass")
            )
        for r in scon.execute("SELECT id FROM forgotten_sessions ORDER BY id ASC").fetchall():
            h_sess.update(f"f:{r[0]}\n".encode("utf-8"))
        has_fb = scon.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='session_feedback'"
        ).fetchone()
        if has_fb is not None:
            for r in scon.execute(
                "SELECT id, session_fk, query_text FROM session_feedback ORDER BY id ASC"
            ).fetchall():
                h_sess.update(f"fb:{r[0]}|{r[1]}|{r[2]}\n".encode("utf-8", errors="surrogatepass"))
    return (ws_sig, h_ledger.hexdigest(), h_sess.hexdigest())


def _live_session_texts_from_con(
    root: Path,
    scon: sqlite3.Connection,
    *,
    fgt_sessions: set[str],
    turn_tombs_by_sid: dict[str, list[Any]],
    hmac_key: bytes | None,
    hmacs_global: dict[int, set[str]],
    hmacs_by_session: dict[str, dict[int, set[str]]],
) -> dict[str, str]:
    """Load strictly live, workspace-allowed, non-suppressed session text using an open connection."""
    _is_shared, include_prefixes, exclude_prefixes = _load_session_guard_config(root)

    scols = _sessions_table_cols(scon)
    has_wver = "workspace_version" in scols
    has_aver = "adapter_version" in scols
    has_cwds = "cwds_json" in scols
    w_expr = "workspace_version" if has_wver else "0 AS workspace_version"
    a_expr = "adapter_version" if has_aver else "1 AS adapter_version"
    c_expr = "cwds_json" if has_cwds else "'[]' AS cwds_json"

    sess_rows = scon.execute(
        f"SELECT id, harness, cwd, {c_expr}, {a_expr}, {w_expr}, source_path FROM sessions"
    ).fetchall()
    fgt_local = {str(r[0]) for r in scon.execute("SELECT id FROM forgotten_sessions").fetchall()}
    suppressed_sids = fgt_sessions | fgt_local
    allowed_rows: dict[str, sqlite3.Row] = {}
    for sr in sess_rows:
        sid = str(sr["id"])
        if sid in suppressed_sids:
            continue
        if not _session_row_workspace_allowed(
            sr,
            include_prefixes=include_prefixes,
            exclude_prefixes=exclude_prefixes,
            has_wver_col=has_wver,
            has_aver_col=has_aver,
            has_cwds_col=has_cwds,
        ):
            continue
        allowed_rows[sid] = sr

    if not allowed_rows:
        return {}

    msgs_by_sid: dict[str, list[sqlite3.Row]] = {}
    for mr in scon.execute(
        "SELECT session_fk, seq, msg_key, role, content, timestamp FROM messages ORDER BY session_fk ASC, seq ASC"
    ).fetchall():
        sid_m = str(mr["session_fk"])
        if sid_m in allowed_rows:
            msgs_by_sid.setdefault(sid_m, []).append(mr)

    live: dict[str, str] = {}
    for sid, sr in allowed_rows.items():
        mrows = msgs_by_sid.get(sid)
        if not mrows:
            continue
        tombs = turn_tombs_by_sid.get(sid) or []
        sup_idx: set[int] = set()
        if tombs:
            tups = [(str(r["msg_key"] or ""), str(r["role"] or ""), str(r["content"] or "")) for r in mrows]
            tss = [float(r["timestamp"] or 0.0) for r in mrows]
            sup_idx, _upd, _by_tk, _sat = reconcile_turn_tombstones(
                tups,
                tombs,
                hmac_key,
                legacy_archive=(int(sr["adapter_version"] or 1) < 7),
                explicit_timestamps=tss,
            )
        sess_hm = _merge_session_hmacs(sid, hmacs_global, hmacs_by_session)
        parts: list[str] = []
        for idx, r in enumerate(mrows):
            if idx in sup_idx:
                continue
            txt = str(r["content"] or "").strip()
            if not txt or _text_hits_erased_phrase(txt, hmac_key, sess_hm):
                continue
            parts.append(txt)
        if parts:
            live[sid] = "\n".join(parts)
    return live


def record_session_feedback(
    instance_dir: str | Path,
    query: str,
    session_id: str,
) -> dict[str, Any]:
    """Record one live `(query, session_id)` feedback pair atomically under ledger + session write locks."""
    root = Path(instance_dir).expanduser().resolve()
    clean_q = " ".join(str(query or "").split()).strip()
    clean_sid = str(session_id or "").strip()
    if not clean_q:
        raise ValueError("feedback query must not be empty")
    if len(clean_q) > MAX_FEEDBACK_QUERY_CHARS:
        raise ValueError(f"feedback query exceeds {MAX_FEEDBACK_QUERY_CHARS} characters")
    if contains_secret(clean_q):
        raise ValueError("ERR_SECRET_REJECTED: feedback query contains secret-like material")
    if not clean_sid:
        raise ValueError("feedback session_id must not be empty")

    # Canonical lock order (brain.sqlite3 -> sessions.sqlite3) prevents concurrent forget() races and deadlocks.
    lcon = connect_ledger_rw(root) if ledger_db_path(root).is_file() else None
    scon = _connect_rw(root)
    try:
        if lcon is not None:
            lcon.execute("BEGIN IMMEDIATE")
        scon.execute("BEGIN IMMEDIATE")
        fgt_sessions, turn_tombs_by_sid, hmac_key, hmacs_global, hmacs_by_session, pending_scrubs = (
            _ledger_session_guards(root, sessions_con=scon)
        )
        if pending_scrubs:
            raise StoreError("cannot record session feedback while pending session erasure scrubs remain")
        if clean_sid in fgt_sessions:
            raise ValueError(f"session {clean_sid!r} is forgotten")
        sess_hm = _merge_session_hmacs(clean_sid, hmacs_global, hmacs_by_session)
        fb_hm = _merge_session_hmacs("__feedback__", hmacs_global, hmacs_by_session)
        if _text_hits_erased_phrase(clean_q, hmac_key, sess_hm) or _text_hits_erased_phrase(clean_q, hmac_key, fb_hm):
            raise ValueError("feedback query matches an erased phrase tombstone")

        toml_before = _brain_toml_bytes(root)
        live_sessions = _live_session_texts_from_con(
            root,
            scon,
            fgt_sessions=fgt_sessions,
            turn_tombs_by_sid=turn_tombs_by_sid,
            hmac_key=hmac_key,
            hmacs_global=hmacs_global,
            hmacs_by_session=hmacs_by_session,
        )
        if clean_sid not in live_sessions:
            raise ValueError(f"live session {clean_sid!r} not found in archive or excluded by workspace rules")

        now = utc_now()
        existing = scon.execute(
            "SELECT id FROM session_feedback WHERE query_text = ? AND session_fk = ? LIMIT 1",
            (clean_q, clean_sid),
        ).fetchone()
        if _brain_toml_bytes(root) != toml_before:
            scon.rollback()
            raise StoreError("vault workspace configuration changed while recording feedback; retry")
        if existing is not None:
            total = int(scon.execute("SELECT count(*) FROM session_feedback").fetchone()[0])
            scon.rollback()
            return {
                "recorded": False,
                "duplicate": True,
                "id": int(existing[0]),
                "session_id": clean_sid,
                "total_pairs": total,
            }
        cur = scon.execute(
            "INSERT INTO session_feedback(query_text, session_fk, created_at) VALUES (?, ?, ?)",
            (clean_q, clean_sid, now),
        )
        inserted_id = int(cur.lastrowid)
        if _brain_toml_bytes(root) != toml_before:
            scon.rollback()
            raise StoreError("vault workspace configuration changed while recording feedback; retry")
        scon.commit()
        if _brain_toml_bytes(root) != toml_before:
            # Concurrent brain.toml edit raced with commit: immediately roll back the inserted row.
            scon.execute("BEGIN IMMEDIATE")
            scon.execute("DELETE FROM session_feedback WHERE id = ?", (inserted_id,))
            scon.commit()
            raise StoreError("vault workspace configuration changed during feedback commit; retry")
        total = int(scon.execute("SELECT count(*) FROM session_feedback").fetchone()[0])
        return {
            "recorded": True,
            "duplicate": False,
            "id": inserted_id,
            "session_id": clean_sid,
            "total_pairs": total,
        }
    finally:
        try:
            if scon.in_transaction:
                scon.rollback()
        except Exception:
            pass
        scon.close()
        if lcon is not None:
            try:
                if lcon.in_transaction:
                    lcon.rollback()
            except Exception:
                pass
            lcon.close()


def _load_pairs_file(pairs_file: str | Path) -> list[tuple[str, str]]:
    path = Path(pairs_file).expanduser().resolve()
    if not path.is_file():
        raise FileNotFoundError(f"pairs file not found: {path}")
    pairs: list[tuple[str, str]] = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        raw = line.strip()
        if not raw:
            continue
        try:
            obj = json.loads(raw)
        except ValueError as exc:
            raise ValueError(f"invalid JSON at {path}:{lineno}: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"expected JSON object at {path}:{lineno}")
        q = " ".join(str(obj.get("query") or "").split()).strip()
        sid = str(obj.get("session_id") or "").strip()
        if q and sid:
            pairs.append((q, sid))
    return pairs


def train_vault_potion_adapter(
    instance_dir: str | Path,
    *,
    model_spec: str | None = None,
    pairs: list[tuple[str, str]] | None = None,
    pairs_file: str | Path | None = None,
    l2: float = 0.05,
    epochs: int = 25,
    lr: float = 0.02,
    temperature: float = 0.10,
    seed: int = 2027,
) -> dict[str, Any]:
    """Train `<vault>/potion_adapter.npy` (`W = I + delta_W`) from live, workspace-allowed pairs with atomic erasure-epoch validation."""
    try:
        import numpy as np
        from safetensors import safe_open
    except ImportError as exc:
        raise SemanticPluginError(
            "per-user potion adaptation requires optional [potion] extras (numpy, safetensors, tokenizers). "
            "Install into the same environment running brill-brain, for example: "
            "uv tool install --reinstall 'brill-brain[potion] @ git+https://github.com/joelbrilliant/brill-brain.git@v1.1.0' "
            "or python3 -m pip install '.[potion]' from a local checkout"
        ) from exc

    if l2 < 0.0 or epochs < 1 or lr <= 0.0 or temperature <= 0.0:
        raise ValueError("l2 must be >= 0 and epochs, lr, temperature must be positive")

    root = Path(instance_dir).expanduser().resolve()
    out_path = reject_vault_symlinks(root, ADAPTER_FILENAME)

    cfg = load_config(root)
    eff_model = str(model_spec or cfg.semantic.embedder_model or "minishlab/potion-base-8M").strip()
    model_dir = _resolve_local_model_dir(eff_model)

    external_pairs: list[tuple[str, str]] = []
    if pairs_file is not None:
        external_pairs.extend(_load_pairs_file(pairs_file))
    if pairs:
        external_pairs.extend(pairs)

    # Phase 1: Snapshot live non-erased, workspace-allowed sessions + feedback + erasure epoch under locks.
    lcon = connect_ledger_rw(root) if ledger_db_path(root).is_file() else None
    scon = _connect_ro(root)
    if scon is None:
        if lcon is not None:
            lcon.close()
        raise ValueError("need at least 2 live archived sessions to adapt (found 0)")
    try:
        if lcon is not None:
            lcon.execute("BEGIN IMMEDIATE")
        scon.execute("BEGIN")
        fgt_sessions, turn_tombs_by_sid, hmac_key, hmacs_global, hmacs_by_session, pending_scrubs = (
            _ledger_session_guards(root, sessions_con=scon)
        )
        if pending_scrubs:
            raise StoreError("cannot train potion adapter while pending session erasure scrubs remain")
        epoch_before = _vault_erase_epoch(root, lcon, scon)
        toml_before_train = _brain_toml_bytes(root)
        ws_policy_snapshot = _workspace_policy_dict(root)
        live_sessions = _live_session_texts_from_con(
            root,
            scon,
            fgt_sessions=fgt_sessions,
            turn_tombs_by_sid=turn_tombs_by_sid,
            hmac_key=hmac_key,
            hmacs_global=hmacs_global,
            hmacs_by_session=hmacs_by_session,
        )
        raw_pairs: list[tuple[str, str]] = []
        has_tbl = scon.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='session_feedback'"
        ).fetchone()
        if has_tbl is not None:
            for row in scon.execute("SELECT query_text, session_fk FROM session_feedback ORDER BY id ASC").fetchall():
                raw_pairs.append((str(row[0] or ""), str(row[1] or "")))
    finally:
        scon.close()
        if lcon is not None:
            try:
                if lcon.in_transaction:
                    lcon.rollback()
            except Exception:
                pass
            lcon.close()

    if len(live_sessions) < 2:
        raise ValueError(f"need at least 2 live archived sessions to adapt (found {len(live_sessions)})")

    raw_pairs.extend(external_pairs)
    seen_pairs: set[tuple[str, str]] = set()
    clean_pairs: list[tuple[str, str]] = []
    skipped_pairs = 0
    fb_global_hm = _merge_session_hmacs("__feedback__", hmacs_global, hmacs_by_session)
    for q_raw, sid_raw in raw_pairs:
        q = " ".join(str(q_raw or "").split()).strip()
        sid = str(sid_raw or "").strip()
        if not q or len(q) > MAX_FEEDBACK_QUERY_CHARS or contains_secret(q) or sid not in live_sessions:
            skipped_pairs += 1
            continue
        sess_hm = _merge_session_hmacs(sid, hmacs_global, hmacs_by_session)
        if _text_hits_erased_phrase(q, hmac_key, sess_hm) or _text_hits_erased_phrase(q, hmac_key, fb_global_hm):
            skipped_pairs += 1
            continue
        pair_key = (q, sid)
        if pair_key in seen_pairs:
            continue
        seen_pairs.add(pair_key)
        clean_pairs.append(pair_key)

    if len(clean_pairs) < 2:
        raise ValueError(
            f"need at least 2 valid live feedback pairs to adapt (found {len(clean_pairs)}; record pairs with `brill-brain sessions feedback` or pass --pairs-file)"
        )

    # Phase 2: Pure-NumPy CPU training outside locks (~15-60 ms).
    tok = _load_hf_tokenizer(model_dir / "tokenizer.json")
    with safe_open(str(model_dir / "model.safetensors"), framework="numpy") as fh:
        emb = fh.get_tensor("embeddings").astype(np.float32, copy=False)
    dim = int(emb.shape[1])

    def _encode_norm_batch(texts: list[str]) -> tuple[Any, list[bool]]:
        mat = np.zeros((len(texts), dim), dtype=np.float32)
        counts = np.ones((len(texts), 1), dtype=np.float32)
        non_empty: list[bool] = []
        add_reduce = np.add.reduce
        for idx, enc in enumerate(tok.encode_batch(texts, add_special_tokens=False)):
            ids = enc.ids
            if ids:
                add_reduce(emb[ids], axis=0, out=mat[idx])
                counts[idx, 0] = len(ids)
                non_empty.append(True)
            else:
                non_empty.append(False)
        mat /= counts
        norms = np.linalg.norm(mat, axis=1, keepdims=True)
        valid = norms > 1e-12
        np.divide(mat, norms, out=mat, where=valid)
        if not bool(valid.all()):
            mat[~valid[:, 0]] = 0.0
        return mat, non_empty

    all_sids = sorted(live_sessions.keys())
    sid_to_idx = {sid: i for i, sid in enumerate(all_sids)}
    doc_mat, _ = _encode_norm_batch([live_sessions[s] for s in all_sids])

    q_mat_all, q_non_empty = _encode_norm_batch([q for q, _ in clean_pairs])
    valid_q_indices = [i for i, ok in enumerate(q_non_empty) if ok]
    if len(valid_q_indices) < 2:
        raise ValueError("too few tokenisable feedback pairs to train adapter")
    q_mat = np.ascontiguousarray(q_mat_all[valid_q_indices])
    gold_arr = np.array([sid_to_idx[clean_pairs[i][1]] for i in valid_q_indices], dtype=np.int64)

    t0 = time.perf_counter()
    rng = np.random.default_rng(int(seed))
    W = np.eye(dim, dtype=np.float32)
    identity = np.eye(dim, dtype=np.float32)
    m = np.zeros_like(W)
    v = np.zeros_like(W)
    step = 0
    n_train = len(valid_q_indices)
    order = np.arange(n_train)
    batch_size = min(16, max(1, n_train))
    inv_temp = np.float32(1.0 / float(temperature))
    l2_f = np.float32(float(l2))
    lr_f = np.float32(float(lr))

    for _ in range(int(epochs)):
        rng.shuffle(order)
        for start in range(0, n_train, batch_size):
            batch = order[start : start + batch_size]
            qb = q_mat[batch]
            gb = gold_arr[batch]
            qp = qb @ W
            logits = (qp @ doc_mat.T) * inv_temp
            logits -= np.max(logits, axis=1, keepdims=True)
            exps = np.exp(logits)
            probs = exps / np.sum(exps, axis=1, keepdims=True)
            probs[np.arange(len(batch)), gb] -= 1.0
            dqp = (probs @ doc_mat) * inv_temp
            grad = (qb.T @ dqp) / np.float32(max(1, len(batch))) + l2_f * (W - identity)
            step += 1
            m = np.float32(0.9) * m + np.float32(0.1) * grad
            v = np.float32(0.999) * v + np.float32(0.001) * (grad * grad)
            W -= lr_f * (m / np.float32(1.0 - 0.9**step)) / (np.sqrt(v / np.float32(1.0 - 0.999**step)) + np.float32(1e-8))

    if W.shape != (dim, dim) or not bool(np.isfinite(W).all()):
        raise SemanticPluginError("trained adapter produced non-finite weights")
    W = W.astype(np.float32)
    train_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    # Phase 3: Re-verify erasure epoch + pending scrubs + fresh on-disk archive identity + symlink check under
    # exclusive ledger + session locks BEFORE and AFTER publishing `potion_adapter.npy`.
    # Any concurrent forget, archive swap, or workspace exclusion aborts cleanly and invalidates stale weights.
    tmp_path: Path | None = None
    lcon_c = connect_ledger_rw(root) if ledger_db_path(root).is_file() else None
    scon_c = _connect_rw(root)
    try:
        if lcon_c is not None:
            lcon_c.execute("BEGIN IMMEDIATE")
        scon_c.execute("BEGIN IMMEDIATE")
        _f2, _t2, _hk2, _hg2, _hs2, pending_after = _ledger_session_guards(root, sessions_con=scon_c)
        if pending_after:
            raise StoreError("cannot publish potion adapter while pending session erasure scrubs remain")
        epoch_after = _vault_erase_epoch(root, lcon_c, scon_c)
        if epoch_after != epoch_before:
            remove_vault_potion_adapter(root)
            raise StoreError(
                "vault erasure, session, or workspace state changed during adapter training; retry adapt"
            )
        reject_vault_symlinks(root, ADAPTER_FILENAME)
        fd, tmp_name = tempfile.mkstemp(prefix=".potion-adapter-", suffix=".npy", dir=str(root))
        os.close(fd)
        tmp_path = Path(tmp_name)
        with tmp_path.open("wb") as fh:
            np.save(fh, W, allow_pickle=False)
        os.chmod(tmp_path, 0o600)
        adapter_sha256 = hashlib.sha256(tmp_path.read_bytes()).hexdigest()
        epoch_pub = _fresh_vault_erase_epoch(root)
        if epoch_pub != epoch_before or _brain_toml_bytes(root) != toml_before_train:
            remove_vault_potion_adapter(root)
            raise StoreError(
                "vault erasure, session, or workspace state changed during adapter training; retry adapt"
            )
        reject_vault_symlinks(root, ADAPTER_FILENAME)
        os.replace(tmp_path, out_path)
        epoch_post = _fresh_vault_erase_epoch(root)
        if epoch_post != epoch_before or _brain_toml_bytes(root) != toml_before_train:
            try:
                if not out_path.is_symlink() and out_path.is_file():
                    out_path.unlink()
            except OSError:
                pass
            clear_semantic_cache(f"sessions:{root}")
            raise StoreError(
                "vault erasure, session, or workspace state changed during adapter publish; retry adapt"
            )
        ws_sig_json = _workspace_binding_json(ws_policy_snapshot, adapter_sha256)
        scon_c.execute(
            "INSERT OR REPLACE INTO maintenance_state (key, value, updated_at) VALUES (?, ?, ?)",
            (ADAPTER_WS_SIG_KEY, ws_sig_json, utc_now()),
        )
        scon_c.commit()
        if _brain_toml_bytes(root) != toml_before_train:
            remove_vault_potion_adapter(root)
            raise StoreError(
                "vault workspace configuration changed during adapter metadata commit; retry adapt"
            )
        adapter_bytes = out_path.stat().st_size
    finally:
        try:
            if scon_c.in_transaction:
                scon_c.rollback()
        except Exception:
            pass
        scon_c.close()
        if lcon_c is not None:
            try:
                if lcon_c.in_transaction:
                    lcon_c.rollback()
            except Exception:
                pass
            lcon_c.close()
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass

    clear_semantic_cache(f"sessions:{root}")
    return {
        "adapted": True,
        "adapter_path": str(out_path),
        "adapter_bytes": adapter_bytes,
        "dim": dim,
        "sessions_indexed": len(all_sids),
        "pairs_used": n_train,
        "pairs_skipped": skipped_pairs,
        "l2": float(l2),
        "epochs": int(epochs),
        "train_ms": train_ms,
        "delta_frobenius": round(float(np.linalg.norm(W - identity)), 4),
    }
