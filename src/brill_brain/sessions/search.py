"""Session FTS5 + dense RRF search, explicit recall fallback, and read-only SQL queries."""
from __future__ import annotations
import hashlib
import hmac
import math
import re
import sqlite3
import sys
import zlib
from pathlib import Path
from typing import Callable
from urllib.parse import quote
from brill_brain import (
    truth,
    wording,
)
from brill_brain.config import load_config
from brill_brain.sessions.adapters import (
    _normalize_epoch_seconds,
    safe_title_line,
    single_line,
)
from brill_brain.store import (
    _GENERIC_SLOT_LEAVES,
    SESSIONS_FILENAME,
    StoreError,
    compute_content_hmac,
    connect_ro as connect_ledger_ro,
    read_vault_hmac_key,
    reject_vault_symlinks,
)
from brill_brain.sessions.db import (
    _connect_ro,
    _format_session_date,
    _sessions_table_cols,
)
from brill_brain.sessions.matching import (
    _load_session_guard_config,
    _merge_session_hmacs,
    _session_row_workspace_allowed,
    _split_tomb_hashes,
    _text_hits_erased_phrase,
    _title_is_tombstoned_in_session,
)
from brill_brain.sessions.reconcile import (
    _canonicalize_session_rows_for_reconcile,
    reconcile_turn_tombstones,
)
from brill_brain.sessions.guards import (
    _ledger_session_guards,
    _unpurged_forgotten_sessions,
)


def _match_terms_in(text: str, terms: tuple[str, ...]) -> bool:
    folded = f" {wording.phrase(text)} "
    return any(f" {p} " in folded for t in terms if (p := wording.phrase(t)))


_SESSION_DENSE_MAX_TURNS = 50000


_SESSION_RRF_K = 60.0


def _resolve_session_semantic_hook(instance_dir: str | Path, semantic_hook, *, cfg=None):
    """Return an embedder-capable semantic hook if explicitly passed or enabled in brain.toml (zero ML when disabled)."""
    if semantic_hook is not None:
        return semantic_hook if (hasattr(semantic_hook, "has_embedder") and semantic_hook.has_embedder()) else None
    loaded_cfg = cfg if cfg is not None else load_config(instance_dir)
    if not loaded_cfg.semantic.enabled or loaded_cfg.semantic.embedder == "none":
        return None
    from brill_brain.semantic import load_semantic_hook

    hook = load_semantic_hook(loaded_cfg.semantic, load_embedder=True, load_verifier=False)
    return hook if (hook is not None and hook.has_embedder()) else None


def _make_dense_excerpt(text: str, max_chars: int = 240) -> str:
    clean = " ".join(str(text or "").split())
    if len(clean) <= max_chars:
        return clean
    return clean[: max(1, max_chars - 3)].rstrip() + "..."


def _resolve_dense_max_turns() -> int:
    """Respect monkeypatches on either `brill_brain.sessions.search` or `brill_brain.sessions.store`."""
    cur = _SESSION_DENSE_MAX_TURNS
    if cur != 50000:
        return int(cur)
    smod = sys.modules.get("brill_brain.sessions.store")
    if smod is not None:
        sval = getattr(smod, "_SESSION_DENSE_MAX_TURNS", cur)
        if sval != 50000:
            return int(sval)
    return int(cur)


def _compile_search_group_specs(
    groups: list[tuple[tuple[str, ...], tuple[str, ...]]],
) -> tuple[
    list[tuple[frozenset[str], tuple[re.Pattern[str], ...], frozenset[str], tuple[re.Pattern[str], ...]]],
    re.Pattern[str] | None,
]:
    """Compile single-pass C regexes with exact Unicode wording.phrase() equivalence ([^\\W_]+ tokens)."""
    all_single_terms: set[str] = set()
    group_match_specs: list[tuple[frozenset[str], tuple[re.Pattern[str], ...], frozenset[str], tuple[re.Pattern[str], ...]]] = []
    for lit, syns in groups:
        lit_singles: set[str] = set()
        lit_multi: list[re.Pattern[str]] = []
        for t in lit:
            p = wording.phrase(t)
            if not p:
                continue
            if " " in p:
                lit_multi.append(re.compile(r"(?<![^\W_])" + r"[\W_]+".join(re.escape(w) for w in p.split()) + r"(?![^\W_])"))
            else:
                lit_singles.add(p)
                all_single_terms.add(p)
        syn_singles: set[str] = set()
        syn_multi: list[re.Pattern[str]] = []
        for t in syns:
            p = wording.phrase(t)
            if not p:
                continue
            if " " in p:
                syn_multi.append(re.compile(r"(?<![^\W_])" + r"[\W_]+".join(re.escape(w) for w in p.split()) + r"(?![^\W_])"))
            else:
                syn_singles.add(p)
                all_single_terms.add(p)
        group_match_specs.append((frozenset(lit_singles), tuple(lit_multi), frozenset(syn_singles), tuple(syn_multi)))
    single_terms_rx: re.Pattern[str] | None = (
        re.compile(r"(?<![^\W_])(?:" + "|".join(re.escape(w) for w in sorted(all_single_terms, key=len, reverse=True)) + r")(?![^\W_])")
        if all_single_terms
        else None
    )
    return group_match_specs, single_terms_rx


def _run_fts_session_passes(
    tuple_cur: sqlite3.Cursor,
    *,
    groups: list[tuple[tuple[str, ...], tuple[str, ...]]],
    group_match_specs: list[tuple[frozenset[str], tuple[re.Pattern[str], ...], frozenset[str], tuple[re.Pattern[str], ...]]],
    single_terms_rx: re.Pattern[str] | None,
    sess_meta: dict[str, tuple[str, str, float, float]],
    limit: int,
    max_timestamp: float | None,
    has_guards: bool,
    need_title_guard: bool,
    hmac_key: bytes | None,
    get_sess_hm: Callable[[str], dict[int, set[str]]],
    session_recon: Callable[[str], tuple[set[int], list[tuple[str, str, str]], set[int]]],
    safe_search_title: Callable[..., str],
) -> dict[str, dict]:
    """Run tiered FTS5 passes over `messages_fts`, grouping top candidate turns by session."""
    grouped: dict[str, dict] = {}
    if not groups:
        return grouped

    def _expr(req_all: bool, *, literal_only: bool = False) -> str:
        clauses = []
        for lit, syns in groups:
            # M6: preserve full bounded forms & synonyms (do not slice away camel_split, deck, preserve, or organise!)
            pool = lit if literal_only else (*lit, *syns)
            terms = [f'"{t.replace(chr(34), "")}"' for t in pool if t]
            if terms:
                clauses.append("(" + " OR ".join(terms) + ")" if len(terms) > 1 else terms[0])
        return (" AND " if req_all else " OR ").join(clauses)

    wording_fold = wording.fold
    n_groups = len(groups)
    passes: list[tuple[bool, bool]] = [(True, True), (True, False)]
    if n_groups > 1:
        passes.append((False, False))
    # Fixed internal FTS5 candidate pool + deterministic recency tie-breaker for strict prefix invariance across limits.
    fetch_cap = 2000 if limit <= 200 else limit * 10
    seen_exprs: set[str] = set()
    _unset = object()
    # Cache guard + group-match outcomes per (sid, seq) across passes while still applying improved later-pass BM25!
    fts_pair_cache: dict[tuple[str, int], tuple[int, int, float, str] | None] = {}
    for req_all, lit_only in passes:
        expr = _expr(req_all, literal_only=lit_only)
        if not expr or expr in seen_exprs:
            continue
        seen_exprs.add(expr)
        try:
            rows = tuple_cur.execute(
                """
                SELECT mf.rowid, mf.session_fk, mf.seq, mf.role, mf.content,
                       bm25(messages_fts) AS rank,
                       msg.timestamp
                FROM messages_fts mf
                JOIN sessions s ON s.id = mf.session_fk
                LEFT JOIN messages msg ON msg.session_fk = mf.session_fk AND msg.seq = mf.seq
                WHERE messages_fts MATCH ?
                ORDER BY rank ASC, s.updated_at DESC, mf.session_fk ASC, mf.seq ASC LIMIT ?
                """,
                (expr, fetch_cap),
            ).fetchall()
        except sqlite3.OperationalError:
            rows = []
        for fts_rowid, sid_raw, seq_raw, role_raw, content_raw, rank_raw, msg_ts_raw in rows:
            sid = str(sid_raw)
            smeta = sess_meta.get(sid)
            if smeta is None:
                continue
            seq_num = int(seq_raw)
            pair_key = (sid, seq_num)
            cached_pair = fts_pair_cache.get(pair_key, _unset)
            if cached_pair is None:
                continue
            raw_c = str(content_raw or "")
            harness_s = smeta[0]
            if cached_pair is _unset:
                if has_guards:
                    sup_seqs, _s_tups, _s_sup_idx = session_recon(sid)
                    if seq_num in sup_seqs:
                        fts_pair_cache[pair_key] = None
                        continue
                    sess_hm = get_sess_hm(sid)
                    if sess_hm and _text_hits_erased_phrase(raw_c, hmac_key, sess_hm):
                        fts_pair_cache[pair_key] = None
                        continue
                raw_title_s, sess_ts, max_m_ts = smeta[1], smeta[2], smeta[3]
                msg_ts = float(msg_ts_raw or 0.0)
                eff_ts = msg_ts if msg_ts > 0.0 else sess_ts
                if max_timestamp is not None and eff_ts > 0.0 and eff_ts > max_timestamp:
                    fts_pair_cache[pair_key] = None
                    continue
                eff_title = (
                    safe_search_title(sid, harness_s, raw_title_s, raw_c, sess_updated_ts=max(sess_ts, max_m_ts))
                    if need_title_guard
                    else raw_title_s
                )
                folded_comb = wording_fold(f"{eff_title} {raw_c}")
                found_singles = set(single_terms_rx.findall(folded_comb)) if single_terms_rx is not None else set()
                lit_groups = 0
                syn_groups = 0
                for lit_s, lit_m, syn_s, syn_m in group_match_specs:
                    if (lit_s and not lit_s.isdisjoint(found_singles)) or (lit_m and any(rx.search(folded_comb) for rx in lit_m)):
                        lit_groups += 1
                    elif (syn_s and not syn_s.isdisjoint(found_singles)) or (syn_m and any(rx.search(folded_comb) for rx in syn_m)):
                        syn_groups += 1
                matched_groups = lit_groups + syn_groups
                fts_pair_cache[pair_key] = (matched_groups, lit_groups, eff_ts, eff_title)
            else:
                matched_groups, lit_groups, eff_ts, eff_title = cached_pair
            bm25_pos = max(0.0, -float(rank_raw))
            score_key = (
                1 if matched_groups >= n_groups else 0,
                matched_groups,
                lit_groups,
                bm25_pos,
                eff_ts,
            )
            entry = grouped.get(sid)
            if entry is None:
                entry = {
                    "id": f"{sid}#{seq_num}",
                    "session_id": sid,
                    "harness": harness_s,
                    "title": eff_title,
                    "date": "",
                    "excerpts": [],
                    "_score_key": score_key,
                    "_matched_groups": matched_groups,
                    "_lit_groups": lit_groups,
                    "_total_groups": n_groups,
                    "_updated_ts": eff_ts,
                    "_seen_seq": set(),
                }
                grouped[sid] = entry
            elif score_key > entry["_score_key"]:
                entry["_score_key"] = score_key
                entry["_matched_groups"] = max(entry["_matched_groups"], matched_groups)
                entry["_lit_groups"] = max(entry["_lit_groups"], lit_groups)
                entry["id"] = f"{sid}#{seq_num}"
                entry["_updated_ts"] = eff_ts
            if seq_num not in entry["_seen_seq"] and len(entry["excerpts"]) < 3:
                entry["_seen_seq"].add(seq_num)
                entry["excerpts"].append({
                    "n": seq_num,
                    "role": role_raw,
                    "text": "",
                    "_fts_rowid": int(fts_rowid),
                    "_fts_expr": expr,
                    "_raw_c": raw_c,
                    "_eff_ts": eff_ts,
                })
    return grouped


def _run_dense_session_pass(
    tuple_cur: sqlite3.Cursor,
    *,
    instance_dir: str | Path,
    clean_query: str,
    hook,
    fp_hasher,
    sess_meta: dict[str, tuple[str, str, float, float]],
    limit: int,
    min_dense_score: float | None,
    max_timestamp: float | None,
    has_guards: bool,
    need_title_guard: bool,
    hmac_key: bytes | None,
    get_sess_hm: Callable[[str], dict[int, set[str]]],
    session_recon: Callable[[str], tuple[set[int], list[tuple[str, str, str]], set[int]]],
    safe_search_title: Callable[..., str],
) -> dict[str, dict]:
    """Run opt-in dense ranking strictly post-tombstones & workspace boundaries, grouping winners by session."""
    dense_grouped: dict[str, dict] = {}
    dense_max_turns = _resolve_dense_max_turns()
    total_msg_row = tuple_cur.execute("SELECT count(*) FROM messages").fetchone()
    total_msgs_in_db = int(total_msg_row[0] or 0) if total_msg_row is not None else 0
    needs_py_sort = total_msgs_in_db <= dense_max_turns
    if needs_py_sort:
        # PK scan avoids SQLite temp B-tree copies of bodies; we restore exact (updated_at DESC, seq ASC) via pointer sort.
        msg_rows = tuple_cur.execute(
            "SELECT id, session_fk, seq, role, content, timestamp FROM messages"
        ).fetchall()
    else:
        msg_rows = tuple_cur.execute(
            """
            SELECT m.id, m.session_fk, m.seq, m.role, m.content, m.timestamp
            FROM messages m
            JOIN sessions s ON s.id = m.session_fk
            ORDER BY s.updated_at DESC, m.seq ASC, m.session_fk ASC, m.id ASC
            LIMIT ?
            """,
            (dense_max_turns,),
        ).fetchall()
    allowed_msgs: list[tuple[float, int, str, int, str, str, float]] = []
    max_msg_id = 0
    for mid_raw, sid_raw, seq_raw, role_raw, content_raw, msg_ts_raw in msg_rows:
        sid = str(sid_raw)
        smeta = sess_meta.get(sid)
        if smeta is None:
            continue
        content = str(content_raw or "")
        seq_m = int(seq_raw)
        if has_guards:
            sup_seqs, _s_tups, _s_sup_idx = session_recon(sid)
            if seq_m in sup_seqs:
                continue
            sess_hm = get_sess_hm(sid)
            if sess_hm and _text_hits_erased_phrase(content, hmac_key, sess_hm):
                continue
        msg_ts = float(msg_ts_raw or 0.0)
        eff_ts = msg_ts if msg_ts > 0.0 else smeta[2]
        if max_timestamp is not None and eff_ts > 0.0 and eff_ts > max_timestamp:
            continue
        mid = int(mid_raw)
        if mid > max_msg_id:
            max_msg_id = mid
        allowed_msgs.append((-smeta[2], seq_m, sid, mid, str(role_raw), content, eff_ts))

    if needs_py_sort and len(allowed_msgs) > 1:
        # Exact (s.updated_at DESC, m.seq ASC, m.session_fk ASC, m.id ASC) order matching SQLite idx_messages_session scan.
        allowed_msgs.sort()

    items: list[tuple[str, str]] = []
    msg_lookup: dict[str, tuple[str, int, str, str, float]] = {}
    content_crc = 0
    crc32 = zlib.crc32
    for _neg_sess_ts, seq_m, sid, _mid, role_str, content, eff_ts in allowed_msgs:
        key = f"{sid}#{seq_m}"
        content_crc = crc32(f"{key}\x00{content}\n".encode("utf-8", errors="surrogatepass"), content_crc)
        items.append((key, content))
        msg_lookup[key] = (sid, seq_m, role_str, content, eff_ts)

    if not items:
        return dense_grouped

    vkey = f"sessions:{Path(instance_dir).expanduser().resolve()}"
    ts_tag = f":{int(max_timestamp)}" if max_timestamp is not None else ""
    rev_tag = f"{fp_hasher.hexdigest()[:20]}:{len(items)}:{max_msg_id}:{content_crc & 0xFFFFFFFF:08x}{ts_tag}"
    dense_top_k = min(len(items), 2000 if limit <= 200 else limit * 16)
    has_scored_api = hasattr(hook, "rank_candidates_scored")
    scored: list[tuple[str, float | None]] = []
    try:
        if has_scored_api:
            scored = hook.rank_candidates_scored(
                vkey, max_msg_id, clean_query, items, dense_top_k, cache_tag=rev_tag
            )
        else:
            rids = hook.rank_candidates(vkey, max_msg_id, clean_query, items, dense_top_k)
            scored = [(cid, None) for cid in rids]
    except Exception as exc:
        # Gracefully degrade to FTS5 if local dense service (e.g. Ollama) is unavailable.
        if type(exc).__name__ == "SemanticPluginError":
            scored = []
        else:
            raise

    for rank_idx, (turn_key, sim) in enumerate(scored):
        if sim is not None:
            if isinstance(sim, bool) or not isinstance(sim, (int, float)) or not math.isfinite(float(sim)):
                raise ValueError(f"semantic embedder returned non-finite score: {sim!r}")
            sim_val: float | None = float(sim)
            if min_dense_score is not None and sim_val < min_dense_score:
                continue
            sort_dense = sim_val
        else:
            # Rank-only hook: never fabricate a fake cosine similarity to clear min_dense_score!
            if min_dense_score is not None:
                continue
            sim_val = None
            sort_dense = -float(rank_idx + 1)

        info = msg_lookup.get(turn_key)
        if info is None:
            continue
        sid, seq_num, role, content, eff_ts = info
        smeta = sess_meta.get(sid)
        if smeta is None:
            continue
        dentry = dense_grouped.get(sid)
        if dentry is None:
            harness_s, raw_title_s, sess_ts, max_m_ts = smeta
            eff_dtitle = (
                safe_search_title(sid, harness_s, raw_title_s, content, sess_updated_ts=max(sess_ts, max_m_ts))
                if need_title_guard
                else raw_title_s
            )
            dentry = {
                "id": f"{sid}#{seq_num}",
                "session_id": sid,
                "harness": harness_s,
                "title": eff_dtitle,
                "date": "",
                "excerpts": [],
                "_dense_score": sim_val,
                "_dense_sort": sort_dense,
                "_updated_ts": eff_ts,
                "_seen_seq": set(),
            }
            dense_grouped[sid] = dentry
        elif sort_dense > dentry["_dense_sort"]:
            dentry["_dense_score"] = sim_val
            dentry["_dense_sort"] = sort_dense
            dentry["id"] = f"{sid}#{seq_num}"
            dentry["_updated_ts"] = eff_ts
        if seq_num not in dentry["_seen_seq"] and len(dentry["excerpts"]) < 3:
            dentry["_seen_seq"].add(seq_num)
            dentry["excerpts"].append({
                "n": seq_num,
                "role": role,
                "text": "",
                "_raw_c": content,
                "_eff_ts": eff_ts,
            })
    return dense_grouped


def _finalize_search_excerpts(
    tuple_cur: sqlite3.Cursor,
    raw_excerpts: list[dict],
    *,
    include_match_meta: bool,
) -> list[dict]:
    """Fetch exact SQLite FTS5 snippets ONLY for final winning excerpts via O(log N) rowid IN lookup."""
    by_expr: dict[str, list[int]] = {}
    for ex in raw_excerpts:
        rid_f = ex.get("_fts_rowid")
        expr_f = ex.get("_fts_expr")
        if rid_f is not None and expr_f:
            by_expr.setdefault(str(expr_f), []).append(int(rid_f))
    snip_map: dict[tuple[str, int], str] = {}
    for expr_f, rids in by_expr.items():
        uniq_rids = sorted(set(rids))
        marks = ",".join("?" for _ in uniq_rids)
        try:
            for sr_f in tuple_cur.execute(
                f"SELECT rowid, snippet(messages_fts, 3, '[', ']', '...', 28) FROM messages_fts WHERE messages_fts MATCH ? AND rowid IN ({marks})",
                (expr_f, *uniq_rids),
            ).fetchall():
                snip_map[(expr_f, int(sr_f[0]))] = str(sr_f[1])
        except sqlite3.OperationalError:
            pass
    cleaned: list[dict] = []
    for ex in raw_excerpts:
        rid_f = ex.get("_fts_rowid")
        expr_f = ex.get("_fts_expr")
        raw_text = str(ex.get("_raw_c") or "")
        if rid_f is not None:
            txt = snip_map.get((str(expr_f), int(rid_f)), _make_dense_excerpt(raw_text))
        else:
            txt = ex.get("text") or _make_dense_excerpt(raw_text)
        out_ex: dict = {"n": int(ex["n"]), "role": ex["role"], "text": txt}
        if include_match_meta:
            eff_ts_ex = float(ex.get("_eff_ts") or 0.0)
            out_ex["raw_content"] = raw_text
            out_ex["date"] = _format_session_date(eff_ts_ex)
            out_ex["timestamp"] = eff_ts_ex
        cleaned.append(out_ex)
    return cleaned


def _merge_rrf_session_results(
    tuple_cur: sqlite3.Cursor,
    *,
    grouped: dict[str, dict],
    dense_grouped: dict[str, dict],
    n_groups: int,
    limit: int,
    include_match_meta: bool,
) -> list[dict]:
    """Fuse lexical FTS5 + dense session rankings via parameter-free Reciprocal Rank Fusion (k=60)."""
    if not dense_grouped:
        ranked = sorted(grouped.values(), key=lambda e: e["_score_key"], reverse=True)[:limit]
        out_fts: list[dict] = []
        for item in ranked:
            clean = {k: v for k, v in item.items() if not k.startswith("_")}
            clean["date"] = _format_session_date(float(item.get("_updated_ts") or 0.0))
            clean["excerpts"] = _finalize_search_excerpts(tuple_cur, item["excerpts"], include_match_meta=include_match_meta)
            if include_match_meta:
                clean["_matched_groups"] = int(item.get("_matched_groups", 0))
                clean["_lit_groups"] = int(item.get("_lit_groups", 0))
                clean["_total_groups"] = int(item.get("_total_groups", n_groups))
                clean["_dense_score"] = None
                clean["_updated_ts"] = float(item.get("_updated_ts", 0.0))
            out_fts.append(clean)
        return out_fts

    fts_order = sorted(grouped.values(), key=lambda e: e["_score_key"], reverse=True)
    dense_order = sorted(
        dense_grouped.values(),
        key=lambda e: (e["_dense_sort"], e["_updated_ts"]),
        reverse=True,
    )
    fts_rank = {e["session_id"]: idx + 1 for idx, e in enumerate(fts_order)}
    dense_rank = {e["session_id"]: idx + 1 for idx, e in enumerate(dense_order)}

    merged: list[tuple[tuple[float, float, float], dict]] = []
    for sid in set(fts_rank) | set(dense_rank):
        r_fts = fts_rank.get(sid)
        r_dense = dense_rank.get(sid)
        rrf = (1.0 / (_SESSION_RRF_K + r_fts) if r_fts is not None else 0.0) + (
            1.0 / (_SESSION_RRF_K + r_dense) if r_dense is not None else 0.0
        )
        f_ent = grouped.get(sid)
        d_ent = dense_grouped.get(sid)
        primary = f_ent if (f_ent is not None and (r_dense is None or (r_fts is not None and r_fts <= r_dense))) else d_ent
        assert primary is not None
        excerpts = list(primary["excerpts"])
        seen_seq = {int(ex["n"]) for ex in excerpts}
        other = d_ent if primary is f_ent else f_ent
        if other is not None:
            for ex in other["excerpts"]:
                if len(excerpts) >= 3:
                    break
                if int(ex["n"]) not in seen_seq:
                    seen_seq.add(int(ex["n"]))
                    excerpts.append(ex)
        dense_tie = d_ent["_dense_sort"] if d_ent is not None else -1e9
        ts_tie = d_ent["_updated_ts"] if d_ent is not None else (f_ent["_updated_ts"] if f_ent is not None else 0.0)
        out_item = {
            "id": primary["id"],
            "session_id": sid,
            "harness": primary["harness"],
            "title": primary["title"],
            "date": "",
            "excerpts": excerpts,
            "_primary_ts": float(primary.get("_updated_ts") or 0.0),
        }
        if include_match_meta:
            out_item["_matched_groups"] = int(f_ent.get("_matched_groups", 0)) if f_ent is not None else 0
            out_item["_lit_groups"] = int(f_ent.get("_lit_groups", 0)) if f_ent is not None else 0
            out_item["_total_groups"] = n_groups
            out_item["_dense_score"] = d_ent["_dense_score"] if d_ent is not None else None
            out_item["_updated_ts"] = float(ts_tie)
        merged.append(((rrf, dense_tie, ts_tie), out_item))

    merged.sort(key=lambda pair: pair[0], reverse=True)
    winners = [item for _, item in merged[:limit]]
    for w in winners:
        w["date"] = _format_session_date(float(w.pop("_primary_ts", 0.0)))
        w["excerpts"] = _finalize_search_excerpts(tuple_cur, w["excerpts"], include_match_meta=include_match_meta)
    return winners


def search_sessions(
    instance_dir: str | Path,
    query: str,
    *,
    limit: int = 5,
    semantic_hook=None,
    min_dense_score: float | None = None,
    max_timestamp: float | None = None,
    include_match_meta: bool = False,
    required_scope: str | None = None,
    expected_policy: tuple[str, tuple[str, ...], tuple[str, ...]] | None = None,
) -> list[dict]:
    # B1: verify live brain.toml, ledger tombstones, workspace boundaries & pending scrubs first.
    loaded_cfg = None
    toml_path = Path(instance_dir).expanduser() / "brain.toml"
    if toml_path.is_file() or toml_path.is_symlink():
        loaded_cfg = load_config(instance_dir)
    is_shared_s, include_prefixes, exclude_prefixes = _load_session_guard_config(instance_dir, cfg=loaded_cfg)
    live_scope = str(loaded_cfg.scope or "shared").strip().lower() if loaded_cfg is not None else "shared"
    if expected_policy is not None and (live_scope, include_prefixes, exclude_prefixes) != expected_policy:
        return []
    if required_scope is not None and (live_scope not in ("personal", "work") or live_scope != required_scope):
        return []
    con = _connect_ro(instance_dir)
    if con is None:
        _ledger_session_guards(instance_dir, is_shared_vault=is_shared_s)
        return []
    # Hold a single consistent MVCC read snapshot across guards, FTS5, sessions, messages, and deferred snippets.
    # Fail closed if BEGIN DEFERRED fails so concurrent writes can never split reads across snapshots.
    try:
        con.execute("BEGIN DEFERRED")
        suppressed, tombstones_by_sid, hmac_key, hmacs_global, hmacs_by_session, pending_scrubs = _ledger_session_guards(
            instance_dir,
            sessions_con=con,
            is_shared_vault=is_shared_s,
        )
        if pending_scrubs:
            return []
        scols = _sessions_table_cols(con)
        c_expr = "s.cwds_json" if "cwds_json" in scols else "'[]' AS cwds_json"
        a_expr = "s.adapter_version" if "adapter_version" in scols else "1 AS adapter_version"
        w_expr = "s.workspace_version" if "workspace_version" in scols else "0 AS workspace_version"
        max_ts_expr = (
            "(SELECT MAX(m2.timestamp) FROM messages m2 WHERE m2.session_fk = s.id) AS max_msg_ts"
            if max_timestamp is not None
            else "0.0 AS max_msg_ts"
        )
        clean_query = str(query or "").strip()
        if not clean_query:
            return []
        groups = wording.query_groups(clean_query, max_groups=16)
        if not groups:
            raw = [w for w in wording.words(clean_query) if len(w) >= 2][:16]
            groups = [((w,), ()) for w in raw]
        try:
            hook = _resolve_session_semantic_hook(instance_dir, semantic_hook, cfg=loaded_cfg)
        except Exception as exc:
            if type(exc).__name__ == "SemanticPluginError":
                hook = None
            else:
                raise
        if not groups and hook is None:
            return []

        # Load allowed session metadata ONCE inside the MVCC read snapshot so FTS5 and dense paths
        # skip repeated JOINs, repeated workspace checks, and repeated row-dict allocations.
        meta_rows = con.execute(
            f"""
            SELECT s.id, s.harness, s.title, s.updated_at, s.fingerprint,
                   s.cwd, {c_expr}, {a_expr}, {w_expr},
                   {max_ts_expr}
            FROM sessions s
            ORDER BY s.updated_at DESC
            """
        ).fetchall()
        # sess_meta[sid] = (harness, title, updated_at, max_msg_ts)
        sess_meta: dict[str, tuple[str, str, float, float]] = {}
        fp_hasher = hashlib.sha256() if hook is not None else None
        for sr in meta_rows:
            sid_m = str(sr["id"])
            if sid_m in suppressed:
                continue
            if not _session_row_workspace_allowed(
                sr,
                include_prefixes=include_prefixes,
                exclude_prefixes=exclude_prefixes,
            ):
                continue
            sess_meta[sid_m] = (
                str(sr["harness"] or "import"),
                str(sr["title"] or ""),
                float(sr["updated_at"] or 0.0),
                float(sr["max_msg_ts"] or 0.0),
            )
            if fp_hasher is not None:
                fp_hasher.update(sid_m.encode("utf-8"))
                fp_hasher.update(b":")
                fp_hasher.update(str(sr["fingerprint"]).encode("utf-8"))
                fp_hasher.update(b"\n")
        if not sess_meta:
            return []

        group_match_specs, single_terms_rx = _compile_search_group_specs(groups)
        has_guards = bool(tombstones_by_sid or hmacs_global or hmacs_by_session)
        need_title_guard = has_guards or (max_timestamp is not None)
        _recon_cache: dict[str, tuple[set[int], list[tuple[str, str, str]], set[int]]] = {}
        _sess_hm_cache: dict[str, dict[int, set[str]]] = {}
        _title_tomb_cache: dict[tuple[str, str], bool] = {}

        def _get_sess_hm(sid_h: str) -> dict[int, set[str]]:
            hm = _sess_hm_cache.get(sid_h)
            if hm is None:
                hm = _merge_session_hmacs(sid_h, hmacs_global, hmacs_by_session)
                _sess_hm_cache[sid_h] = hm
            return hm

        def _session_recon(sid_c: str) -> tuple[set[int], list[tuple[str, str, str]], set[int]]:
            cached = _recon_cache.get(sid_c)
            if cached is not None:
                return cached
            s_tombs = tombstones_by_sid.get(sid_c, [])
            sess_hm_c = _get_sess_hm(sid_c)
            if not s_tombs and not sess_hm_c:
                val: tuple[set[int], list[tuple[str, str, str]], set[int]] = (set(), [], set())
                _recon_cache[sid_c] = val
                return val
            hrows = con.execute(
                "SELECT seq, msg_key, role, content, timestamp FROM messages WHERE session_fk = ? ORDER BY seq ASC",
                (sid_c,),
            ).fetchall()
            s_meta_c = None
            try:
                s_meta_c = con.execute(
                    "SELECT harness, session_id, adapter_version, source_path, started_at FROM sessions WHERE id = ?",
                    (sid_c,),
                ).fetchone()
            except sqlite3.OperationalError:
                s_meta_c = None
            is_legacy_c = bool(s_meta_c is not None and int(s_meta_c["adapter_version"] or 1) < 7)
            if s_meta_c is not None:
                tups, _c_idx, exp_ts_c = _canonicalize_session_rows_for_reconcile(
                    hrows,
                    harness=str(s_meta_c["harness"] or ""),
                    adapter_version=int(s_meta_c["adapter_version"] or 1),
                    source_path=str(s_meta_c["source_path"] or ""),
                    session_id=str(s_meta_c["session_id"] or ""),
                    started_at=float(s_meta_c["started_at"] or 0.0),
                    tombstones=s_tombs,
                )
            else:
                tups = [(str(hr["msg_key"] or ""), str(hr["role"] or ""), str(hr["content"] or "")) for hr in hrows]
                exp_ts_c = [_normalize_epoch_seconds(float(hr["timestamp"] or 0.0)) for hr in hrows]
            sup_idx, _upd, _by_tk, _sat = reconcile_turn_tombstones(
                tups, s_tombs, hmac_key, legacy_archive=is_legacy_c, explicit_timestamps=exp_ts_c
            )
            if sess_hm_c:
                for i_m, (_mk_m, _rl_m, c_m) in enumerate(tups):
                    if i_m not in sup_idx and _text_hits_erased_phrase(c_m, hmac_key, sess_hm_c):
                        sup_idx.add(i_m)
            sup_seqs = {int(hrows[i]["seq"]) for i in sup_idx}
            val = (sup_seqs, tups, sup_idx)
            _recon_cache[sid_c] = val
            return val

        def _safe_search_title(
            sid_t: str,
            harness_t: str,
            raw_t: str,
            fallback_c: str,
            sess_updated_ts: float = 0.0,
        ) -> str:
            # Never expose a session title updated after max_timestamp (prevents post-as_of leakage through titles!).
            if max_timestamp is not None and sess_updated_ts > 0.0 and sess_updated_ts > max_timestamp:
                return safe_title_line(single_line(fallback_c), fallback=f"{harness_t} session")
            t_str = raw_t
            if has_guards and t_str:
                sess_hm = _get_sess_hm(sid_t)
                s_tombs = tombstones_by_sid.get(sid_t, [])
                if s_tombs or sess_hm:
                    tkey = (sid_t, t_str)
                    is_tomb = _title_tomb_cache.get(tkey)
                    if is_tomb is None:
                        _sup_seqs, s_tups, s_sup_idx = _session_recon(sid_t)
                        is_tomb = _title_is_tombstoned_in_session(
                            t_str, s_tups, s_sup_idx, s_tombs, hmac_key, sess_hm, harness=harness_t
                        )
                        _title_tomb_cache[tkey] = is_tomb
                    if is_tomb:
                        return safe_title_line(single_line(fallback_c), fallback=f"{harness_t} session")
            return t_str

        tuple_cur = con.cursor()
        tuple_cur.row_factory = None
        grouped = _run_fts_session_passes(
            tuple_cur,
            groups=groups,
            group_match_specs=group_match_specs,
            single_terms_rx=single_terms_rx,
            sess_meta=sess_meta,
            limit=limit,
            max_timestamp=max_timestamp,
            has_guards=has_guards,
            need_title_guard=need_title_guard,
            hmac_key=hmac_key,
            get_sess_hm=_get_sess_hm,
            session_recon=_session_recon,
            safe_search_title=_safe_search_title,
        )
        dense_grouped = (
            _run_dense_session_pass(
                tuple_cur,
                instance_dir=instance_dir,
                clean_query=clean_query,
                hook=hook,
                fp_hasher=fp_hasher,
                sess_meta=sess_meta,
                limit=limit,
                min_dense_score=min_dense_score,
                max_timestamp=max_timestamp,
                has_guards=has_guards,
                need_title_guard=need_title_guard,
                hmac_key=hmac_key,
                get_sess_hm=_get_sess_hm,
                session_recon=_session_recon,
                safe_search_title=_safe_search_title,
            )
            if (hook is not None and fp_hasher is not None)
            else {}
        )
        return _merge_rrf_session_results(
            tuple_cur,
            grouped=grouped,
            dense_grouped=dense_grouped,
            n_groups=len(groups),
            limit=limit,
            include_match_meta=include_match_meta,
        )
    finally:
        if con.in_transaction:
            try:
                con.execute("ROLLBACK")
            except sqlite3.Error:
                pass
        con.close()


def get_session(instance_dir: str | Path, session_id: str, *, max_messages: int = 100) -> dict:
    sid = session_id.split("#", 1)[0].strip()
    is_shared_g, include_prefixes, exclude_prefixes = _load_session_guard_config(instance_dir)
    con = _connect_ro(instance_dir)
    if con is None:
        _ledger_session_guards(instance_dir, is_shared_vault=is_shared_g)
        return {"entity": "session", "found": False, "item": None}
    try:
        fgt_sessions, tombstones_by_sid, hmac_key, hmacs_global, hmacs_by_session, pending_scrubs = _ledger_session_guards(
            instance_dir, sessions_con=con, is_shared_vault=is_shared_g
        )
        if pending_scrubs or sid in fgt_sessions:
            return {"entity": "session", "found": False, "item": None}
        sess = con.execute("SELECT * FROM sessions WHERE id = ?", (sid,)).fetchone()
        if sess is None:
            return {"entity": "session", "found": False, "item": None}
        scols = _sessions_table_cols(con)
        if not _session_row_workspace_allowed(
            sess,
            include_prefixes=include_prefixes,
            exclude_prefixes=exclude_prefixes,
            has_wver_col=("workspace_version" in scols),
            has_aver_col=("adapter_version" in scols),
            has_cwds_col=("cwds_json" in scols),
        ):
            return {"entity": "session", "found": False, "item": None}
        s_tombs = tombstones_by_sid.get(sid, [])
        sess_hm = _merge_session_hmacs(sid, hmacs_global, hmacs_by_session)
        if s_tombs or sess_hm:
            msgs = con.execute(
                "SELECT seq, msg_key, role, content, timestamp FROM messages WHERE session_fk = ? ORDER BY seq",
                (sid,),
            ).fetchall()
        else:
            msgs = con.execute(
                "SELECT seq, msg_key, role, content, timestamp FROM messages WHERE session_fk = ? ORDER BY seq LIMIT ?",
                (sid, max_messages),
            ).fetchall()
    finally:
        con.close()
    sess_d = dict(sess)
    sess_aver_g = int(sess_d.get("adapter_version") or 1) if "adapter_version" in sess_d else 1
    if s_tombs or sess_hm:
        tuples, _c_idx_g, exp_ts_g = _canonicalize_session_rows_for_reconcile(
            msgs,
            harness=str(sess_d.get("harness") or ""),
            adapter_version=sess_aver_g,
            source_path=str(sess_d.get("source_path") or ""),
            session_id=str(sess_d.get("session_id") or ""),
            started_at=float(sess_d.get("started_at") or 0.0),
            tombstones=s_tombs,
        )
    else:
        tuples = [(str(m["msg_key"] or ""), str(m["role"] or ""), str(m["content"] or "")) for m in msgs]
        exp_ts_g = []
    sup_idx, _upd, _by_tk, _sat = reconcile_turn_tombstones(
        tuples, s_tombs, hmac_key, legacy_archive=(sess_aver_g < 7), explicit_timestamps=exp_ts_g
    )
    for idx, m in enumerate(msgs):
        if idx not in sup_idx and _text_hits_erased_phrase(str(m["content"] or ""), hmac_key, sess_hm):
            sup_idx.add(idx)
    visible_msgs = [
        {"seq": msgs[i]["seq"], "role": msgs[i]["role"], "content": msgs[i]["content"], "timestamp": msgs[i]["timestamp"]}
        for i in range(len(msgs))
        if i not in sup_idx
    ][:max_messages]
    item_d = dict(sess)
    raw_title = str(item_d.get("title") or "")
    harness_g = str(item_d.get("harness") or "import")
    if _title_is_tombstoned_in_session(raw_title, tuples, sup_idx, s_tombs, hmac_key, sess_hm, harness=harness_g):
        if visible_msgs:
            fb_t = next((single_line(str(vm["content"] or "")) for vm in visible_msgs if str(vm["role"]) == "user"), single_line(str(visible_msgs[0]["content"] or "")))
            item_d["title"] = safe_title_line(fb_t, fallback=f"{harness_g} session")
        else:
            item_d["title"] = f"{harness_g} session"
    item_d["messages"] = visible_msgs
    return {
        "entity": "session",
        "found": True,
        "item": item_d,
    }


_DOTTED_QUERY_TOKEN_RE = re.compile(r"\b[a-z0-9][a-z0-9_-]*(?:\.[a-z0-9][a-z0-9_-]*)+\b")


_FIRST_PERSON_RE = re.compile(r"\b(?:my|mine|me|i|myself|our|ours)\b", re.IGNORECASE)


_SELF_SLOT_PREFIXES = frozenset({"user", "personal", "self", "my", "prefs", "pref", "profile", "contact"})


_SUPPRESSED_NOT_LOADED_KEYS = frozenset({
    "forgotten",
    "superseded",
    "expired",
    "retracted",
    "disputed",
    "support_invalidated",
    "orphaned_override",
    "not_yet_valid",
})


_SESSION_FALLBACK_MIN_DENSE_SCORE = 0.50


_SESSION_FALLBACK_HYBRID_DENSE_FLOOR = 0.35


def _part_matches_query_forms(part: str, q_forms: set[str], *, has_first_person: bool = False) -> bool:
    pf = wording.fold(part)
    if not pf:
        return False
    if has_first_person and pf in _SELF_SLOT_PREFIXES:
        return True
    if pf in q_forms:
        return True
    for f in wording.forms(pf):
        if f in q_forms:
            return True
    if len(pf) >= 5:
        for qt in q_forms:
            if len(qt) >= 5 and (pf.startswith(qt) or qt.startswith(pf)):
                return True
    return False


def _slot_matches_query(
    slot_key: str,
    q_dotted: set[str],
    q_forms: set[str],
    *,
    has_first_person: bool = False,
) -> bool:
    sk = str(slot_key or "").strip().lower()
    if not sk:
        return False
    if sk in q_dotted:
        return True
    parts = [p for p in re.split(r"[._-]+", sk) if len(p) >= 2 and p not in wording.ASKING]
    if not parts:
        return False
    return all(_part_matches_query_forms(p, q_forms, has_first_person=has_first_person) for p in parts)


def _check_ledger_lifecycle_suppression(
    instance_dir: str | Path,
    query: str,
    *,
    space_filter: str | None,
    now_ts: float,
    ledger_not_loaded: dict[str, int] | None,
) -> tuple[bool, set[str], dict[str, set[str]], bytes | None, dict[int, set[str]], dict[str, dict[int, set[str]]]]:
    """Return (blocked_by_lifecycle, global_tomb_hashes, session_tomb_hashes, hmac_key, hmacs_global, hmacs_by_session).

    Ensures explicit-recall session fallback NEVER fills a forgotten, superseded,
    expired, retracted, or disputed slot/claim from raw chat history while avoiding
    false over-silencing from unrelated retracted notes or sibling sessions.
    """
    if ledger_not_loaded and any(int(ledger_not_loaded.get(k, 0)) > 0 for k in _SUPPRESSED_NOT_LOADED_KEYS):
        return True, set(), {}, None, {}, {}

    has_first_person = bool(_FIRST_PERSON_RE.search(query))
    q_groups = wording.query_groups(query, max_groups=12)
    active_groups = [g for g in q_groups if g[0] and g[0][0] not in wording.FAINT] or q_groups
    q_forms: set[str] = set()
    q_ordered_tokens: list[str] = []
    for lit, syns in q_groups:
        for t in (*lit, *syns):
            for w in wording.words(t):
                if len(w) >= 2:
                    q_forms.add(w)
                    q_forms.update(wording.forms(w))
    for w in wording.words(wording.camel_split(query)):
        if len(w) >= 2 and w not in wording.ASKING:
            q_forms.add(w)
            q_forms.update(wording.forms(w))
            if w not in q_ordered_tokens:
                q_ordered_tokens.append(w)
    q_dotted = {m.group(0).lower() for m in _DOTTED_QUERY_TOKEN_RE.finditer(query.lower())}

    con = connect_ledger_ro(instance_dir)
    tomb_hashes: set[str] = set()
    tomb_hashes_by_session: dict[str, set[str]] = {}
    hmac_key = read_vault_hmac_key(con)
    hmacs_global: dict[int, set[str]] = {}
    hmacs_by_session: dict[str, dict[int, set[str]]] = {}
    try:
        sp_clause = "space = ?" if space_filter else "1=1"
        sp_params: tuple = (space_filter,) if space_filter else ()

        if hmac_key is not None:
            try:
                cols_ep = {str(r[1]) for r in con.execute("PRAGMA table_info(erased_phrase_tombstones)").fetchall()}
                if "session_fk" in cols_ep:
                    ep_rows = con.execute(
                        f"SELECT session_fk, token_count, phrase_hmac FROM erased_phrase_tombstones WHERE {sp_clause}",
                        sp_params,
                    ).fetchall()
                else:
                    ep_rows = [
                        {"session_fk": "", "token_count": r["token_count"], "phrase_hmac": r["phrase_hmac"]}
                        for r in con.execute(
                            f"SELECT token_count, phrase_hmac FROM erased_phrase_tombstones WHERE {sp_clause}",
                            sp_params,
                        ).fetchall()
                    ]
                for er in ep_rows:
                    sfk = str(er["session_fk"] or "").strip()
                    tc = int(er["token_count"])
                    hm = str(er["phrase_hmac"] or "")
                    if tc >= 1 and hm:
                        if hm.startswith("exact:"):
                            eff_k = 0
                            eff_hm = hm[6:]
                        elif hm.startswith("sub:"):
                            eff_k = -tc
                            eff_hm = hm[4:]
                        else:
                            eff_k = tc
                            eff_hm = hm
                        if sfk:
                            hmacs_by_session.setdefault(sfk, {}).setdefault(eff_k, set()).add(eff_hm)
                        else:
                            hmacs_global.setdefault(eff_k, set()).add(eff_hm)
            except sqlite3.OperationalError:
                pass

        # 1. Suppressed or expired facts (slot-targeted matching!)
        fact_rows = con.execute(
            f"""
            SELECT key, project_id, value, quote, status, expires_at
            FROM facts
            WHERE {sp_clause}
              AND (status IN ('forgotten', 'superseded', 'expired', 'retracted', 'disputed')
                   OR (expires_at IS NOT NULL AND expires_at != ''))
            """,
            sp_params,
        ).fetchall()
        for f in fact_rows:
            st = str(f["status"])
            is_sup = st in ("forgotten", "superseded", "expired", "retracted", "disputed")
            if not is_sup and f["expires_at"]:
                try:
                    ex_ts = truth.parse_iso_utc(str(f["expires_at"]))
                    is_sup = ex_ts is not None and now_ts >= ex_ts
                except truth.TruthValidationError:
                    is_sup = True
            if not is_sup:
                continue
            fkey = str(f["key"] or "")
            if _slot_matches_query(fkey, q_dotted, q_forms, has_first_person=has_first_person):
                return True, set(), {}, hmac_key, hmacs_global, hmacs_by_session
            if st != "forgotten" and len(active_groups) >= 2:
                surf = f"{fkey.replace('.', ' ').replace('_', ' ')} {f['value'] or ''} {f['quote'] or ''}"
                hits = sum(1 for lit, _syns in active_groups if _match_terms_in(surf, lit))
                need = len(active_groups) if len(active_groups) <= 3 else max(3, math.ceil(0.85 * len(active_groups)))
                if hits >= need:
                    return True, set(), {}, hmac_key, hmacs_global, hmacs_by_session

        # 2. Suppressed, expired, reversed, retracted, or disputed records
        rec_rows = con.execute(
            f"""
            SELECT id, project_id, slot, subject, title, body, status, expires_at
            FROM records
            WHERE {sp_clause}
              AND (status IN ('superseded', 'reversed', 'expired', 'retracted', 'disputed')
                   OR (expires_at IS NOT NULL AND expires_at != ''))
            """,
            sp_params,
        ).fetchall()
        for r in rec_rows:
            st = str(r["status"])
            is_sup = st in ("superseded", "reversed", "expired", "retracted", "disputed")
            if not is_sup and r["expires_at"]:
                try:
                    ex_ts = truth.parse_iso_utc(str(r["expires_at"]))
                    is_sup = ex_ts is not None and now_ts >= ex_ts
                except truth.TruthValidationError:
                    is_sup = True
            if not is_sup:
                continue
            slot_val = str(r["slot"] or "")
            if slot_val and _slot_matches_query(slot_val, q_dotted, q_forms, has_first_person=has_first_person):
                return True, set(), {}, hmac_key, hmacs_global, hmacs_by_session

        # 3. Content tombstones & forgotten slot hashes (covers forgotten facts AND forgotten dotted-slot note() records!)
        tomb_rows = con.execute(
            f"SELECT target_type, target_id, content_sha256, subject_hash FROM content_tombstones WHERE {sp_clause}",
            sp_params,
        ).fetchall()
        tomb_subj_hashes: set[str] = set()
        tomb_slot_mac_sets: list[frozenset[str]] = []
        for tr in tomb_rows:
            ttype = str(tr["target_type"] or "")
            raw_tid = str(tr["target_id"] or "")
            ch = str(tr["content_sha256"] or "")
            if ch and ttype != "session":
                # Session turn tombstones are enforced accurately by search_sessions via reconcile_turn_tombstones
                # (respecting protected surviving siblings); keep non-session fact/record hashes here.
                for h_t in _split_tomb_hashes(ch):
                    tomb_hashes.add(h_t)
            sh = str(tr["subject_hash"] or "")
            if sh:
                if sh.startswith("sm:"):
                    sm_parts = frozenset(x for x in sh[3:].split(",") if x)
                    if len(sm_parts) >= 2:
                        tomb_slot_mac_sets.append(sm_parts)
                else:
                    tomb_subj_hashes.add(sh)
            tid = raw_tid
            for prefix in ("__retired__:", "__hist__:", "__slotbag__:", "__slotmacs__:", "__slotmacs_stem__:"):
                if tid.startswith(prefix):
                    tid = tid[len(prefix):]
            if ttype == "fact" and "." in tid and _slot_matches_query(tid, q_dotted, q_forms, has_first_person=has_first_person):
                return True, set(), {}, hmac_key, hmacs_global, hmacs_by_session

        is_who_q = bool(re.search(r"\bwho\b", query, re.IGNORECASE))
        is_status_q = bool(
            re.search(r"\b(?:going|progress|update|standing|stand|doing)\b", query, re.IGNORECASE)
            and re.search(r"\b(?:how|where|what)\b", query, re.IGNORECASE)
        )

        # Exact O(N) keyed token-MAC set check: handles arbitrary slot lengths (6+ tokens), stopwords like 'on' in
        # 'on-call', and arbitrary query lengths (20+ tokens with scattered slot terms) with zero combinatorics!
        if tomb_slot_mac_sets and hmac_key is not None:
            q_all_norm: set[str] = set()
            for raw_pt in (*truth.phrase_tokens(query), *q_ordered_tokens):
                if len(raw_pt) >= 2:
                    q_all_norm.add(truth.normalize_slot_bag_token(raw_pt))
                    q_all_norm.add(raw_pt.lower())
            if has_first_person:
                for pref in _SELF_SLOT_PREFIXES:
                    q_all_norm.add(truth.normalize_slot_bag_token(pref))
            if is_who_q:
                for leaf_w in ("name", "owner", "lead"):
                    q_all_norm.add(leaf_w)
                    q_all_norm.add(truth.normalize_slot_bag_token(leaf_w))
            if is_status_q:
                q_all_norm.add("status")
                q_all_norm.add(truth.normalize_slot_bag_token("status"))
            q_slot_macs = {
                hmac.new(hmac_key, f"slottok:{t}".encode("utf-8"), hashlib.sha256).hexdigest()[:16]
                for t in q_all_norm
            }
            for sm_set in tomb_slot_mac_sets:
                if sm_set.issubset(q_slot_macs):
                    return True, set(), {}, hmac_key, hmacs_global, hmacs_by_session

        if tomb_subj_hashes:
            proj_ids = {"general"}
            for pr in con.execute(f"SELECT id FROM projects WHERE {sp_clause}", sp_params).fetchall():
                proj_ids.add(str(pr[0]))
            cand_slots: set[str] = set(q_dotted)
            # Construct 2-, 3-, and 4-segment candidate dotted/underscored slots + order-independent slot-bag subsets!
            from itertools import combinations as _iter_combinations, product as _iter_product

            # Check order-independent slot-bag subsets across sliding windows covering start, middle, and end of long queries!
            # Keep short prepositions like 'on' (e.g. engineering.on_call.rotation.manager.name) for pre-Pass-10 tombstones!
            _SLOT_Q_NOISE = frozenset({
                "what", "who", "where", "when", "why", "how", "is", "are", "was", "were",
                "the", "this", "that", "does", "did", "do", "can", "could", "would", "should",
                "tell", "me", "you", "please", "about", "our", "my", "your", "their", "his", "her",
                "going", "now", "currently", "today", "right", "still", "yet", "doing",
            })
            q_phrase_kept = [
                t for t in truth.phrase_tokens(query)
                if len(t) >= 2 and t not in _SLOT_Q_NOISE
            ]
            q_hyphen_kept = [
                t for t in re.findall(r"[a-z0-9]+(?:-[a-z0-9]+)*", wording.fold(query))
                if len(t) >= 2 and t not in _SLOT_Q_NOISE
            ]
            q_bag_source = q_phrase_kept if q_phrase_kept else q_ordered_tokens
            bag_sources = [q_bag_source]
            if q_hyphen_kept and q_hyphen_kept != q_bag_source:
                bag_sources.append(q_hyphen_kept)
            inferred_leaves: list[str] = []
            if is_who_q and "name" not in q_bag_source:
                bag_sources.append([*q_bag_source, "name"])
                if q_hyphen_kept and q_hyphen_kept != q_bag_source and "name" not in q_hyphen_kept:
                    bag_sources.append([*q_hyphen_kept, "name"])
                inferred_leaves.append("name")
            if is_status_q and "status" not in q_bag_source:
                bag_sources.append([*q_bag_source, "status"])
                if q_hyphen_kept and q_hyphen_kept != q_bag_source and "status" not in q_hyphen_kept:
                    bag_sources.append([*q_hyphen_kept, "status"])
                inferred_leaves.append("status")
            leaf_candidates: list[str] = list(inferred_leaves)
            for qt_l in q_bag_source:
                ql_low = qt_l.lower()
                ql_norm = truth.normalize_slot_bag_token(qt_l)
                if ql_low in _GENERIC_SLOT_LEAVES and ql_low not in leaf_candidates:
                    leaf_candidates.append(ql_low)
                elif ql_norm in _GENERIC_SLOT_LEAVES and ql_norm not in leaf_candidates:
                    leaf_candidates.append(ql_norm)
            for src_toks in bag_sources:
                n_q_ord = len(src_toks)
                bag_windows: list[list[str]] = []
                if n_q_ord <= 12:
                    bag_windows.append(src_toks)
                else:
                    for start_w in range(0, n_q_ord - 11, 6):
                        bag_windows.append(src_toks[start_w : start_w + 12])
                    if src_toks[-12:] != bag_windows[-1]:
                        bag_windows.append(src_toks[-12:])
                for w_slice in bag_windows:
                    bag_norm_toks = sorted({truth.normalize_slot_bag_token(t) for t in w_slice if len(t) >= 2})
                    max_bag_r = min(len(bag_norm_toks), 8 if len(bag_norm_toks) <= 10 else 6)
                    for r_len in range(2, max_bag_r + 1):
                        for subset in _iter_combinations(bag_norm_toks, r_len):
                            bsh = truth.normalize_content_hash("slotbag:" + "|".join(subset))
                            if bsh in tomb_subj_hashes:
                                return True, set(), {}, hmac_key, hmacs_global, hmacs_by_session
                    if has_first_person:
                        max_fp_r = min(len(bag_norm_toks), 5)
                        for pref in _SELF_SLOT_PREFIXES:
                            p_norm = truth.normalize_slot_bag_token(pref)
                            for r_len in range(1, max_fp_r + 1):
                                for subset in _iter_combinations(bag_norm_toks, r_len):
                                    b_with_p = sorted({p_norm, *subset})
                                    if len(b_with_p) >= 2:
                                        bsh = truth.normalize_content_hash("slotbag:" + "|".join(b_with_p))
                                        if bsh in tomb_subj_hashes:
                                            return True, set(), {}, hmac_key, hmacs_global, hmacs_by_session
                # Contiguous 2..6-token `.`/`_`/`-` slot reconstruction for pre-v1 (50e7ef3) slot_tombstone_hash tombstones!
                # Also appends any generic leaf token found anywhere in the query (e.g. "What is the status of ...?").
                n_s = len(src_toks)
                for span_len in range(2, min(n_s, 6) + 1):
                    for st_i in range(0, n_s - span_len + 1):
                        span = src_toks[st_i : st_i + span_len]
                        span_sing = [
                            t[:-1] if (len(t) > 3 and t.endswith("s") and not t.endswith("ss")) else t
                            for t in span
                        ]
                        base_spans = [span, span_sing] if span_sing != span else [span]
                        spans_to_join = list(base_spans)
                        if span_len <= 5:
                            for bsp in base_spans:
                                for cand_leaf in leaf_candidates:
                                    if cand_leaf not in bsp:
                                        spans_to_join.append([*bsp, cand_leaf])
                        for sp_cur in spans_to_join:
                            sep_choices = (".", "_", "-") if len(sp_cur) <= 5 else (".", "_", "-")
                            for seps in _iter_product(sep_choices, repeat=len(sp_cur) - 1):
                                if "." not in seps:
                                    continue
                                if len(sp_cur) >= 6 and seps.count("-") > 2:
                                    continue
                                joined = sp_cur[0] + "".join(sep + tok for sep, tok in zip(seps, sp_cur[1:]))
                                cand_slots.add(joined)
                                if has_first_person and len(sp_cur) <= 5:
                                    for pref in _SELF_SLOT_PREFIXES:
                                        cand_slots.add(f"{pref}.{joined}")

            raw_small = q_ordered_tokens[-8:] if len(q_ordered_tokens) > 8 else q_ordered_tokens

            per_tok_forms = [
                (t, t[:-1]) if (len(t) > 3 and t.endswith("s") and not t.endswith("ss")) else (t,)
                for t in raw_small
            ]
            n_toks = len(raw_small)
            for i in range(n_toks):
                if has_first_person:
                    for ti in per_tok_forms[i]:
                        for pref in _SELF_SLOT_PREFIXES:
                            cand_slots.add(f"{pref}.{ti}")
                for j in range(n_toks):
                    if i == j:
                        continue
                    for ti, tj in _iter_product(per_tok_forms[i], per_tok_forms[j]):
                        cand_slots.add(f"{ti}.{tj}")
                        if has_first_person:
                            for pref in _SELF_SLOT_PREFIXES:
                                cand_slots.add(f"{pref}.{ti}.{tj}")
                                cand_slots.add(f"{pref}.{ti}_{tj}")
                                cand_slots.add(f"{pref}.{ti}-{tj}")
                    for k in range(n_toks):
                        if k == i or k == j:
                            continue
                        for ti, tj, tk in _iter_product(per_tok_forms[i], per_tok_forms[j], per_tok_forms[k]):
                            for s1 in (".", "_", "-"):
                                for s2 in (".", "_", "-"):
                                    if "." in (s1, s2):
                                        cand_slots.add(f"{ti}{s1}{tj}{s2}{tk}")
            quad_indices: set[tuple[int, int, int, int]] = set()
            for start_i in range(max(0, n_toks - 3)):
                quad_indices.add((start_i, start_i + 1, start_i + 2, start_i + 3))
            for b1 in range(max(0, n_toks - 1)):
                for b2 in range(b1 + 2, max(0, n_toks - 1)):
                    quad_indices.add((b1, b1 + 1, b2, b2 + 1))
                    quad_indices.add((b2, b2 + 1, b1, b1 + 1))
            for ia, ib, ic, id_ in quad_indices:
                for a, b, c, d in _iter_product(per_tok_forms[ia], per_tok_forms[ib], per_tok_forms[ic], per_tok_forms[id_]):
                    for s1 in (".", "_", "-"):
                        for s2 in (".", "_", "-"):
                            for s3 in (".", "_", "-"):
                                if "." in (s1, s2, s3) and (s1, s2, s3).count("-") <= 2:
                                    cand_slots.add(f"{a}{s1}{b}{s2}{c}{s3}{d}")
            for dtok in cand_slots:
                fsh = truth.fact_slot_tombstone_hash(dtok)
                if fsh and fsh in tomb_subj_hashes:
                    return True, set(), {}, hmac_key, hmacs_global, hmacs_by_session
                lsh = truth.normalize_content_hash(dtok)
                if lsh and lsh in tomb_subj_hashes:
                    return True, set(), {}, hmac_key, hmacs_global, hmacs_by_session
                for pid in proj_ids:
                    sh = truth.slot_tombstone_hash(pid, dtok)
                    if sh and sh in tomb_subj_hashes:
                        return True, set(), {}, hmac_key, hmacs_global, hmacs_by_session
    finally:
        con.close()
    return False, tomb_hashes, tomb_hashes_by_session, hmac_key, hmacs_global, hmacs_by_session


def _center_excerpt(raw_text: str, query_terms: list[str], max_chars: int) -> str:
    """Return a clean, wide passage centered around the most specific query-term hit (no FTS brackets)."""
    clean = " ".join(str(raw_text or "").split())
    if len(clean) <= max_chars:
        return clean
    low = clean.lower()
    # Prefer the rarest/longest matching query term so long preambles center on the actual answer.
    best_pos = -1
    best_rank: tuple[int, int] = (-1, 10**9)
    for t in query_terms:
        tl = t.lower()
        idx = low.find(tl)
        if idx == -1:
            continue
        occ = low.count(tl)
        rank = (len(tl) - min(occ, 5), -idx)
        if best_pos == -1 or rank > best_rank:
            best_rank = rank
            best_pos = idx
    if best_pos == -1 or best_pos < max_chars // 2:
        return clean[: max(16, max_chars - 3)].rstrip() + "..."
    start = max(0, best_pos - max_chars // 3)
    end = min(len(clean), start + max_chars - 6)
    chunk = clean[start:end].strip()
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(clean) else ""
    return f"{prefix}{chunk}{suffix}"


def explicit_recall_session_fallback(
    instance_dir: str | Path,
    query: str,
    *,
    scope: str,
    space_filter: str | None,
    requested_scope_raw: str | None,
    as_of_iso: str,
    as_of_explicit: bool = False,
    max_tokens: int = 400,
    max_items: int | None = None,
    label_scope: bool = False,
    ledger_abstain_reason: str = "",
    ledger_not_loaded: dict[str, int] | None = None,
    semantic_hook=None,
    initial_cfg=None,
) -> dict | None:
    """Explicit-recall ledger -> session fallback with strict lifecycle & dedicated-vault scope guards.

    Returns a non-abstained recall dict with `source_tier="session_excerpt"` when safe dated
    session excerpts answer an explicit query that had no settled ledger truth, or None to stay abstained.
    """
    if ledger_abstain_reason not in ("below_gate", "no_admitted_items", "empty_vault"):
        return None
    clean_q = str(query or "").strip()
    if not clean_q:
        return None
    try:
        sess_file = reject_vault_symlinks(instance_dir, SESSIONS_FILENAME)
    except StoreError:
        return None
    if not sess_file.is_file():
        return None

    loaded_cfg = load_config(instance_dir)
    cfg_scope = str(loaded_cfg.scope or "shared").strip().lower()
    # Strictly restrict explicit-recall session fallback to dedicated physical vaults ('personal' | 'work').
    # Shared 3-space ledgers have unscoped sessions.sqlite3 and MUST stay closed so work/personal chats never bleed into 'general'.
    if cfg_scope not in ("personal", "work"):
        return None
    if scope not in (cfg_scope, "both"):
        return None
    if space_filter is not None and space_filter != cfg_scope:
        return None
    _is_sh_fb, inc_fb, exc_fb = _load_session_guard_config(instance_dir, cfg=loaded_cfg)
    policy_sig = (cfg_scope, inc_fb, exc_fb)
    if initial_cfg is not None:
        init_scope = str(initial_cfg.scope or "shared").strip().lower()
        _is_sh_init, inc_init, exc_init = _load_session_guard_config(instance_dir, cfg=initial_cfg)
        if (init_scope, inc_init, exc_init) != policy_sig:
            return None

    if ledger_abstain_reason == "empty_vault":
        from brill_brain import gate

        _is_util, util_kind = gate.is_utility_task(clean_q)
        if util_kind == "hard" and not gate._MEMORY_CUE_RE.search(clean_q):
            return None

    now_ts = truth.parse_iso_utc(as_of_iso)
    assert now_ts is not None
    blocked, tomb_hashes, tomb_hashes_by_session, hmac_key, hmacs_global, hmacs_by_session = _check_ledger_lifecycle_suppression(
        instance_dir,
        clean_q,
        space_filter=space_filter,
        now_ts=now_ts,
        ledger_not_loaded=ledger_not_loaded,
    )
    if blocked:
        return None

    eff_cap = 3 if max_items is None else max(1, min(int(max_items), 5))
    raw_hits = search_sessions(
        instance_dir,
        clean_q,
        limit=max(eff_cap * 2, 6),
        semantic_hook=semantic_hook,
        min_dense_score=_SESSION_FALLBACK_HYBRID_DENSE_FLOOR,
        max_timestamp=(now_ts if as_of_explicit else None),
        include_match_meta=True,
        required_scope=cfg_scope,
        expected_policy=policy_sig,
    )
    if not raw_hits:
        return None

    header = "Nothing settled in ledger. Related past session excerpts:"
    header_toks = truth.estimate_tokens(header + "\n")
    if header_toks >= max_tokens:
        return None

    q_anchor_terms = [w for w in wording.words(clean_q) if len(w) >= 3 and w not in wording.ASKING]
    scope_tag = f"[{scope}] " if label_scope else ""
    items_out: list[dict] = []
    lines_out: list[str] = [header]
    used_tokens = header_toks

    for hit in raw_hits:
        if len(items_out) >= eff_cap:
            break
        total_g = int(hit.get("_total_groups") or 0)
        matched_g = int(hit.get("_matched_groups") or 0)
        lit_g = int(hit.get("_lit_groups") or 0)
        dense_sc = hit.get("_dense_score")
        dense_strong = dense_sc is not None and float(dense_sc) >= _SESSION_FALLBACK_MIN_DENSE_SCORE
        dense_hybrid = dense_sc is not None and float(dense_sc) >= _SESSION_FALLBACK_HYBRID_DENSE_FLOOR
        lexical_ok = False
        if total_g > 0 and matched_g > 0:
            if total_g == 1:
                lexical_ok = lit_g >= 1 or dense_hybrid
            elif total_g == 2:
                lexical_ok = (matched_g >= 2 and lit_g >= 1) or (matched_g >= 1 and dense_hybrid)
            else:
                min_req = max(2, math.ceil(0.65 * total_g))
                lexical_ok = (matched_g >= min_req and lit_g >= 1) or (matched_g >= 2 and dense_hybrid)
        if not lexical_ok and not dense_strong:
            continue

        excerpts = list(hit.get("excerpts") or [])
        if not excerpts:
            continue
        hit_sid = str(hit.get("session_id") or "")
        hit_hmacs = _merge_session_hmacs(hit_sid, hmacs_global, hmacs_by_session)
        hit_tomb_hashes = tomb_hashes | tomb_hashes_by_session.get(hit_sid, set())
        chosen_ex = None
        for ex in excerpts:
            # Always check full raw message content (never bracketed FTS snippets!) against tombstones & keyed HMACs!
            full_raw = str(ex.get("raw_content") or ex.get("text") or "").strip()
            if not full_raw:
                continue
            if hit_tomb_hashes and not truth.is_trivial_scalar_value(full_raw):
                if truth.normalize_content_hash(full_raw) in hit_tomb_hashes:
                    continue
                if hmac_key is not None and compute_content_hmac(hmac_key, full_raw) in hit_tomb_hashes:
                    continue
            if _text_hits_erased_phrase(full_raw, hmac_key, hit_hmacs):
                continue
            chosen_ex = (ex, full_raw)
            break
        if chosen_ex is None:
            continue
        ex_obj, full_raw = chosen_ex
        role = str(ex_obj.get("role") or "user")
        date = str(ex_obj.get("date") or hit.get("date") or "undated")
        hit_id = f"{hit['session_id']}#{ex_obj.get('n', 1)}"
        prefix = f"- {scope_tag}[session {date} {hit_id}] ({role}): "

        rem_tokens = max_tokens - used_tokens
        prefix_toks = truth.estimate_tokens(prefix + "\n")
        if rem_tokens <= prefix_toks + 4:
            break
        # Give each item a generous passage width so answers aren't clipped while respecting total max_tokens.
        per_item_toks = max(48, (max_tokens - header_toks) // max(1, eff_cap))
        target_toks = min(rem_tokens, per_item_toks) if len(items_out) + 1 < eff_cap else rem_tokens
        avail_chars = max(40, (target_toks - prefix_toks) * 4 - 4)
        clipped = _center_excerpt(full_raw, q_anchor_terms, min(avail_chars, 900))
        while clipped and truth.estimate_tokens(prefix + clipped + "\n") > rem_tokens:
            clipped = clipped[:-12].rstrip() + "..."
            if len(clipped) <= 12:
                clipped = ""
                break
        if not clipped:
            break

        line = prefix + clipped
        cand_text = "\n".join([*lines_out, line])
        cand_tokens = truth.estimate_tokens(cand_text)
        if cand_tokens > max_tokens:
            break
        lines_out.append(line)
        used_tokens = cand_tokens
        raw_hit_title = str(hit.get("title") or "")
        safe_hit_title = raw_hit_title
        if raw_hit_title:
            title_tomb_hit = False
            if hit_tomb_hashes and not truth.is_trivial_scalar_value(raw_hit_title):
                if truth.normalize_content_hash(raw_hit_title) in hit_tomb_hashes:
                    title_tomb_hit = True
                elif hmac_key is not None and compute_content_hmac(hmac_key, raw_hit_title) in hit_tomb_hashes:
                    title_tomb_hit = True
            if title_tomb_hit or _text_hits_erased_phrase(raw_hit_title, hmac_key, hit_hmacs):
                safe_hit_title = f"{str(hit.get('harness') or 'session')} session"
        items_out.append({
            "id": hit_id,
            "entity": "session",
            "kind": "session_excerpt",
            "source_tier": "session_excerpt",
            "scope": scope,
            "session_id": str(hit["session_id"]),
            "harness": str(hit.get("harness") or ""),
            "date": date,
            "title": safe_hit_title,
            "role": role,
            "text": clipped,
            "line": line,
            "reason_code": "session_fallback",
            "match_reason": f"dated past conversation excerpt from {date} (no settled ledger truth)",
        })

    if not items_out:
        return None

    # Re-verify live vault scope & workspace boundaries before emitting scoped session excerpts.
    post_cfg = load_config(instance_dir)
    post_scope = str(post_cfg.scope or "shared").strip().lower()
    _is_sh_post, inc_post, exc_post = _load_session_guard_config(instance_dir, cfg=post_cfg)
    if (post_scope, inc_post, exc_post) != policy_sig:
        return None

    injected = "\n".join(lines_out)
    return {
        "abstained": False,
        "abstain_reason": "",
        "source_tier": "session_excerpt",
        "items": items_out,
        "injected_text": injected,
        "tokens_injected": truth.estimate_tokens(injected),
    }


_ALLOWED_SESSION_TABLES = frozenset({"sessions", "messages", "messages_fts", "forgotten_sessions"})


_FTS_SHADOW_TABLES = frozenset({
    "messages_fts_config",
    "messages_fts_data",
    "messages_fts_idx",
    "messages_fts_content",
    "messages_fts_docsize",
})


_FORBIDDEN_SQL_IDENT_RE = re.compile(
    r"\b(?:messages_fts_(?:data|idx|content|docsize|config)|sqlite_(?:temp_)?(?:master|schema)|pragma_[A-Za-z0-9_]+)\b",
    re.IGNORECASE,
)


def _strip_sql_literals_and_comments(sql: str) -> str:
    """Replace single-quoted string literals and SQL comments with spaces for safe identifier scanning."""
    out: list[str] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch == "'":
            out.append(" ")
            i += 1
            while i < n:
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            out.append(" ")
            i += 2
            while i < n and sql[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            out.append(" ")
            i += 2
            while i + 1 < n and not (sql[i] == "*" and sql[i + 1] == "/"):
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def sessions_query(instance_dir: str | Path, sql: str, *, limit: int = 50) -> dict:
    """Strictly read-only SQL query over approved logical session tables.

    B1: Fails closed if brain.sqlite3 tombstones cannot be read.
    H3: Performs ZERO writes (never mutates sessions.sqlite3 on MCP read).
    H4: Restricts SQL strictly to logical tables (`sessions`, `messages`, `messages_fts`, `forgotten_sessions`),
        blocking FTS5 shadow tables (`messages_fts_data`, etc.) and catalog tables.
    """
    q = str(sql or "").strip()
    if not q or not re.match(r"^(?:SELECT|WITH)\b", q, re.IGNORECASE) or ";" in q.rstrip(";"):
        raise ValueError("sessions_query allows a single read-only SELECT or WITH statement")

    stripped_sql = _strip_sql_literals_and_comments(q.rstrip(";"))
    if _FORBIDDEN_SQL_IDENT_RE.search(stripped_sql):
        raise ValueError(
            "sessions_query only allows logical tables (sessions, messages, messages_fts, forgotten_sessions); "
            "shadow and catalog tables are not permitted"
        )
    uses_fts = bool(re.search(r"\bmessages_fts\b", stripped_sql, re.IGNORECASE))

    # B1: verify config boundaries, ledger tombstones & pending scrubs BEFORE touching archive (fails closed!)
    is_shared_q, include_prefixes, exclude_prefixes = _load_session_guard_config(instance_dir)
    con = _connect_ro(instance_dir)
    if con is None:
        _ledger_session_guards(instance_dir, is_shared_vault=is_shared_q)
        return {"rows": [], "count": 0}
    try:
        suppressed, tombstones_by_sid, hmac_key, hmacs_global, hmacs_by_session, pending_scrubs = _ledger_session_guards(
            instance_dir, sessions_con=con, is_shared_vault=is_shared_q
        )
        if pending_scrubs:
            raise RuntimeError(
                "sessions_query is blocked while forgotten session/turn scrub is pending "
                f"({len(pending_scrubs)} pending scrub(s)); retry `brill-brain forget` to complete"
            )
        if include_prefixes or exclude_prefixes:
            scols = _sessions_table_cols(con)
            c_expr = "cwds_json" if "cwds_json" in scols else "'[]' AS cwds_json"
            a_expr = "adapter_version" if "adapter_version" in scols else "1 AS adapter_version"
            w_expr = "workspace_version" if "workspace_version" in scols else "0 AS workspace_version"
            allowed_sids: set[str] = set()
            for sr_w in con.execute(
                f"SELECT id, harness, cwd, {c_expr}, {a_expr}, {w_expr} FROM sessions"
            ).fetchall():
                if not _session_row_workspace_allowed(
                    sr_w,
                    include_prefixes=include_prefixes,
                    exclude_prefixes=exclude_prefixes,
                ):
                    raise RuntimeError(
                        "sessions_query is blocked while excluded or unverified workspace sessions remain in archive; "
                        "run `brill-brain sessions sync` or re-import to purge"
                    )
                allowed_sids.add(str(sr_w["id"]))
            for mr_w in con.execute("SELECT DISTINCT session_fk FROM messages").fetchall():
                if str(mr_w[0]) not in allowed_sids:
                    raise RuntimeError(
                        "sessions_query is blocked while orphan session messages remain under workspace boundaries; "
                        "run `brill-brain sessions sync` or re-import to purge"
                    )
            for mf_w in con.execute("SELECT DISTINCT session_fk FROM messages_fts").fetchall():
                if str(mf_w[0]) not in allowed_sids:
                    raise RuntimeError(
                        "sessions_query is blocked while orphan FTS session rows remain under workspace boundaries; "
                        "run `brill-brain sessions sync` or re-import to purge"
                    )
        if suppressed:
            pending = _unpurged_forgotten_sessions(instance_dir, con)
            if pending:
                raise RuntimeError(
                    "sessions_query is blocked while forgotten session purge is pending "
                    f"({len(pending)} session(s)); run `brill-brain sessions sync` or `brill-brain forget` to finish purging"
                )
        if tombstones_by_sid or hmacs_global or hmacs_by_session:
            msgs_rows_by_sid: dict[str, list[sqlite3.Row]] = {}
            for mr in con.execute(
                "SELECT session_fk, seq, msg_key, role, content, timestamp FROM messages ORDER BY session_fk ASC, seq ASC"
            ).fetchall():
                msgs_rows_by_sid.setdefault(str(mr["session_fk"]), []).append(mr)
            seen_sids: set[str] = set()
            scols_q = _sessions_table_cols(con)
            q_av_expr = "adapter_version" if "adapter_version" in scols_q else "1 AS adapter_version"
            for sr in con.execute(
                f"SELECT id, harness, session_id, title, {q_av_expr}, source_path, started_at FROM sessions"
            ).fetchall():
                sid_s = str(sr["id"])
                harness_s = str(sr["harness"] or "")
                seen_sids.add(sid_s)
                st = str(sr["title"] or "")
                s_raw_rows = msgs_rows_by_sid.get(sid_s, [])
                s_tombs = tombstones_by_sid.get(sid_s, [])
                s_hm = _merge_session_hmacs(sid_s, hmacs_global, hmacs_by_session)
                if not s_tombs and not s_hm:
                    continue
                s_av_q = int(sr["adapter_version"] or 1)
                s_msgs, _c_q, exp_ts_q = _canonicalize_session_rows_for_reconcile(
                    s_raw_rows,
                    harness=harness_s,
                    adapter_version=s_av_q,
                    source_path=str(sr["source_path"] or ""),
                    session_id=str(sr["session_id"] or ""),
                    started_at=float(sr["started_at"] or 0.0),
                    tombstones=s_tombs,
                )
                sup_idx, _upd, _by_tk, _sat = reconcile_turn_tombstones(
                    s_msgs, s_tombs, hmac_key, legacy_archive=(s_av_q < 7), explicit_timestamps=exp_ts_q
                )
                if s_hm:
                    for idx_hm, m_hm in enumerate(s_msgs):
                        if idx_hm not in sup_idx and _text_hits_erased_phrase(m_hm[2], hmac_key, s_hm):
                            sup_idx.add(idx_hm)
                if sup_idx:
                    raise RuntimeError(
                        "sessions_query is blocked while forgotten turn purge is pending in restored archive; "
                        "run `brill-brain sessions sync` or re-import to finish purging"
                    )
                if _title_is_tombstoned_in_session(
                    st, s_msgs, sup_idx, s_tombs, hmac_key, s_hm, harness=harness_s
                ):
                    raise RuntimeError(
                        "sessions_query is blocked while forgotten turn title purge is pending in restored archive; "
                        "run `brill-brain sessions sync` or re-import to finish purging"
                    )
            for sid_o, o_raw_rows in msgs_rows_by_sid.items():
                if sid_o in seen_sids:
                    continue
                o_tombs = tombstones_by_sid.get(sid_o, [])
                o_hm = _merge_session_hmacs(sid_o, hmacs_global, hmacs_by_session)
                if not o_tombs and not o_hm:
                    continue
                o_msgs = [(str(mr["msg_key"] or ""), str(mr["role"] or ""), str(mr["content"] or "")) for mr in o_raw_rows]
                sup_idx_o, _upd_o, _by_tk_o, _sat_o = reconcile_turn_tombstones(o_msgs, o_tombs, hmac_key)
                if sup_idx_o or any(_text_hits_erased_phrase(m[2], hmac_key, o_hm) for m in o_msgs):
                    raise RuntimeError(
                        "sessions_query is blocked while forgotten turn purge is pending in restored archive; "
                        "run `brill-brain sessions sync` or re-import to finish purging"
                    )

        def _authorizer(action, arg1, arg2, dbname, source):
            if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_FUNCTION):
                return sqlite3.SQLITE_OK
            if action == sqlite3.SQLITE_PRAGMA and arg1 == "data_version":
                return sqlite3.SQLITE_OK
            if action == sqlite3.SQLITE_READ:
                if arg1 in _ALLOWED_SESSION_TABLES:
                    return sqlite3.SQLITE_OK
                if uses_fts and arg1 in _FTS_SHADOW_TABLES:
                    return sqlite3.SQLITE_OK
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_DENY

        con.set_authorizer(_authorizer)
        rows = [dict(r) for r in con.execute(q.rstrip(";")).fetchmany(max(1, min(int(limit), 200)))]
    finally:
        con.close()
    return {"rows": rows, "count": len(rows)}
