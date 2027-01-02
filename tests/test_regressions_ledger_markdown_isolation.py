"""Regression tests for ledger/Markdown isolation, slot cutoffs, router, dense hooks, and IDF/search guards (v1 Passes 1–14).

Consolidates ledger, Markdown, VaultRouter, slot-cutoff, fallback-suppression, dense-hook, and search tests from former
test_v1_pass{1,2,3,4,5,6,8,10,11,12,13,14}_hardening.py preserving every test function name, Pass/finding ID, and assertion.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
import threading

import pytest

from _helpers import (
    assert_erased_bytes,
    claude_line,
    harness_roots,
    hold_db_lock,
    import_session,
    make_vault,
    remove_sessions_archive,
    write_jsonl,
)
from brill_brain import cli, gate, human_md, ledger, search, semantic, store, truth
import brill_brain.sessions.store as sess_mod
from brill_brain.sessions.store import get_session, import_sessions_jsonl, search_sessions, sync_sessions
from brill_brain.truth import MemoryEvent
from brill_brain.vaults import VaultRouter


def _mark_md_forget(txt: str, marker: str) -> str:
    parts = txt.split(marker, 1)
    assert len(parts) == 2
    parts[1] = parts[1].replace('action = "keep"', 'action = "forget"', 1)
    return marker.join(parts)


def _strip_slot_tombstones(inst: Path, like_pattern: str) -> None:
    con = sqlite3.connect(str(inst / "brain.sqlite3"))
    try:
        con.execute("DELETE FROM content_tombstones WHERE target_id LIKE ?", (like_pattern,))
        con.commit()
    finally:
        con.close()


def test_p0_symlink_db_and_wal_rejected(tmp_path: Path):
    """v1 Pass 1 P0: Symlinked vault DBs and WAL/SHM sidecars are strictly rejected on read and write."""
    inst = make_vault(tmp_path, "vault")
    outside = tmp_path / "outside.sqlite3"
    outside.write_bytes(b"outside")

    wal = inst / "brain.sqlite3-wal"
    if wal.exists():
        wal.unlink()
    wal.symlink_to(outside)
    with pytest.raises(store.StoreError, match="symlink"):
        store.connect_rw(inst)
    with pytest.raises(store.StoreError, match="symlink"):
        store.connect_ro(inst)
    wal.unlink()

    sess_db = inst / "sessions.sqlite3"
    sess_db.symlink_to(outside)
    with pytest.raises(store.StoreError, match="symlink"):
        search_sessions(inst, "anything")
    sess_db.unlink()


def test_p0_shared_vault_forget_preserves_sessions_and_recall_fails_closed(tmp_path: Path):
    """v1 Pass 1 P0: Shared vaults never cross-mutate unscoped sessions.sqlite3 and fail closed on session fallback."""
    inst = make_vault(tmp_path, "shared", scope="shared")
    import_session(inst, tmp_path, [{"role": "user", "content": "Mum and I are visiting Brisbane for her birthday."}], session_id="p-trip")

    ledger.remember(inst, key="office.city", value="Brisbane", space="work", project="work", confirmed=True)
    proof = ledger.forget(inst, "office.city", space="work", purge_sessions="matching")["erasure_proof"]
    assert proof["sessions_scrubbed"] == 0 and proof["sessions_scrub_skipped_reason"] == "shared_vault_unscoped_archive"
    assert proof["verified_zero_bytes"] is False and len(search_sessions(inst, "Brisbane")) == 1

    ledger.remember(inst, key="team.lead", value="Sarah", space="work", project="work", confirmed=True)
    assert ledger.forget_scoped(inst, space="work", forget_all_in_space=True)["erasure_proof"]["sessions_scrubbed"] == 0
    assert len(search_sessions(inst, "Brisbane")) == 1

    for sc in (None, "personal", "work", "general", "both"):
        assert search.recall(inst, "Where are Mum and I visiting for her birthday?", scope=sc, mode="explicit_recall")["abstained"] is True


def test_p0_session_forget_cascade_overflow_scan_linewrap_and_word_bounds(tmp_path: Path):
    """v1 Pass 1 P0: Session forget cascades to promoted facts; scanner catches >4KB overflow, linewraps, and word bounds."""
    inst = make_vault(tmp_path, "scan")
    long_text = " ".join(f"word{i:05d}" for i in range(900))
    j = write_jsonl(
        tmp_path / "s.jsonl",
        [
            {"session_id": "meds", "messages": [{"role": "user", "content": "My HIV meds are Biktarvy at 9pm."}]},
            {"session_id": "wrap", "messages": [{"role": "user", "content": "I live at 12 Wattle\nStreet Fitzroy."}]},
            {"session_id": "cmp", "messages": [{"role": "user", "content": "Give me a comparison of laptops."}]},
            {"session_id": "big", "messages": [{"role": "user", "content": long_text}]},
        ],
    )
    import_sessions_jsonl(inst, j)

    ledger.remember(inst, key="health.meds", value="Biktarvy", space="personal", confirmed=True, source_kind="session", source_location="import:meds#1", source_text="My HIV meds are Biktarvy")
    rf = ledger.forget(inst, "import:meds")
    assert "health.meds" in rf["cascaded_ledger_ids"] and rf["erasure_proof"]["verified_zero_bytes"] is True
    assert search.fact_get(inst, "health.meds").get("facts", []) == []
    assert search.recall(inst, "What are my HIV meds?", scope="personal", mode="explicit_recall")["abstained"] is True
    assert_erased_bytes(inst, "biktarvy", files=("brain.sqlite3",))

    scan_big = ledger._scan_live_vault_files(inst, [long_text[500:4700]])
    assert scan_big["residual_hits"] > 0 and "sessions.sqlite3" in scan_big["residual_files"]

    ledger.remember(inst, key="home.address", value="12 Wattle Street Fitzroy", space="personal", confirmed=True)
    assert ledger.forget(inst, "home.address", space="personal", purge_sessions="matching")["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst, "Wattle") == []

    ledger.remember(inst, key="trip.city", value="Paris", space="personal", confirmed=True)
    assert ledger.forget(inst, "trip.city", space="personal")["erasure_proof"]["verified_zero_bytes"] is True


def test_p1_slot_cutoff_all_paths_and_v036_legacy_tombstones(tmp_path: Path):
    """v1 Pass 1 P1: All slot-cutoff bypass paths (overrides, settle_inbox, correct, override_fact, edit-apply, v0.3.6 NULL) blocked."""
    inst = make_vault(tmp_path, "cut", scope="work", record_sessions=False)

    ledger.remember(inst, key="deploy.region", value="ap-southeast-2", project="infra", space="work", confirmed=True, observed_at="2026-10-01T09:00:00Z")
    ledger.forget(inst, "deploy.region", space="work", timestamp="2026-10-04T00:00:00Z")
    with pytest.raises(ledger.LedgerError, match="ERR_TOMBSTONED_REPLAY"):
        ledger.remember(inst, key="deploy.region", value="us-west-2", project="general", space="work", confirmed=True, observed_at="2026-10-01T09:00:00Z")

    con = store.connect_rw(inst)
    con.execute("UPDATE content_tombstones SET subject_hash = NULL")
    con.commit()
    con.close()
    with pytest.raises(ledger.LedgerError, match="ERR_TOMBSTONED_REPLAY"):
        ledger.remember(inst, key="deploy.region", value="eu-west-1", project="general", space="work", confirmed=True, observed_at="2026-10-01T09:00:00Z")

    ledger.remember(inst, key="deploy.region", value="ap-northeast-1", project="infra", space="work", confirmed=True, observed_at="2026-10-06T09:00:00Z")
    with pytest.raises(ledger.LedgerError, match="ERR_TOMBSTONED_REPLAY"):
        ledger.correct(inst, "deploy.region", "stale-tool-val", space="work", confirmed=False, source_type="tool_verified")
    with pytest.raises(ledger.LedgerError, match="ERR_TOMBSTONED_REPLAY"):
        ledger.override_fact(inst, "deploy.region", "pre-del-ov", valid_from="2026-10-02T00:00:00Z", expires_at="2026-10-20T00:00:00Z", space="work", confirmed=True)

    ledger.note(inst, MemoryEvent(event_id="ev-slot-1", timestamp="2026-10-01T10:00:00Z", space="work", kind="fact", content="Alpha leads billing.", project="core", subject="billing.lead", harness="t", epistemic="settled", source_type="user_direct"))
    assert ledger.note(inst, MemoryEvent(event_id="ev-ib-pre", timestamp="2026-10-02T10:00:00Z", space="work", kind="fact", content="Billing lead is Alpha team.", project="core", subject="billing.lead", harness="t", epistemic="tentative", source_type="assistant_inferred"))["action"] == "quarantine_inbox"
    old_rec = ledger.remember(inst, "Old unrelated note about billing.", kind="note", project="core", space="work", subject="misc-note", confirmed=True, observed_at="2026-10-01T11:00:00Z")
    exp = tmp_path / "move.md"
    human_md.export_markdown(inst, exp, space="work")
    raw_md = exp.read_text(encoding="utf-8").replace('subject = "misc-note"', 'subject = "billing.lead"').replace(
        f'id = "{old_rec["id"]}"\naction = "keep"', f'id = "{old_rec["id"]}"\naction = "update"'
    )
    exp.write_text(raw_md, encoding="utf-8")
    plan = human_md.plan_edit_apply(inst, exp)

    ledger.forget(inst, "ev-slot-1", space="work", timestamp="2026-10-04T12:00:00Z")
    with pytest.raises(ledger.LedgerError, match="ERR_TOMBSTONED_REPLAY"):
        ledger.settle_inbox(inst, "ev-ib-pre", timestamp="2026-10-05T12:00:00Z")
    with pytest.raises(human_md.EditConflictError, match="ERR_TOMBSTONED_REPLAY"):
        human_md.commit_edit_apply(inst, exp, plan_sha256=plan.plan_sha256)

    assert ledger.note(inst, MemoryEvent(event_id="ev-slot-new", timestamp="2026-10-05T10:00:00Z", space="work", kind="fact", content="Beta leads billing.", project="core", subject="billing.lead", harness="t", epistemic="settled", source_type="user_direct"))["stored"] is True
    r_ov = ledger.note(inst, MemoryEvent(event_id="ev-ov-pre", timestamp="2026-10-03T10:00:00Z", space="work", kind="fact", content="Temp Gamma leads billing.", project="core", overrides="ev-slot-new", expires_at="2026-10-20T00:00:00Z", harness="t", epistemic="settled", source_type="user_direct"))
    assert r_ov["stored"] is False and r_ov["action"] == "reject_tombstoned"


def test_p1_markdown_forget_router_proof_topic_and_full_wipe(tmp_path: Path):
    """v1 Pass 1 P1: edit-apply forget returns verified erasure_proof; VaultRouter.forget surfaces proof; full wipe clears archive."""
    router = VaultRouter(tmp_path / "ws")
    pdir = router.vault_dir("personal", create=True)
    j = write_jsonl(
        tmp_path / "p.jsonl",
        [
            {"session_id": "s1", "messages": [{"msg_key": "m1", "role": "user", "content": "Storage combo is OnyxHeron6620"}]},
            {"session_id": "s2", "messages": [{"msg_key": "m2", "role": "user", "content": "Monthly budget spreadsheet for home"}]},
            {"session_id": "s3", "messages": [{"msg_key": "m3", "role": "user", "content": "Completely unrelated garden journal"}]},
        ],
    )
    import_sessions_jsonl(pdir, j)

    ledger.remember(pdir, key="storage.combo", value="OnyxHeron6620", space="personal", confirmed=True, source_kind="session", source_location="import:s1#1")
    exp = tmp_path / "e.md"
    human_md.export_markdown(pdir, exp, space="personal")
    exp.write_text(exp.read_text(encoding="utf-8").replace('action = "keep"', 'action = "forget"', 1), encoding="utf-8")
    md_res = human_md.commit_edit_apply(pdir, exp, actor="human")
    assert md_res["erasure_proof"]["verified_zero_bytes"] is True and md_res["erasure_proof"]["turns_scrubbed"] == 1
    assert search_sessions(pdir, "OnyxHeron6620") == []

    ledger.remember(pdir, "Budget review happens monthly", kind="note", subject="budget", space="personal", confirmed=True)
    r_top = router.forget(scope="personal", topic="budget")
    assert r_top["erasure_proof"]["sessions_scrubbed"] == 0 and len(search_sessions(pdir, "budget spreadsheet")) == 1

    r_wipe = router.forget(scope="personal", forget_all_in_space=True)
    assert r_wipe["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(pdir, "garden journal") == [] and search_sessions(pdir, "budget spreadsheet") == []


def test_p1_importer_secrets_flat_id_blocks_bom_idless_and_per_turn_as_of(tmp_path: Path):
    """v1 Pass 1 P1: Importer scrubs secret keys/filenames, accepts blocks & BOM, keeps ID-less survivors, filters per-turn as_of."""
    router = VaultRouter(tmp_path / "ws")
    inst = router.vault_dir("personal", create=True)
    fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"

    bom_file = tmp_path / f"chat_{fake_gh}.jsonl"
    bom_file.write_bytes(
        b"\xef\xbb\xbf"
        + (
            json.dumps({"id": f"msg-{fake_gh}", "role": "user", "content": [{"type": "text", "text": "The harpsichord tuner is Felix"}], "timestamp": 1704240000000}) + "\n"
            + json.dumps({"id": "msg-2", "role": "user", "content": "See you later", "timestamp": "2026-11-20T00:00:00Z"}) + "\n"
        ).encode("utf-8")
    )
    imp = import_sessions_jsonl(inst, bom_file, default_session_id="tuner-chat")
    assert imp["sessions_imported"] == 1 and imp["messages_imported"] == 2
    assert fake_gh.encode("utf-8") not in (inst / "sessions.sqlite3").read_bytes()

    r_jun = search.recall(inst, "Who is the harpsichord tuner?", scope="personal", mode="explicit_recall", as_of="2024-06-01T00:00:00Z")
    assert r_jun["abstained"] is False and r_jun["items"][0]["date"] == "2024-01-03" and "Felix" in r_jun["injected_text"]

    j_u = write_jsonl(
        tmp_path / "undated.jsonl",
        [
            {"session_id": "und", "messages": [{"role": "user", "content": "The marina berth is number 44"}]},
            {"session_id": "fut", "messages": [{"role": "user", "content": "Future rocket launch pad is Nine", "timestamp": "2099-01-01T00:00:00Z"}]},
        ],
    )
    import_sessions_jsonl(inst, j_u)
    assert search.recall(inst, "What is the marina berth number?", scope="personal", mode="explicit_recall")["items"][0]["date"] == "undated"
    assert router.recall("What is the future rocket launch pad?", scope="personal", mode="explicit_recall")["abstained"] == (
        not search.preview(router, "What is the future rocket launch pad?", scope="personal", mode="explicit_recall")["would_load"]
    )

    import_session(inst, tmp_path, [{"role": "user", "content": "Secret pin Sapphire99"}, {"role": "user", "content": "Keep my tomato sauce recipe"}], session_id="idl", started_at=None)
    ledger.remember(inst, key="idl.pin", value="Sapphire99", space="personal", confirmed=True, source_kind="session", source_location="import:idl#1")
    ledger.forget(inst, "idl.pin", space="personal")
    import_session(inst, tmp_path, [{"role": "user", "content": "Keep my tomato sauce recipe"}], session_id="idl", started_at=None)
    assert len(search_sessions(inst, "tomato sauce recipe")) == 1


def test_p1_idf_cache_dense_epoch_noop_rank_only_ollama_down_and_fallback_guards(tmp_path: Path):
    """v1 Pass 1 P1: forget clears _IDF_CACHE; dense _cache_epoch race; NoOp/rank-only/Ollama-down/slot/retract guards."""
    inst = make_vault(tmp_path, "sem")
    ledger.remember(inst, key="ops.code", value="VelvetComet4410", space="personal", confirmed=True)
    search.recall(inst, "What is ops.code?", scope="personal", mode="explicit_recall")
    assert len(gate._IDF_CACHE) > 0
    ledger.forget(inst, "ops.code", space="personal")
    assert len(gate._IDF_CACHE) == 0

    noop = semantic.NoOpSemanticHook()
    assert noop.rank_candidates_scored("vk", 1, "q", [("a", "b")], 5) == []
    noop.clear_vault_cache("vk")

    started, proceed = threading.Event(), threading.Event()

    class FakeArr(list):
        @property
        def ndim(self):
            return 2 if (self and isinstance(self[0], list)) else 1

        @property
        def shape(self):
            return (len(self), len(self[0])) if self.ndim == 2 else (len(self),)

        def __matmul__(self, other):
            return FakeArr([1.0 for _ in self])

        def __neg__(self):
            return FakeArr([-x for x in self])

        def tolist(self):
            return list(self)

    class FakeNP:
        float32 = float

        @staticmethod
        def argsort(arr):
            return list(range(len(arr)))

    emb = semantic.PotionEmbedder.__new__(semantic.PotionEmbedder)
    emb.model_name, emb._lock, emb._cache, emb._cache_epoch, emb._dim, emb._np = "test", threading.Lock(), {}, 0, 2, FakeNP()
    emb._encode_batch = lambda texts: (started.set(), proceed.wait(timeout=3.0), FakeArr([[1.0, 0.0] for _ in texts]))[2]  # type: ignore[method-assign]
    emb._encode_one = lambda text: FakeArr([1.0, 0.0])  # type: ignore[method-assign]

    th = threading.Thread(target=lambda: emb.rank("vk", 1, "q", [("id1", "erased secret")], 1))
    th.start()
    assert started.wait(timeout=2.0)
    emb.clear_vault_cache("vk")
    proceed.set()
    th.join(timeout=3.0)
    assert emb._cache == {}

    j = write_jsonl(
        tmp_path / "h.jsonl",
        [
            {"session_id": "c1", "messages": [{"role": "user", "content": "The car chase scene in Bullitt is great"}]},
            {"session_id": "c2", "messages": [{"role": "user", "content": "We picked Bosch SMS6 for the kitchen dishwasher"}]},
            {"session_id": "c3", "messages": [{"role": "user", "content": "Old chat said AcmeCorp backs the sprint sponsorship"}]},
        ],
    )
    import_sessions_jsonl(inst, j)

    class RankOnlyHook:
        def has_embedder(self) -> bool:
            return True

        def has_verifier(self) -> bool:
            return False

        def rank_candidates(self, vk, wseq, q, items, top_k):
            return [cid for cid, _ in items[:top_k]]

    assert search_sessions(inst, "completely unrelated dentist", semantic_hook=RankOnlyHook(), min_dense_score=0.35) == []

    class DownOllamaHook:
        def has_embedder(self) -> bool:
            return True

        def has_verifier(self) -> bool:
            return False

        def rank_candidates_scored(self, *args, **kwargs):
            raise semantic.SemanticPluginError("connection refused")

    res_ok = search.recall(inst, "Which dishwasher did we pick for the kitchen?", scope="personal", mode="explicit_recall", semantic_hook=DownOllamaHook())
    assert res_ok["abstained"] is False and "Bosch SMS6" in res_ok["injected_text"]
    assert search.recall(inst, "What car do I drive?", scope="personal", mode="explicit_recall")["abstained"] is True

    ledger.note(inst, MemoryEvent(event_id="ev-spon-p1", timestamp="2026-10-01T10:00:00Z", space="personal", kind="fact", content="Zephyr backs sprint.", project="sprint", subject="sprint.sponsorship", harness="t", epistemic="settled", source_type="user_direct"))
    ledger.forget(inst, "ev-spon-p1", space="personal")
    assert search.recall(inst, "Who handles sprint sponsorship?", scope="personal", mode="explicit_recall")["abstained"] is True

    for i in range(15):
        rn = ledger.remember(inst, f"Reminder {i}: compare kitchen dishwasher brochures later.", kind="note", subject=f"misc-{i}", space="personal", confirmed=True)
        ledger.retract(inst, rn["id"], space="personal")
    res_ret = search.recall(inst, "Which dishwasher did we pick for the kitchen?", scope="personal", mode="explicit_recall")
    assert res_ret["abstained"] is False and "Bosch SMS6" in res_ret["injected_text"]


def test_opus_p0_configured_semantic_hook_ranks_and_invalidates_cache(tmp_path: Path):
    """v1 Pass 2 P0: ConfiguredSemanticHook delegates scored dense ranking, never fabricates 1.0 for rank-only, clears cache."""
    cleared: list[str] = []

    class ScoredEmbedder:
        def rank_scored(self, vault_key, write_seq, query, candidates, top_k=5, *, cache_tag=None):
            return [(cid, 0.91 if "target" in text else 0.25) for cid, text in candidates][:top_k]

        def rank(self, vault_key, write_seq, query, candidates, top_k=5):
            return [cid for cid, _ in self.rank_scored(vault_key, write_seq, query, candidates, top_k=top_k)]

        def clear_vault_cache(self, vault_key=None):
            cleared.append(str(vault_key))

    class RankOnlyEmbedder:
        def rank(self, vault_key, write_seq, query, candidates, top_k=5):
            return [cid for cid, _ in candidates[:top_k]]

    hook_scored = semantic.ConfiguredSemanticHook(embedder=ScoredEmbedder())
    assert hook_scored.rank_candidates_scored("vk1", 1, "find target", [("c1", "unrelated"), ("c2", "the target note")], top_k=2) == [("c1", 0.25), ("c2", 0.91)]
    hook_scored.clear_vault_cache("vk1")
    assert cleared == ["vk1"]

    hook_ro = semantic.ConfiguredSemanticHook(embedder=RankOnlyEmbedder())
    assert hook_ro.rank_candidates_scored("vk2", 1, "q", [("a", "one"), ("b", "two")], top_k=2) == [("a", None), ("b", None)]

    inst = make_vault(tmp_path, "vault")
    j = write_jsonl(
        tmp_path / "s.jsonl",
        [
            {"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "plain chat"}]},
            {"session_id": "s2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"role": "user", "content": "hidden target gem"}]},
        ],
    )
    import_sessions_jsonl(inst, j)
    hits = search_sessions(inst, "something semantic", semantic_hook=hook_scored, limit=2)
    assert len(hits) >= 1 and any(h["id"].startswith("import:s2") for h in hits)


def test_p0_shared_vault_isolation_preserves_personal_chat_on_work_forget(tmp_path: Path):
    """v1 Pass 2 P0: Forgetting a work fact in a shared vault preserves unscoped personal chat on search and reimport."""
    inst = make_vault(tmp_path, "shared", scope="shared")
    import_session(inst, tmp_path, [{"msg_key": "m1", "role": "user", "content": "Planning a family holiday to New York next spring."}], session_id="trip")

    ledger.remember(inst, key="office.hub", value="New York", space="work", project="work", confirmed=True)
    assert ledger.forget(inst, "office.hub", space="work", purge_sessions="matching")["erasure_proof"]["sessions_scrubbed"] == 0
    assert len(search_sessions(inst, "New York")) == 1 and get_session(inst, "import:trip")["found"] is True

    import_session(
        inst, tmp_path,
        [{"msg_key": "m1", "role": "user", "content": "Planning a family holiday to New York next spring."}, {"msg_key": "m2", "role": "user", "content": "Also booking Broadway tickets."}],
        session_id="trip",
    )
    got = get_session(inst, "import:trip")
    assert got["found"] is True and len(got["item"]["messages"]) == 2 and len(search_sessions(inst, "New York")) == 1


def test_p0_session_cascade_redacts_historical_promotions_and_3step_chain(tmp_path: Path):
    """v1 Pass 2 P0: Forgetting a session erases historical promoted values (including 3-step chain) while keeping current value."""
    inst = make_vault(tmp_path, "vault")
    j = write_jsonl(
        tmp_path / "h.jsonl",
        [
            {"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "Color is IndigoPulse77"}]},
            {"session_id": "s2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"role": "user", "content": "Middle shade is VermilionEcho88"}]},
        ],
    )
    import_sessions_jsonl(inst, j)

    ledger.remember(inst, key="paint.primary", value="IndigoPulse77", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.correct(inst, "paint.primary", "Ochre", space="personal", reason="switched")
    ledger.remember(inst, key="paint.accent", value="Red", space="personal", confirmed=True)
    ledger.remember(inst, key="paint.accent", value="VermilionEcho88", space="personal", confirmed=True, source_location="import:s2#1")
    ledger.correct(inst, "paint.accent", "Amber", space="personal", reason="final")

    assert ledger.forget(inst, "import:s1")["erasure_proof"]["verified_zero_bytes"] is True
    fg1 = search.fact_get(inst, "paint.primary", detail=True)
    assert fg1["facts"][0]["value"] == "Ochre" and "IndigoPulse77" not in json.dumps(fg1)
    assert_erased_bytes(inst, "IndigoPulse77", files=("brain.sqlite3",))

    assert ledger.forget(inst, "import:s2")["erasure_proof"]["verified_zero_bytes"] is True
    fg2 = search.fact_get(inst, "paint.accent", detail=True)
    assert fg2["facts"][0]["value"] == "Amber" and "VermilionEcho88" not in json.dumps(fg2)
    assert_erased_bytes(inst, "VermilionEcho88", files=("brain.sqlite3",))


def test_p0_cli_all_in_space_honours_explicit_purge_sessions_linked(tmp_path: Path, capsys):
    """v1 Pass 2 P0: CLI forget --all-in-space --purge-sessions linked never escalates to wiping unrelated sessions."""
    inst = make_vault(tmp_path, "cli_v")
    import_session(inst, tmp_path, [{"role": "user", "content": "Unrelated orchid notes"}], session_id="keep1")
    ledger.remember(inst, key="temp.item", value="DisposablyX1", space="personal", confirmed=True)

    assert cli.main(["forget", "--instance", str(inst), "--space", "personal", "--all-in-space", "--purge-sessions", "linked"]) == 0
    assert json.loads(capsys.readouterr().out)["erasure_proof"]["sessions_scrubbed"] == 0
    assert len(search_sessions(inst, "orchid notes")) == 1

    assert cli.main(["forget", "--instance", str(inst), "--space", "personal", "--topic", "nonexistent", "--purge-sessions", "linked"]) == 0
    assert len(search_sessions(inst, "orchid notes")) == 1


def test_p0_init_instance_rejects_symlinked_database(tmp_path: Path):
    """v1 Pass 2 P0: init_instance refuses to follow a pre-existing symlinked brain.sqlite3."""
    target_file = tmp_path / "outside.sqlite3"
    target_file.write_bytes(b"")
    vault_dir = tmp_path / "bad_vault"
    vault_dir.mkdir()
    (vault_dir / "brain.sqlite3").symlink_to(target_file)
    with pytest.raises(store.StoreError, match="symlink"):
        store.init_instance(vault_dir, name="bad_vault", scope="personal")
    assert target_file.stat().st_size == 0


def test_p1_locked_vault_router_retry_markdown_cutoffs_keyed_turn_tombstone_and_keys(tmp_path: Path):
    """v1 Pass 2 P1: VaultRouter retry drains queue; Markdown cutoffs; keyed turn tombstones; ID-less & '#' keys."""
    router = VaultRouter(tmp_path / "ws")
    inst = router.vault_dir("personal", create=True)
    import_session(inst, tmp_path, [{"msg_key": "k-stay", "role": "user", "content": "Keep conversation"}, {"msg_key": "k-pin", "role": "user", "content": "4921"}], session_id="pin1")
    ledger.remember(inst, key="door.pin", value="4921", space="personal", confirmed=True, source_location="import:pin1#2")

    with hold_db_lock(inst / "sessions.sqlite3"):
        r1 = router.forget(scope="personal", target_id="door.pin")
        assert r1["physical_scrub_complete"] is False and r1["erasure_proof"]["pending_session_scrubs"] >= 1
        assert router.forget(scope="personal", target_id="door.pin")["physical_scrub_complete"] is False

    r2 = router.forget(scope="personal", target_id="door.pin")
    assert r2["physical_scrub_complete"] is True and r2["erasure_proof"]["pending_session_scrubs"] == 0
    assert r2["erasure_proof"]["verified_zero_bytes"] is True and search_sessions(inst, "4921") == []

    scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
    try:
        row_fm = scon.execute("SELECT content_sha256 FROM forgotten_messages WHERE msg_key = 'k-pin'").fetchone()
    finally:
        scon.close()
    assert row_fm is not None and row_fm[0] != truth.normalize_content_hash("4921")
    lcon_ro = store.connect_ro(inst)
    try:
        v_hmac = store.read_vault_hmac_key(lcon_ro)
    finally:
        lcon_ro.close()
    assert v_hmac is not None and row_fm[0] == truth.compute_content_hmac(v_hmac, "4921")

    r_lead = ledger.remember(inst, "Alice leads billing", kind="note", subject="billing.lead", space="personal", confirmed=True, observed_at="2026-09-10T10:00:00Z")
    r_old = ledger.remember(inst, "Bob previously handled invoices", kind="note", subject="billing.old_note", space="personal", confirmed=True, observed_at="2026-09-01T10:00:00Z")
    exp = tmp_path / "md1.md"
    human_md.export_markdown(inst, exp, space="personal")
    exp.write_text(_mark_md_forget(exp.read_text(encoding="utf-8"), f'id = "{r_lead["id"]}"').replace('subject = "billing.old_note"', 'subject = "billing.lead"', 1), encoding="utf-8")
    with pytest.raises(human_md.EditConflictError, match="ERR_TOMBSTONED_REPLAY"):
        human_md.plan_edit_apply(inst, exp)

    ledger.forget(inst, r_lead["id"], space="personal", timestamp="2026-09-15T10:00:00Z")
    con = store.connect_rw(inst)
    try:
        con.execute("UPDATE records SET subject = 'billing.lead', slot = 'billing.lead', status = 'inbox', epistemic = 'tentative', valid_from = '2026-09-01T10:00:00Z', observed_at = '2026-09-01T10:00:00Z' WHERE id = ?", (r_old["id"],))
        con.commit()
    finally:
        con.close()
    exp2 = tmp_path / "md2.md"
    human_md.export_markdown(inst, exp2, space="personal", include_inbox=True)
    exp2.write_text(
        exp2.read_text(encoding="utf-8").replace('status = "inbox"', 'status = "active"', 1).replace('epistemic = "tentative"', 'epistemic = "settled"', 1).replace('valid_from = "2026-09-01T10:00:00Z"', 'valid_from = ""', 1),
        encoding="utf-8",
    )
    with pytest.raises(human_md.EditConflictError, match="ERR_TOMBSTONED_REPLAY"):
        human_md.plan_edit_apply(inst, exp2)

    ledger.remember(inst, key="trivial.flag", value="yes", space="personal", confirmed=True)
    exp3 = tmp_path / "md3.md"
    human_md.export_markdown(inst, exp3, space="personal")
    exp3.write_text(_mark_md_forget(exp3.read_text(encoding="utf-8"), 'key = "trivial.flag"'), encoding="utf-8")
    md_yes = human_md.commit_edit_apply(inst, exp3, actor="human")
    assert md_yes["erasure_proof"]["erasure_status"] == "not_checked" and md_yes["erasure_proof"]["verified_zero_bytes"] is False

    inst_k = make_vault(tmp_path, "keys_v")
    j_keys = write_jsonl(
        tmp_path / "keys.jsonl",
        [
            {"session_id": "dup_yes", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "yes"}, {"role": "user", "content": "yes"}, {"role": "user", "content": "keep note"}]},
            {"session_id": "hash_id", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "msg#alpha", "role": "user", "content": "First HashAlpha11"}, {"id": "msg#beta", "role": "user", "content": "Second HashBeta22"}]},
        ],
    )
    import_sessions_jsonl(inst_k, j_keys)
    ledger.remember(inst_k, key="ans.first", value="yes", space="personal", confirmed=True, source_location="import:dup_yes#1")
    ledger.forget(inst_k, "ans.first", space="personal")
    assert len(get_session(inst_k, "import:dup_yes")["item"]["messages"]) == 2

    ledger.remember(inst_k, key="h.a", value="HashAlpha11", space="personal", confirmed=True, source_location="import:hash_id#1")
    ledger.remember(inst_k, key="h.b", value="HashBeta22", space="personal", confirmed=True, source_location="import:hash_id#2")
    ledger.forget(inst_k, "h.a", space="personal")
    import_session(
        inst_k, tmp_path,
        [{"id": "msg#alpha", "role": "user", "content": "First HashAlpha11"}, {"id": "msg#beta", "role": "user", "content": "Second HashBeta22"}, {"id": "msg#gamma", "role": "user", "content": "Third HashGamma33"}],
        session_id="hash_id", started_at="2026-09-02T10:00:00Z",
    )
    assert ledger.forget(inst_k, "h.b", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst_k, "HashBeta22") == [] and len(search_sessions(inst_k, "HashGamma33")) == 1


def test_p1_fallback_3segment_slot_title_scrub_unicode_settle_inbox_and_idf_race(tmp_path: Path, monkeypatch):
    """v1 Pass 2 P1: 3-segment slot fallback, erased title scrub, non-Latin tombstone, settle_inbox, IDF race."""
    inst = make_vault(tmp_path, "fb")
    j = write_jsonl(
        tmp_path / "fb.jsonl",
        [
            {"session_id": "sp1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "Jordan is the sprint sponsorship manager."}]},
            {"session_id": "tit1", "started_at": "2026-09-02T10:00:00Z", "title": "Secret ObsidianVault99 kickoff", "messages": [{"msg_key": "t1", "role": "user", "content": "Secret ObsidianVault99 kickoff"}, {"msg_key": "t2", "role": "user", "content": "Buy oat milk and sourdough bread for brunch"}]},
        ],
    )
    import_sessions_jsonl(inst, j)

    r3 = ledger.remember(inst, "Jordan manages sprint sponsorship", kind="note", subject="sprint", slot="sprint.sponsorship.manager", space="personal", confirmed=True)
    ledger.forget(inst, r3["id"], space="personal")
    assert search.recall(inst, "Who is the sprint sponsorship manager?", mode="explicit_recall")["abstained"] is True

    ledger.remember(inst, key="proj.code", value="ObsidianVault99", space="personal", confirmed=True, source_location="import:tit1#1")
    ledger.forget(inst, "proj.code", space="personal")
    rec_brunch = search.recall(inst, "What should I buy for brunch?", mode="explicit_recall")
    assert rec_brunch["abstained"] is False and "ObsidianVault99" not in json.dumps(rec_brunch)

    ledger.remember(inst, key="trip.jp", value="東京タワー訪問記", space="personal", confirmed=True)
    ledger.forget(inst, "trip.jp", space="personal", purge_sessions="matching")
    import_session(inst, tmp_path, [{"role": "user", "content": "昨日の東京タワー訪問記について"}], session_id="jp1", started_at="2026-09-05T10:00:00Z")
    assert search_sessions(inst, "東京タワー訪問記") == []

    ledger.remember(inst, key="secret.tag", value="TitaniumWolf88", space="personal", confirmed=True)
    inb = ledger.remember(inst, "TitaniumWolf88", kind="note", space="personal", epistemic="tentative", confirmed=False)
    assert inb["status"] == "applied"
    ledger.forget(inst, "secret.tag", space="personal")
    with pytest.raises(ledger.LedgerError, match="reject_tombstoned"):
        ledger.settle_inbox(inst, inb["id"])

    ledger.remember(inst, "EmeraldQuail55 lives near the river", kind="note", space="personal", confirmed=True)
    gate.clear_idf_cache()
    entered, proceed, orig_build = threading.Event(), threading.Event(), gate._build_vault_stats

    def slow_build(*args, **kwargs):
        res = orig_build(*args, **kwargs)
        entered.set()
        proceed.wait(timeout=5.0)
        return res

    monkeypatch.setattr(gate, "_build_vault_stats", slow_build)
    t_err: list[BaseException] = []

    def reader():
        try:
            search.recall(inst, "Where does EmeraldQuail55 live?", mode="explicit_recall")
        except BaseException as exc:
            t_err.append(exc)

    th = threading.Thread(target=reader)
    th.start()
    assert entered.wait(timeout=5.0)
    ledger.forget_scoped(inst, space="personal", topic="EmeraldQuail55")
    proceed.set()
    th.join(timeout=5.0)
    assert not t_err and not any("emeraldquail55" in st.idf for st in gate._IDF_CACHE.values())


def test_p2_microsecond_timestamp_and_250_session_limit_prefix_invariance(tmp_path: Path):
    """v1 Pass 2 P2: Microsecond timestamps normalize to 2024; 250-session dense search keeps prefix invariant for limit=10 vs 11."""
    inst = make_vault(tmp_path, "p2")
    import_session(inst, tmp_path, [{"role": "user", "content": "Microsecond timestamp verification CobaltPine", "timestamp": 1704240000000000}], session_id="us1", started_at=1704240000000000)  # type: ignore[arg-type]
    hits_now = search_sessions(inst, "CobaltPine")
    assert len(hits_now) == 1 and hits_now[0]["date"].startswith("2024-01-03")
    assert search.recall(inst, "CobaltPine", as_of="2020-01-01T00:00:00Z", mode="explicit_recall")["abstained"] is True

    inst2 = make_vault(tmp_path, "p2_250")
    rows = [{"session_id": f"sess_{i:03d}", "started_at": f"2026-09-{(i % 28) + 1:02d}T10:00:00Z", "messages": [{"role": "user", "content": f"Project update alpha topic item {i}"}]} for i in range(250)]
    import_sessions_jsonl(inst2, write_jsonl(tmp_path / "s250.jsonl", rows))

    class FixedDenseHook:
        def has_embedder(self):
            return True

        def has_verifier(self):
            return False

        def rank_candidates_scored(self, vault_key, write_seq, query, candidates, top_k=5, *, cache_tag=None):
            scored = [(cid, 0.5 + (int(text.rsplit(" ", 1)[-1]) / 1000.0)) for cid, text in candidates]
            scored.sort(key=lambda x: x[1], reverse=True)
            return scored[:top_k]

    hook = FixedDenseHook()
    r10 = [h["id"] for h in search_sessions(inst2, "alpha topic", limit=10, semantic_hook=hook)]
    r11 = [h["id"] for h in search_sessions(inst2, "alpha topic", limit=11, semantic_hook=hook)]
    assert len(r10) == 10 and len(r11) == 11 and r11[:10] == r10


def test_p1_markdown_same_batch_settle_and_backdated_create_blocked(tmp_path: Path):
    """v1 Pass 3 P1: Markdown rejects same-batch forget + settling proposal OR creating backdated replacement in slot."""
    inst = make_vault(tmp_path, "md_p1")
    r_cur = ledger.remember(inst, "Alice leads billing", kind="note", subject="billing.lead", space="personal", confirmed=True, observed_at="2026-09-10T10:00:00Z")
    assert ledger.remember(inst, "Bob proposed for billing", kind="note", subject="billing.lead", space="personal", epistemic="tentative", confirmed=False, observed_at="2026-09-05T10:00:00Z")["status"] == "applied"

    exp1 = tmp_path / "m1.md"
    human_md.export_markdown(inst, exp1, space="personal", include_inbox=True)
    t1 = _mark_md_forget(exp1.read_text(encoding="utf-8"), f'id = "{r_cur["id"]}"').replace('status = "inbox"', 'status = "active"', 1).replace('epistemic = "tentative"', 'epistemic = "settled"', 1)
    exp1.write_text(t1, encoding="utf-8")
    with pytest.raises(human_md.EditConflictError, match="ERR_TOMBSTONED_REPLAY"):
        human_md.plan_edit_apply(inst, exp1)

    exp2 = tmp_path / "m2.md"
    human_md.export_markdown(inst, exp2, space="personal")
    t2 = _mark_md_forget(exp2.read_text(encoding="utf-8"), f'id = "{r_cur["id"]}"') + (
        '\n<!-- brill-brain:item -->\n+++\nentity = "record"\naction = "create"\nspace = "personal"\nkind = "note"\n'
        'project_id = "general"\nsubject = "billing.lead"\nstatus = "active"\nepistemic = "settled"\nversion = 0\n'
        'valid_from = "2026-09-01T10:00:00Z"\n+++\nBackdated Charlie leads billing\n'
    )
    exp2.write_text(t2, encoding="utf-8")
    with pytest.raises(human_md.EditConflictError, match="ERR_TOMBSTONED_REPLAY"):
        human_md.plan_edit_apply(inst, exp2)


def test_p1_japanese_matching_mixed_4word_slot_backup_content_pending_session_and_cascade(tmp_path: Path):
    """v1 Pass 3 P1: Japanese matching, 4-word slot, ledger-only backup hash, session all-wipe queue clear, title/override cascade."""
    inst = make_vault(tmp_path, "p1_all")
    ledger.remember(inst, key="jp.note", value="東京タワー訪問記", space="personal", confirmed=True)
    ledger.forget(inst, "jp.note", space="personal", purge_sessions="matching")
    import_session(inst, tmp_path, [{"role": "user", "content": "Travelog 昨日の東京タワー訪問記について"}], session_id="jp1")
    assert search.recall(inst, "Travelog", mode="explicit_recall")["abstained"] is True

    import_session(inst, tmp_path, [{"role": "user", "content": "Maya is the sprint sponsorship account manager."}], session_id="s4", started_at="2026-09-02T10:00:00Z")
    r4 = ledger.remember(inst, "Maya manages sprint sponsorship accounts", kind="note", subject="sprint.sponsorship.account_manager", space="personal", confirmed=True)
    ledger.forget(inst, r4["id"], space="personal")
    assert search.recall(inst, "Who is the sprint sponsorship account manager?", mode="explicit_recall")["abstained"] is True
    assert search.recall(inst, "Who is the sprint sponsorship accounts manager?", mode="explicit_recall")["abstained"] is True

    inst_bk = make_vault(tmp_path, "bk")
    import_session(inst_bk, tmp_path, [{"id": "orig-1", "role": "user", "content": "Keep normal chat"}, {"id": "orig-2", "role": "user", "content": "Indigo"}], session_id="bk")
    ledger.remember(inst_bk, key="bk.ind", value="Indigo", space="personal", confirmed=True, source_location="import:bk#2")
    assert ledger.forget(inst_bk, "bk.ind", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    remove_sessions_archive(inst_bk)
    import_session(inst_bk, tmp_path, [{"id": "new-1", "role": "user", "content": "Keep normal chat"}, {"id": "new-2", "role": "user", "content": "Indigo"}], session_id="bk")
    assert search_sessions(inst_bk, "Indigo") == [] and len(search_sessions(inst_bk, "Keep normal chat")) == 1

    inst_pq = make_vault(tmp_path, "pq")
    j_pq = write_jsonl(
        tmp_path / "pq.jsonl",
        [
            {"session_id": "p1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "Contains CobaltGem"}]},
            {"session_id": "p2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"role": "user", "content": "Another session LimeLeaf"}]},
        ],
    )
    import_sessions_jsonl(inst_pq, j_pq)
    ledger.remember(inst_pq, key="gem.k", value="CobaltGem", space="personal", confirmed=True)
    with hold_db_lock(inst_pq / "sessions.sqlite3"):
        ledger.forget(inst_pq, "gem.k", space="personal", purge_sessions="matching")
    f_all = ledger.forget(inst_pq, "import:p2", purge_sessions="all")
    assert f_all["erasure_proof"]["pending_session_scrubs"] == 0 and f_all["erasure_proof"]["verified_zero_bytes"] is True
    import_session(inst_pq, tmp_path, [{"role": "user", "content": "Visible post-wipe chat MangoSun"}], session_id="p3", started_at="2026-09-05T10:00:00Z")
    assert len(search_sessions(inst_pq, "MangoSun")) == 1

    inst_cas = make_vault(tmp_path, "cas")
    j_cas = write_jsonl(
        tmp_path / "cas.jsonl",
        [
            {"session_id": "cs1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "CustomTitleToken99 spec"}]},
            {"session_id": "cs2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"role": "user", "content": "OverrideValToken88 temp"}]},
        ],
    )
    import_sessions_jsonl(inst_cas, j_cas)
    rec_c = ledger.remember(inst_cas, "Initial draft details", kind="note", title="CustomTitleToken99 spec", space="personal", confirmed=True, source_location="import:cs1#1")
    ledger.correct(inst_cas, rec_c["id"], "Clean updated body", space="personal", reason="revised")
    assert ledger.forget(inst_cas, "import:cs1")["erasure_proof"]["verified_zero_bytes"] is True
    assert "CustomTitleToken99" not in (inst_cas / "OVERVIEW.md").read_text(encoding="utf-8")

    ledger.remember(inst_cas, key="office.loc", value="Brisbane", space="personal", confirmed=True)
    ov = ledger.override_fact(inst_cas, "office.loc", "OverrideValToken88", space="personal", expires_at="2028-01-01T00:00:00Z", confirmed=True)
    con_c = store.connect_rw(inst_cas)
    try:
        con_c.execute("UPDATE sources SET kind = 'session', location = 'import:cs2#1' WHERE id = (SELECT source_id FROM fact_overrides WHERE id = ?)", (ov["id"],))
        con_c.commit()
    finally:
        con_c.close()
    assert ledger.forget(inst_cas, "import:cs2")["erasure_proof"]["verified_zero_bytes"] is True
    assert search.search(inst_cas, "OverrideValToken88")["hits"] == []


def test_p2_250_session_identical_turns_prefix_invariant_at_64_vs_65(tmp_path: Path):
    """v1 Pass 3 P2: 250 sessions with 3 identical turns return identical prefix for limit=64 vs 65."""
    inst = make_vault(tmp_path, "q250")
    rows = [
        {
            "session_id": f"qf_{i:03d}",
            "started_at": f"2026-01-01T00:{i // 60:02d}:{i % 60:02d}Z",
            "updated_at": f"2026-01-01T00:{i // 60:02d}:{i % 60:02d}Z",
            "messages": [{"msg_key": f"m{i}_{k}", "role": "user", "content": "Quantum ferries schedule update"} for k in (1, 2, 3)],
        }
        for i in range(250)
    ]
    import_sessions_jsonl(inst, write_jsonl(tmp_path / "qf.jsonl", rows))
    r64 = [h["session_id"] for h in search_sessions(inst, "Quantum ferries", limit=64)]
    r65 = [h["session_id"] for h in search_sessions(inst, "Quantum ferries", limit=65)]
    assert len(r64) == 64 and len(r65) == 65 and r65[:64] == r64 and r64[0] == "import:qf_249"


def test_p1_cross_entity_markdown_double_corrected_title_and_mixed_plural_4word_slot(tmp_path: Path):
    """v1 Pass 4 P1: Cross-entity Markdown slot cutoff, double-corrected custom title redaction, mixed plural 4-word slot."""
    inst = make_vault(tmp_path, "md_x")
    r_cur = ledger.remember(inst, "Alice leads billing", kind="note", subject="billing.lead", space="personal", confirmed=True)
    assert ledger.remember(inst, key="billing.lead", value="Bob proposed", space="personal", epistemic="tentative", confirmed=False)["status"] == "applied"
    exp1 = tmp_path / "x1.md"
    human_md.export_markdown(inst, exp1, space="personal", include_inbox=True)
    exp1.write_text(_mark_md_forget(exp1.read_text(encoding="utf-8"), f'id = "{r_cur["id"]}"').replace('status = "inbox"', 'status = "current"', 1).replace('epistemic = "tentative"', 'epistemic = "settled"', 1), encoding="utf-8")
    with pytest.raises(human_md.EditConflictError, match="ERR_TOMBSTONED_REPLAY"):
        human_md.plan_edit_apply(inst, exp1)

    inst1b = make_vault(tmp_path, "md_x2")
    r_cur2 = ledger.remember(inst1b, "Alice leads billing", kind="note", subject="billing.lead", space="personal", confirmed=True)
    exp2 = tmp_path / "x2.md"
    human_md.export_markdown(inst1b, exp2, space="personal")
    t2 = _mark_md_forget(exp2.read_text(encoding="utf-8"), f'id = "{r_cur2["id"]}"') + (
        '\n<!-- brill-brain:item -->\n+++\nentity = "fact"\naction = "create"\nspace = "personal"\nproject_id = "general"\n'
        'key = "billing.lead"\nstatus = "current"\nepistemic = "settled"\nversion = 0\nvalid_from = "2026-09-01T10:00:00Z"\n+++\nBackdated Charlie\n'
    )
    exp2.write_text(t2, encoding="utf-8")
    with pytest.raises(human_md.EditConflictError, match="ERR_TOMBSTONED_REPLAY"):
        human_md.plan_edit_apply(inst1b, exp2)

    inst2 = make_vault(tmp_path, "dbl_title")
    import_session(inst2, tmp_path, [{"role": "user", "content": "SecretDoubleTitle99"}])
    rc = ledger.remember(inst2, "First body", kind="note", title="SecretDoubleTitle99", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.correct(inst2, rc["id"], "Second body", space="personal", reason="c1")
    ledger.correct(inst2, rc["id"], "Third body", space="personal", reason="c2")
    assert ledger.forget(inst2, "import:s1")["erasure_proof"]["verified_zero_bytes"] is True
    assert_erased_bytes(inst2, "SecretDoubleTitle99", files=("brain.sqlite3",))

    inst3 = make_vault(tmp_path, "sales4")
    import_session(inst3, tmp_path, [{"role": "user", "content": "Dana is the sales sponsorship account manager."}], session_id="s4")
    r_s4 = ledger.remember(inst3, "Dana leads sales sponsorship accounts", kind="note", subject="sales.sponsorship.account_manager", space="personal", confirmed=True)
    ledger.forget(inst3, r_s4["id"], space="personal")
    assert search.recall(inst3, "Who is the sales sponsorship accounts manager?", mode="explicit_recall")["abstained"] is True


def test_p1_reordered_4word_slot_as_of_title_leak_and_followup_matching(tmp_path: Path):
    """v1 Pass 5 P1-1, P1-2, P1-3: Reordered 4-word slot, 2024 as_of title scrub, follow-up matching across ledger and VaultRouter."""
    inst1 = make_vault(tmp_path, "p1_1")
    import_session(inst1, tmp_path, [{"role": "user", "content": "Dana is the account manager for sales sponsorship."}])
    ledger.remember(inst1, key="sales.sponsorship.account_manager", value="Dana", space="personal", confirmed=True)
    ledger.forget(inst1, "sales.sponsorship.account_manager", space="personal")
    ans1 = search.recall(inst1, "Who is the account manager for sales sponsorship?", mode="explicit_recall")
    assert ans1["items"] == [] and "Dana" not in json.dumps(ans1)

    inst2 = make_vault(tmp_path, "p1_2")
    import_session(
        inst2, tmp_path,
        [
            {"id": "m1", "role": "user", "timestamp": "2024-03-01T10:00:00Z", "content": "Alpha project kickoff notes"},
            {"id": "m2", "role": "user", "timestamp": "2026-06-01T10:00:00Z", "content": "Final vendor is ZephyrCorp in 2026"},
        ],
        session_id="long", title="Final vendor is ZephyrCorp in 2026", started_at="2024-03-01T10:00:00Z",
    )
    cutoff_2024 = datetime(2024, 12, 31, 23, 59, 59, tzinfo=timezone.utc).timestamp()
    shits = search_sessions(inst2, "Alpha project kickoff", max_timestamp=cutoff_2024)
    assert len(shits) == 1 and "ZephyrCorp" not in json.dumps(shits)
    assert "ZephyrCorp" not in json.dumps(search.recall(inst2, "Alpha project kickoff", mode="explicit_recall", as_of="2024-12-31T23:59:59Z"))

    inst3 = make_vault(tmp_path, "p1_3")
    jl3 = write_jsonl(
        tmp_path / "s3.jsonl",
        [
            {"session_id": "u1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "Passcode is CoralKite77"}]},
            {"session_id": "u2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"role": "user", "content": "Backup key is AmberWren88"}]},
            {"session_id": "u3", "started_at": "2026-09-03T10:00:00Z", "messages": [{"role": "user", "content": "Unrelated dinner recipe"}]},
        ],
    )
    import_sessions_jsonl(inst3, jl3)
    ledger.remember(inst3, key="door.code", value="CoralKite77", space="personal", confirmed=True)
    assert any("import:u1" in m for m in ledger.forget(inst3, "door.code", space="personal")["erasure_proof"]["unlinked_session_matches"])
    assert len(search_sessions(inst3, "CoralKite77")) == 1
    r_rep = ledger.forget(inst3, "door.code", space="personal", purge_sessions="matching")
    assert r_rep["erasure_proof"]["turns_scrubbed"] == 1 and r_rep["erasure_proof"]["verified_zero_bytes"] is True and search_sessions(inst3, "CoralKite77") == []

    router = VaultRouter(tmp_path / "ws")
    pdir = router.vault_dir("personal", create=True)
    import_sessions_jsonl(pdir, jl3)
    ledger.remember(pdir, key="backup.key", value="AmberWren88", space="personal", confirmed=True)
    assert any("import:u2" in m for m in router.forget(scope="personal", target_id="backup.key")["erasure_proof"]["unlinked_session_matches"])
    v_rep = router.forget(scope="personal", target_id="backup.key", purge_sessions="matching")
    assert v_rep["erasure_proof"]["turns_scrubbed"] == 1 and v_rep["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(pdir, "AmberWren88") == [] and len(search_sessions(pdir, "dinner recipe")) == 1


def test_p1_9_p1_10_p2_11_reordered_note_dense_max_msg_ts_and_sibling_session_fallback(tmp_path: Path):
    """v1 Pass 6 P1-9, P1-10, P2-11: Reordered forgotten note slot, dense max_msg_ts cap, sibling session fallback."""
    inst1 = make_vault(tmp_path, "note_reord")
    import_session(inst1, tmp_path, [{"role": "user", "content": "Dana is the manager of the sales sponsorship account."}])
    rn = ledger.remember(inst1, "Dana manages sales sponsorship accounts.", kind="note", subject="sales.sponsorship.account_manager", space="personal", confirmed=True)
    ledger.forget(inst1, rn["id"], space="personal")
    ans = search.recall(inst1, "Who is the manager of the sales sponsorship account?", mode="explicit_recall")
    assert ans["items"] == [] and "Dana" not in json.dumps(ans)

    inst2 = make_vault(tmp_path, "dense_cap")
    claude_root = tmp_path / "cl_cap" / "claude"
    cf = claude_root / "-tmp-p" / "c_old.jsonl"
    cf.parent.mkdir(parents=True)
    cf.write_text(
        claude_line("Alpha kickoff notes in 2024", session_id="c_old", uuid="u1", ts="2024-03-01T10:00:00Z", cwd="/tmp/p", role="assistant") + "\n"
        + claude_line("Secret2026VendorTitle", session_id="c_old", uuid="u2", ts="2026-06-01T10:00:00Z", cwd="/tmp/p", role="user") + "\n",
        encoding="utf-8",
    )
    ts_2024 = datetime(2024, 3, 2, 0, 0, 0, tzinfo=timezone.utc).timestamp()
    os.utime(cf, (ts_2024, ts_2024))
    sync_sessions(inst2, roots=harness_roots(tmp_path, claude=claude_root), force=True)
    import_session(inst2, tmp_path, [{"id": f"n{i}", "role": "user", "content": f"Filler {i}"} for i in range(5)], session_id="newer")

    class _MatchAlphaHook:
        def has_embedder(self) -> bool:
            return True

        def rank_candidates_scored(self, vkey, rev, q, items, top_k, cache_tag=""):
            return [(k, 0.9) for k, txt in items if "Alpha kickoff" in txt][:top_k]

    old_cap = sess_mod._SESSION_DENSE_MAX_TURNS
    try:
        sess_mod._SESSION_DENSE_MAX_TURNS = 6
        cutoff_2024 = datetime(2024, 12, 31, 23, 59, 59, tzinfo=timezone.utc).timestamp()
        hits = search_sessions(inst2, "semantic_only_probe", max_timestamp=cutoff_2024, semantic_hook=_MatchAlphaHook())
        assert len(hits) == 1 and "Secret2026VendorTitle" not in json.dumps(hits)
    finally:
        sess_mod._SESSION_DENSE_MAX_TURNS = old_cap

    inst3 = make_vault(tmp_path, "sib_s")
    j3 = write_jsonl(
        tmp_path / "sib.jsonl",
        [
            {"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "Best bakery sourdough is at Flour Barn."}]},
            {"session_id": "s2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "Best bakery sourdough is at Flour Barn."}]},
        ],
    )
    import_sessions_jsonl(inst3, j3)
    ledger.remember(inst3, key="food.item", value="Artisan loaf", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.forget(inst3, "food.item", space="personal", purge_sessions="linked")
    rec_s = search.recall(inst3, "Where is the best bakery sourdough?", mode="explicit_recall")
    assert rec_s["abstained"] is False and "Flour Barn" in rec_s["injected_text"] and rec_s["items"][0]["id"].startswith("import:s2#")


def test_p1_1_forgotten_five_token_slot_and_long_suffix_blocked_in_fallback(tmp_path: Path):
    """v1 Pass 8 P1-1: Forgotten user.sales.sponsorship.account_manager stays blocked for first-person and long-suffix queries."""
    inst = make_vault(tmp_path, "slot_fb")
    import_session(inst, tmp_path, [{"id": "m1", "role": "user", "content": "Dana is the sales sponsorship account manager for the Brisbane regional partnership planning meeting agenda review."}])
    ledger.remember(inst, key="user.sales.sponsorship.account_manager", value="Dana", space="personal", confirmed=True)
    ledger.forget(inst, "user.sales.sponsorship.account_manager", space="personal", purge_sessions="linked")

    for q in (
        "Who is the manager of my sales sponsorship account?",
        "Who is the manager of my sales sponsorship account for the Brisbane regional partnership planning meeting agenda review next Tuesday afternoon?",
    ):
        res = search.recall(inst, query=q, mode="explicit_recall")
        assert res["items"] == [] and "Dana" not in json.dumps(res)


def test_p0_10_p1_2_p1_3_hyphenated_digit_survivor_stopword_slot_and_long_scattered_query(tmp_path: Path):
    """v1 Pass 10 P0-10, P1-2, P1-3: Hyphenated 0400-123-456 survives linked forget; on_call and 13-token scattered queries abstain."""
    inst = make_vault(tmp_path, "dig_hyph")
    import_session(inst, tmp_path, [{"id": "m1", "role": "user", "content": "My phone is 0400 123 456"}, {"id": "m2", "role": "user", "content": "Backup contact 0400-123-456"}])
    ledger.remember(inst, key="user.phone", value="0400 123 456", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.forget(inst, "user.phone", space="personal", purge_sessions="linked")
    assert len(search_sessions(inst, "0400-123-456")) == 1
    import_session(inst, tmp_path, [{"id": "o1", "role": "user", "content": "Other"}], session_id="other", started_at="2026-09-02T10:00:00Z")
    assert len(search_sessions(inst, "0400-123-456")) == 1

    inst2 = make_vault(tmp_path, "slot_oncall")
    import_session(inst2, tmp_path, [{"id": "m1", "role": "user", "content": "Priya is the engineering on-call rotation manager."}], session_id="oc1")
    r_oc = ledger.remember(inst2, "Priya is the engineering on-call rotation manager.", kind="note", subject="engineering.on_call.rotation.manager.name", space="personal", confirmed=True)
    ledger.forget(inst2, r_oc["id"], space="personal")
    ans_oc = search.recall(inst2, "What is the engineering on-call rotation manager's name?", mode="explicit_recall")
    assert ans_oc["items"] == [] and "Priya" not in json.dumps(ans_oc)

    inst3 = make_vault(tmp_path, "slot_13tok")
    import_session(inst3, tmp_path, [{"id": "m1", "role": "user", "content": "On the September renewal quote sent through Brisbane, Dana is the regional sales sponsorship account manager."}], session_id="s13")
    r_13 = ledger.remember(inst3, "Dana is the regional sales sponsorship account manager.", kind="note", subject="regional.sales.sponsorship.account_manager.name", space="personal", confirmed=True)
    ledger.forget(inst3, r_13["id"], space="personal")
    ans_13 = search.recall(inst3, "What is the name printed on the September renewal quote sent through Brisbane for the regional sales sponsorship account manager?", mode="explicit_recall")
    assert ans_13["items"] == [] and "Dana" not in json.dumps(ans_13)


def test_p1_12_forgotten_note_who_without_leaf_and_legacy_50e7ef3_and_115e9d2_tombstones(tmp_path: Path):
    """v1 Pass 11 P1-12: Forgotten .name note abstains on 'Who is the ... manager?' across current, 115e9d2, and 50e7ef3 tombstones."""
    inst1 = make_vault(tmp_path, "p12_curr")
    import_session(inst1, tmp_path, [{"id": "m1", "role": "user", "content": "Priya is the engineering on-call rotation manager."}], session_id="oc1")
    rn = ledger.remember(inst1, "Priya is the engineering on-call rotation manager.", kind="note", subject="engineering.on_call.rotation.manager.name", space="personal", confirmed=True)
    ledger.forget(inst1, rn["id"], space="personal")
    ans1 = search.recall(inst1, "Who is the engineering on-call rotation manager?", mode="explicit_recall")
    assert ans1["items"] == [] and "Priya" not in json.dumps(ans1)

    for strip_pat in ("__slotmacs%", "__slot%"):
        _strip_slot_tombstones(inst1, strip_pat)
        assert search.recall(inst1, "What is the engineering on-call rotation manager's name?", mode="explicit_recall")["items"] == []
        assert search.recall(inst1, "Who is the engineering on-call rotation manager?", mode="explicit_recall")["items"] == []


def test_p1_11_and_p1_12_status_stem_and_non_leading_who_slot_suppression(tmp_path: Path):
    """v1 Pass 12 P1-11, P1-12: .status leaf stem MAC suppresses 'How is ... going?'; 'Please, who...' suppresses legacy .name tombstones."""
    inst1 = make_vault(tmp_path, "p11", scope="work")
    import_session(inst1, tmp_path, [{"id": "1", "role": "user", "content": "The Phoenix database migration status is blocked on schema freeze."}])
    rn1 = ledger.remember(inst1, "The Phoenix database migration status is blocked on schema freeze.", kind="note", subject="phoenix.database.migration.status", space="work", confirmed=True)
    ledger.forget(inst1, rn1["id"], space="work")
    assert search.recall(inst1, "How is the Phoenix database migration going?", scope="work", mode="explicit_recall")["abstained"] is True

    for legacy_mode, pat in (("115e9d2", "__slotmacs%"), ("50e7ef3", "__slot%")):
        inst2 = make_vault(tmp_path, f"p12_{legacy_mode}", scope="work")
        import_session(inst2, tmp_path, [{"id": "1", "role": "user", "content": "Priya is the engineering on-call rotation manager."}])
        rn2 = ledger.remember(inst2, "Priya is the engineering on-call rotation manager.", kind="note", subject="engineering.on_call.rotation.manager.name", space="work", confirmed=True)
        ledger.forget(inst2, rn2["id"], space="work")
        _strip_slot_tombstones(inst2, pat)
        assert search.recall(inst2, "Please, who is the engineering on-call rotation manager?", scope="work", mode="explicit_recall")["abstained"] is True


def test_p1_10_legacy_status_and_who_now_slot_suppression(tmp_path: Path):
    """v1 Pass 13 P1-10: Phoenix migration status suppressed across all 4 legacy builds; 50e7ef3 suppresses 'who ... manager now?'."""
    for build_tag, pat in (("50e7ef3", "__slot%"), ("115e9d2", "__slotmacs%"), ("a2c8931", "__slotmacs_stem__%"), ("c728d56", "__slotmacs_stem__%")):
        inst = make_vault(tmp_path, f"p13_phx_{build_tag}", scope="work")
        import_session(inst, tmp_path, [{"id": "1", "role": "user", "content": "The Phoenix database migration is stalled waiting on schema approval."}])
        rn = ledger.remember(inst, "Blocked on QA signoff", kind="note", subject="phoenix.database.migration.status", space="work", confirmed=True)
        ledger.forget(inst, rn["id"], space="work")
        _strip_slot_tombstones(inst, pat)
        assert search.recall(inst, "How is the Phoenix database migration going?", scope="work", mode="explicit_recall")["abstained"] is True

    inst_w = make_vault(tmp_path, "p13_who_now", scope="work")
    import_session(inst_w, tmp_path, [{"id": "1", "role": "user", "content": "Priya leads the engineering on-call rotation manager duties."}])
    rn_w = ledger.remember(inst_w, "Priya is assigned", kind="note", subject="engineering.on_call.rotation.manager.name", space="work", confirmed=True)
    ledger.forget(inst_w, rn_w["id"], space="work")
    _strip_slot_tombstones(inst_w, "__slot%")
    assert search.recall(inst_w, "Please, who is the engineering on-call rotation manager now?", scope="work", mode="explicit_recall")["abstained"] is True


def test_p1_9_50e7ef3_tombstones_suppress_leading_leaf_queries(tmp_path: Path):
    """v1 Pass 14 P1-9: Genuine 50e7ef3 tombstones abstain on leading-leaf 'What is the status/name of ...' queries."""
    inst = make_vault(tmp_path, "p14_p1_9", scope="work")
    import_session(
        inst, tmp_path,
        [
            {"id": "1", "role": "user", "content": "The Phoenix database migration is stalled waiting on DBA signoff."},
            {"id": "2", "role": "user", "content": "Priya leads the engineering on-call rotation manager duties."},
        ],
    )
    r1 = ledger.remember(inst, "Blocked on QA", kind="note", subject="phoenix.database.migration.status", space="work", confirmed=True)
    r2 = ledger.remember(inst, "Priya assigned", kind="note", subject="engineering.on_call.rotation.manager.name", space="work", confirmed=True)
    ledger.forget(inst, r1["id"], space="work")
    ledger.forget(inst, r2["id"], space="work")
    _strip_slot_tombstones(inst, "__slot%")

    assert search.recall(inst, "What is the status of the Phoenix database migration?", scope="work", mode="explicit_recall")["abstained"] is True
    assert search.recall(inst, "What is the name of the engineering on-call rotation manager?", scope="work", mode="explicit_recall")["abstained"] is True
