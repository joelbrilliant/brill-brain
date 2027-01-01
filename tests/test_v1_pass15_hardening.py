"""Pass 15 hardening regression tests covering the 3 additional defects surfaced during Pass 15 verification."""
from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

import pytest

from brill_brain import ledger, search, store
from brill_brain.sessions.store import (
    get_session,
    import_sessions_jsonl,
    search_sessions,
    sessions_query,
)


def _write_jsonl(path: Path, rows: list[dict]) -> Path:
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return path


def _remove_sessions_archive(inst: Path) -> None:
    for suf in ("", "-wal", "-shm"):
        p = inst / f"sessions.sqlite3{suf}"
        if p.exists():
            p.unlink()


class _StubDenseHook:
    def has_embedder(self) -> bool:
        return True

    def rank_candidates_scored(self, vault_key, rev, query, items, top_k, cache_tag=None):
        return [(cid, 0.91) for cid, _txt in items[:top_k]]


def test_pass15_edited_legacy_turn_never_resurrects_original_text(tmp_path: Path):
    """Defect 1: Editing a forgotten legacy empty-hash turn (a:Y) must NOT allow original text X to return under renamed key z."""
    for legacy_kind in ("115e9d2", "a2c8931", "c728d56"):
        inst = tmp_path / f"p15_edit_leg_{legacy_kind}"
        store.init_instance(inst, name=f"p15_edit_leg_{legacy_kind}", scope="personal", record_sessions=True)
        j_ab = _write_jsonl(
            tmp_path / f"ab_{legacy_kind}.jsonl",
            [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "a", "role": "user", "content": "Original secret CypressBay19"},
                {"id": "b", "role": "user", "content": "Original secret CypressBay19"},
            ]}],
        )
        import_sessions_jsonl(inst, j_ab)
        ledger.remember(inst, key="bay.code", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
        ledger.forget(inst, "bay.code", space="personal")

        # Rewrite ledger to exact legacy build empty-hash state
        lcon = store.connect_rw(inst)
        try:
            row = lcon.execute("SELECT id, target_id FROM content_tombstones WHERE target_type = 'session'").fetchone()
            if legacy_kind == "115e9d2":
                bare_tid = str(row["target_id"]).split("|", 1)[0]
                lcon.execute("UPDATE content_tombstones SET target_id = ?, content_sha256 = '' WHERE id = ?", (bare_tid, int(row["id"])))
            else:
                lcon.execute("UPDATE content_tombstones SET content_sha256 = '' WHERE id = ?", (int(row["id"]),))
            lcon.commit()
        finally:
            lcon.close()

        # Ledger-only restore, then import edited [a:Y] (which populates hashes with H(Y) only!)
        _remove_sessions_archive(inst)
        j_ay = _write_jsonl(
            tmp_path / f"ay_{legacy_kind}.jsonl",
            [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "a", "role": "user", "content": "Edited secret AlderPeak29"},
                {"id": "keep", "role": "user", "content": "Unrelated lunch note"},
            ]}],
        )
        import_sessions_jsonl(inst, j_ay)
        assert search_sessions(inst, "AlderPeak29") == []

        # Now import original text X under renamed key z (without a!) -> MUST NOT resurrect CypressBay19!
        j_zx = _write_jsonl(
            tmp_path / f"zx_{legacy_kind}.jsonl",
            [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "z", "role": "user", "content": "Original secret CypressBay19"},
                {"id": "keep", "role": "user", "content": "Unrelated lunch note"},
            ]}],
        )
        import_sessions_jsonl(inst, j_zx)
        assert search_sessions(inst, "CypressBay19") == [], f"{legacy_kind} resurrected original X after a:Y edit"

        # And on a2c8931/c728d56, importing [z:X, b:X] must still suppress z:X while preserving sibling b:X!
        if legacy_kind in ("a2c8931", "c728d56"):
            j_zxb = _write_jsonl(
                tmp_path / f"zxb_{legacy_kind}.jsonl",
                [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
                    {"id": "z", "role": "user", "content": "Original secret CypressBay19"},
                    {"id": "b", "role": "user", "content": "Original secret CypressBay19"},
                ]}],
            )
            import_sessions_jsonl(inst, j_zxb)
            rows = sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"]
            assert rows == [{"msg_key": "b"}], f"{legacy_kind} failed to keep b and drop z: {rows}"


def test_pass15_legacy_upgrade_preserves_multiple_surviving_siblings(tmp_path: Path):
    """Defect 2: Upgrading a legacy 115e9d2/a2c8931/c728d56 vault with TWO surviving siblings [b:X, c:X] preserves BOTH."""
    for legacy_kind in ("115e9d2", "a2c8931", "c728d56"):
        inst = tmp_path / f"p15_multi_sib_{legacy_kind}"
        store.init_instance(inst, name=f"p15_multi_sib_{legacy_kind}", scope="personal", record_sessions=True)
        j_abc = _write_jsonl(
            tmp_path / f"abc_{legacy_kind}.jsonl",
            [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "a", "role": "user", "content": "Shared phrase MapleHarbor39"},
                {"id": "b", "role": "user", "content": "Shared phrase MapleHarbor39"},
                {"id": "c", "role": "user", "content": "Shared phrase MapleHarbor39"},
            ]}],
        )
        import_sessions_jsonl(inst, j_abc)
        ledger.remember(inst, key="harbor.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
        ledger.forget(inst, "harbor.a", space="personal")

        # Rewrite DBs to exact live post-forget legacy state:
        # - sessions.sqlite3 has [b:X, c:X] surviving and forgotten_messages(s1, 'a', '_sibling_kept_'), no reconciled_tombstones
        # - brain.sqlite3 has content_sha256='', and on 115e9d2 no |sib:, on a2c8931 only partial |sib:h8(b) (c added post-promotion)
        lcon = store.connect_rw(inst)
        try:
            row = lcon.execute("SELECT id, target_id FROM content_tombstones WHERE target_type = 'session'").fetchone()
            base_tid = str(row["target_id"]).split("|", 1)[0]
            if legacy_kind == "115e9d2":
                new_tid = base_tid
            elif legacy_kind == "a2c8931":
                from brill_brain.sessions.store import _msg_key_h8
                new_tid = f"{base_tid}|sib:{_msg_key_h8('b')}"
            else:
                new_tid = str(row["target_id"])
            lcon.execute("UPDATE content_tombstones SET target_id = ?, content_sha256 = '' WHERE id = ?", (new_tid, int(row["id"])))
            lcon.commit()
        finally:
            lcon.close()
        scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
        scon.execute("DELETE FROM reconciled_tombstones")
        scon.execute("UPDATE forgotten_messages SET content_sha256 = '_sibling_kept_' WHERE msg_key = 'a'")
        scon.commit()
        scon.close()

        # Unrelated import triggers upgrade migration -> BOTH b and c MUST survive!
        j_other = _write_jsonl(
            tmp_path / f"other_{legacy_kind}.jsonl",
            [{"session_id": "s2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "o1", "role": "user", "content": "Other"}]}],
        )
        import_sessions_jsonl(inst, j_other)
        rows = sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1' ORDER BY msg_key")["rows"]
        assert rows == [{"msg_key": "b"}, {"msg_key": "c"}], f"{legacy_kind} deleted a surviving sibling: {rows}"

        # And a subsequent import of [z:X, b:X, c:X] MUST drop z and keep BOTH b and c!
        j_zbc = _write_jsonl(
            tmp_path / f"zbc_{legacy_kind}.jsonl",
            [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "z", "role": "user", "content": "Shared phrase MapleHarbor39"},
                {"id": "b", "role": "user", "content": "Shared phrase MapleHarbor39"},
                {"id": "c", "role": "user", "content": "Shared phrase MapleHarbor39"},
            ]}],
        )
        import_sessions_jsonl(inst, j_zbc)
        rows2 = sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1' ORDER BY msg_key")["rows"]
        assert rows2 == [{"msg_key": "b"}, {"msg_key": "c"}], f"{legacy_kind} failed on [z,b,c]: {rows2}"


def test_pass15_restored_custom_title_caught_when_linked_turn_missing(tmp_path: Path):
    """Defect 3: Restoring a custom title 'Launch code: UmberOrchid' when the linked turn is absent MUST NOT leak it."""
    for with_lock_retry in (False, True):
        inst = tmp_path / f"p15_ct_missing_{int(with_lock_retry)}"
        store.init_instance(inst, name=f"p15_ct_missing_{int(with_lock_retry)}", scope="personal", record_sessions=True)
        j1 = _write_jsonl(
            tmp_path / f"ct1_{int(with_lock_retry)}.jsonl",
            [{"session_id": "s1", "title": "Launch code: UmberOrchid", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "a", "role": "user", "content": "The launch code is UmberOrchid"},
                {"id": "b", "role": "user", "content": "launch code"},
            ]}],
        )
        import_sessions_jsonl(inst, j1)
        ledger.remember(inst, key="ops.code", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")

        if with_lock_retry:
            locker = sqlite3.connect(str(inst / "sessions.sqlite3"), isolation_level=None)
            try:
                locker.execute("BEGIN EXCLUSIVE")
                f1 = ledger.forget(inst, "ops.code", space="personal")
                assert f1["erasure_proof"]["verified_zero_bytes"] is False
            finally:
                locker.execute("ROLLBACK")
                locker.close()
            f2 = ledger.forget(inst, "ops.code", space="personal")
            assert f2["erasure_proof"]["verified_zero_bytes"] is True
        else:
            fgt = ledger.forget(inst, "ops.code", space="personal")
            assert fgt["erasure_proof"]["verified_zero_bytes"] is True

        # Build a partial restored archive where linked turn `a` IS MISSING — ONLY `b` + old custom title survive!
        seed = tmp_path / f"seed_partial_{int(with_lock_retry)}"
        store.init_instance(seed, name=f"seed_partial_{int(with_lock_retry)}", scope="personal", record_sessions=True)
        j_only_b = _write_jsonl(
            tmp_path / f"only_b_{int(with_lock_retry)}.jsonl",
            [{"session_id": "s1", "title": "Launch code: UmberOrchid", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "b", "role": "user", "content": "launch code"},
            ]}],
        )
        import_sessions_jsonl(seed, j_only_b)
        _remove_sessions_archive(inst)
        shutil.copy2(seed / "sessions.sqlite3", inst / "sessions.sqlite3")

        # Before purge: FTS, dense, get_session, explicit recall MUST ALL hide UmberOrchid, and sessions_query MUST block!
        hits_fts = search_sessions(inst, "launch code")
        assert hits_fts and "UmberOrchid" not in hits_fts[0]["title"]
        hits_dense = search_sessions(inst, "launch code", semantic_hook=_StubDenseHook())
        assert hits_dense and "UmberOrchid" not in hits_dense[0]["title"]
        gs = get_session(inst, "import:s1")
        assert gs["found"] is True and "UmberOrchid" not in gs["item"]["title"]
        rec = search.recall(inst, "launch code", mode="explicit_recall")
        assert "UmberOrchid" not in json.dumps(rec)
        with pytest.raises(RuntimeError):
            sessions_query(inst, "SELECT title FROM sessions")

        # Purge via unrelated import -> custom title MUST be scrubbed from DB and disk!
        j_other = _write_jsonl(
            tmp_path / f"other_ct_{int(with_lock_retry)}.jsonl",
            [{"session_id": "s2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "o1", "role": "user", "content": "Other"}]}],
        )
        import_sessions_jsonl(inst, j_other)
        assert "UmberOrchid" not in json.dumps(sessions_query(inst, "SELECT title FROM sessions"))
        assert b"UmberOrchid" not in (inst / "sessions.sqlite3").read_bytes()
