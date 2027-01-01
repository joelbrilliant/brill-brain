"""Pass 19 hardening regression tests covering all 5 findings (4 P0, 1 P1) from Chad's Pass 19 review."""
from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

import pytest

from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import (
    get_session,
    import_sessions_jsonl,
    search_sessions,
    sessions_query,
    sync_sessions,
)


def _write_jsonl(path: Path, rows: list[dict]) -> Path:
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return path


def _remove_sessions_archive(inst: Path) -> None:
    for suf in ("", "-wal", "-shm"):
        p = inst / f"sessions.sqlite3{suf}"
        if p.exists():
            p.unlink()


def test_p0_1_unrelated_session_update_never_protects_reimported_legacy_z(tmp_path: Path):
    """P0-1: On 115e9d2/a2c8931/c728d56, forgetting a from [a:X,b:X], importing [z:X,b:X] with custom title, then updating unrelated s2 still purges z."""
    for legacy_kind in ("115e9d2", "a2c8931", "c728d56"):
        inst = tmp_path / f"p19_unrel_upd_{legacy_kind}"
        store.init_instance(inst, name=f"p19_unrel_upd_{legacy_kind}", scope="personal", record_sessions=True)
        j_ab = _write_jsonl(
            tmp_path / f"ab_{legacy_kind}.jsonl",
            [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "a", "role": "user", "content": "Legacy secret IndigoFjord19"},
                {"id": "b", "role": "user", "content": "Legacy secret IndigoFjord19"},
            ]}],
        )
        import_sessions_jsonl(inst, j_ab)
        ledger.remember(inst, key="fjord.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
        ledger.forget(inst, "fjord.a", space="personal")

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

        # Simulate pre-upgrade legacy import of [z:X, b:X] with custom title FOLLOWED by importing & updating unrelated s2!
        seed = tmp_path / f"seed_s2_{legacy_kind}"
        store.init_instance(seed, name=f"seed_s2_{legacy_kind}", scope="personal", record_sessions=True)
        j_zb_ct = _write_jsonl(
            tmp_path / f"zb_ct_{legacy_kind}.jsonl",
            [{"session_id": "s1", "title": "Custom PreUpgrade Title", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "z", "role": "user", "content": "Legacy secret IndigoFjord19"},
                {"id": "b", "role": "user", "content": "Legacy secret IndigoFjord19"},
            ]}],
        )
        import_sessions_jsonl(seed, j_zb_ct)
        j_s2_v1 = _write_jsonl(
            tmp_path / f"s2_v1_{legacy_kind}.jsonl",
            [{"session_id": "s2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "o1", "role": "user", "content": "Unrelated v1"}]}],
        )
        j_s2_v2 = _write_jsonl(
            tmp_path / f"s2_v2_{legacy_kind}.jsonl",
            [{"session_id": "s2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "o1", "role": "user", "content": "Unrelated v2"}]}],
        )
        import_sessions_jsonl(seed, j_s2_v1)
        import_sessions_jsonl(seed, j_s2_v2)

        _remove_sessions_archive(inst)
        shutil.copy2(seed / "sessions.sqlite3", inst / "sessions.sqlite3")
        scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
        scon.execute("DELETE FROM reconciled_tombstones")
        scon.execute("DELETE FROM maintenance_state WHERE key = 'vault_hmac_key'")
        scon.execute("UPDATE sessions SET title = 'Legacy secret IndigoFjord19' WHERE id = 'import:s1'")
        scon.execute(
            "INSERT OR REPLACE INTO forgotten_messages (session_fk, msg_key, content_sha256, forgotten_at) VALUES ('import:s1', 'a', '_sibling_kept_', '2026-09-02T00:00:00Z')"
        )
        scon.commit()
        scon.close()

        j_s3 = _write_jsonl(
            tmp_path / f"s3_{legacy_kind}.jsonl",
            [{"session_id": "s3", "started_at": "2026-09-03T10:00:00Z", "messages": [{"id": "p1", "role": "user", "content": "Trigger upgrade"}]}],
        )
        import_sessions_jsonl(inst, j_s3)
        rows = sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"]
        assert rows == [{"msg_key": "b"}], f"{legacy_kind} protected z after unrelated s2 update: {rows}"

        _remove_sessions_archive(inst)
        import_sessions_jsonl(inst, j_zb_ct)
        rows2 = sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"]
        assert rows2 == [{"msg_key": "b"}], f"{legacy_kind} protected z on ledger-only replay: {rows2}"


def test_p0_2_legacy_edited_promoted_sibling_preserves_new_sibling_c(tmp_path: Path):
    """P0-2: On a2c8931/c728d56, promote a from [b:X,a:X], import [b:Y,c:X,a:X], forget a, upgrade -> BOTH b:Y and c:X survive."""
    for legacy_kind in ("a2c8931", "c728d56"):
        inst = tmp_path / f"p19_edit_b_{legacy_kind}"
        store.init_instance(inst, name=f"p19_edit_b_{legacy_kind}", scope="personal", record_sessions=True)
        j_ba = _write_jsonl(
            tmp_path / f"p19_ba_{legacy_kind}.jsonl",
            [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "b", "role": "user", "content": "Shared text TopazCove29"},
                {"id": "a", "role": "user", "content": "Shared text TopazCove29"},
            ]}],
        )
        import_sessions_jsonl(inst, j_ba)
        ledger.remember(inst, key="cove.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#2")

        j_byca = _write_jsonl(
            tmp_path / f"p19_byca_{legacy_kind}.jsonl",
            [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "b", "role": "user", "content": "Edited sibling note AmberLeaf29"},
                {"id": "c", "role": "user", "content": "Shared text TopazCove29"},
                {"id": "a", "role": "user", "content": "Shared text TopazCove29"},
            ]}],
        )
        import_sessions_jsonl(inst, j_byca)
        ledger.forget(inst, "cove.a", space="personal")

        # Rewrite to exact a2c8931/c728d56 post-forget state (|sib:h8(b) only, content_sha256='', _sibling_kept_)
        from brill_brain.sessions.store import _msg_key_h8

        lcon = store.connect_rw(inst)
        try:
            row = lcon.execute("SELECT id, target_id FROM content_tombstones WHERE target_type = 'session'").fetchone()
            base_tid = str(row["target_id"]).split("|", 1)[0]
            lcon.execute(
                "UPDATE content_tombstones SET target_id = ?, content_sha256 = '' WHERE id = ?",
                (f"{base_tid}|sib:{_msg_key_h8('b')}", int(row["id"])),
            )
            lcon.commit()
        finally:
            lcon.close()
        scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
        scon.execute("DELETE FROM reconciled_tombstones")
        scon.execute("UPDATE forgotten_messages SET content_sha256 = '_sibling_kept_' WHERE msg_key = 'a'")
        scon.commit()
        scon.close()

        j_other = _write_jsonl(
            tmp_path / f"p19_other_{legacy_kind}.jsonl",
            [{"session_id": "s2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "o1", "role": "user", "content": "Other"}]}],
        )
        import_sessions_jsonl(inst, j_other)
        rows = sessions_query(inst, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1' ORDER BY msg_key")["rows"]
        assert rows == [{"msg_key": "b"}, {"msg_key": "c"}], f"{legacy_kind} deleted surviving c: {rows}"


def test_p0_3_and_p0_4_keyless_setup_rerun_and_key_mismatch_fail_closed(tmp_path: Path):
    """P0-3: Legacy keyless archive + keyless ledger + rerun setup fails closed (never invents replacement key); P0-4: adopts saved archive key on setup & fails closed on forced mismatch."""
    # P0-3: 96eeaa1-shaped scrubbed archive (has keyed title_hashes, NO vault_hmac_key in sessions.sqlite3) + keyless pre-forget ledger + rerun setup!
    inst3 = tmp_path / "p19_legacy_keyless"
    store.init_instance(inst3, name="p19_legacy_keyless", scope="personal", record_sessions=True)
    j3 = _write_jsonl(
        tmp_path / "p19_j3.jsonl",
        [{"session_id": "s1", "title": "Project QuartzKeyless39", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "b", "role": "user", "content": "Weekly checklist"},
        ]}],
    )
    import_sessions_jsonl(inst3, j3)
    ledger.remember(inst3, key="proj.k", value="QuartzKeyless39", space="personal", confirmed=True)
    pre_ledger3 = tmp_path / "pre_ledger3.sqlite3"
    shutil.copy2(inst3 / "brain.sqlite3", pre_ledger3)
    ledger.forget(inst3, "proj.k", space="personal", purge_sessions="matching")

    # Strip vault_hmac_key from BOTH pre_ledger3 (pre-key 96eeaa1 ledger) AND sessions.sqlite3 (96eeaa1 archive)
    for dbp in (pre_ledger3, inst3 / "sessions.sqlite3"):
        c = sqlite3.connect(str(dbp))
        c.execute("DELETE FROM maintenance_state WHERE key = 'vault_hmac_key'")
        c.commit()
        c.close()
    for suf in ("", "-wal", "-shm"):
        p = inst3 / f"brain.sqlite3{suf}"
        if p.exists():
            p.unlink()
    shutil.copy2(pre_ledger3, inst3 / "brain.sqlite3")

    # Rerun setup -> MUST NOT invent a replacement random key!
    store.init_instance(inst3, name="p19_legacy_keyless", scope="personal", record_sessions=True, exist_ok=True)
    lcon3 = store.connect_ro(inst3)
    try:
        assert store.read_vault_hmac_key(lcon3) is None
    finally:
        lcon3.close()
    # Sync, search, get_session, SQL MUST fail closed with StoreError!
    absent = tmp_path / "absent"
    roots = SessionRoots(claude_root=absent, codex_root=absent, grok_root=absent, hermes_db=absent / "x.db", antigravity_root=absent)
    with pytest.raises(store.StoreError):
        sync_sessions(inst3, roots=roots, force=True)
    with pytest.raises(store.StoreError):
        search_sessions(inst3, "checklist")
    with pytest.raises(store.StoreError):
        sessions_query(inst3, "SELECT id FROM sessions")

    # P0-4 (a): Pre-key 50e7ef3 ledger beside 070a9d2 archive (HAS vault_hmac_key) + rerun setup -> ADOPTS archive key and blocks z:X!
    inst4 = tmp_path / "p19_adopt_key"
    store.init_instance(inst4, name="p19_adopt_key", scope="personal", record_sessions=True)
    j4 = _write_jsonl(
        tmp_path / "p19_j4.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "a", "role": "user", "content": "Secret phrase CobaltPass49"},
            {"id": "b", "role": "user", "content": "Unrelated dinner plan"},
        ]}],
    )
    import_sessions_jsonl(inst4, j4)
    ledger.remember(inst4, key="pass.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    pre_ledger4 = tmp_path / "pre_ledger4.sqlite3"
    shutil.copy2(inst4 / "brain.sqlite3", pre_ledger4)
    ledger.forget(inst4, "pass.a", space="personal")

    # Strip vault_hmac_key from pre_ledger4 (simulating pre-key 50e7ef3 ledger), keep 070a9d2 archive key
    c4 = sqlite3.connect(str(pre_ledger4))
    c4.execute("DELETE FROM maintenance_state WHERE key = 'vault_hmac_key'")
    c4.commit()
    c4.close()
    for suf in ("", "-wal", "-shm"):
        p = inst4 / f"brain.sqlite3{suf}"
        if p.exists():
            p.unlink()
    shutil.copy2(pre_ledger4, inst4 / "brain.sqlite3")

    store.init_instance(inst4, name="p19_adopt_key", scope="personal", record_sessions=True, exist_ok=True)
    j4_zb = _write_jsonl(
        tmp_path / "p19_j4_zb.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "z", "role": "user", "content": "Secret phrase CobaltPass49"},
            {"id": "b", "role": "user", "content": "Unrelated dinner plan"},
        ]}],
    )
    res4 = import_sessions_jsonl(inst4, j4_zb)
    assert res4["ledger_sync_complete"] is True
    assert search_sessions(inst4, "CobaltPass49") == []
    assert sessions_query(inst4, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"] == [{"msg_key": "b"}]

    # P0-4 (b): Forced conflicting key in brain.sqlite3 -> fails closed across import, search, get_session, and SQL!
    c_mis = sqlite3.connect(str(inst4 / "brain.sqlite3"))
    c_mis.execute("UPDATE maintenance_state SET value = ? WHERE key = 'vault_hmac_key'", ("00" * 32,))
    c_mis.commit()
    c_mis.close()
    with pytest.raises(store.StoreError):
        import_sessions_jsonl(inst4, j4_zb)
    with pytest.raises(store.StoreError):
        search_sessions(inst4, "CobaltPass49")
    with pytest.raises(store.StoreError):
        get_session(inst4, "import:s1")
    with pytest.raises(store.StoreError):
        sessions_query(inst4, "SELECT content FROM messages")


def test_p1_1_short_names_may_and_will_scrubbed_from_custom_titles(tmp_path: Path):
    """P1-1: Short names like 'May' and 'Will' (which overlap modal verbs) scrub cleanly from custom titles."""
    for person in ("May", "Will"):
        inst = tmp_path / f"p19_name_{person.lower()}"
        store.init_instance(inst, name=f"p19_name_{person.lower()}", scope="personal", record_sessions=True)
        j = _write_jsonl(
            tmp_path / f"name_{person.lower()}.jsonl",
            [{"session_id": "s1", "title": f"Contact name: {person}", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "a", "role": "user", "content": f"Primary contact is {person}"},
                {"id": "b", "role": "user", "content": "Contact name list"},
            ]}],
        )
        import_sessions_jsonl(inst, j)
        ledger.remember(inst, key="ops.contact", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
        fgt = ledger.forget(inst, "ops.contact", space="personal")
        assert fgt["erasure_proof"]["verified_zero_bytes"] is True
        assert person not in json.dumps(get_session(inst, "import:s1"))
        assert person.encode("utf-8") not in (inst / "sessions.sqlite3").read_bytes()
