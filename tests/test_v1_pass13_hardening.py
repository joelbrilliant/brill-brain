"""Pass 13 hardening regression tests covering all 10 findings (9 P0, 1 P1) from Chad's Pass 13 audit."""
from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

import pytest

from brill_brain import ledger, search, store, truth
from brill_brain.config import ConfigError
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


class _StubDenseHook:
    def has_embedder(self) -> bool:
        return True

    def rank_candidates_scored(self, vault_key, rev, query, items, top_k, cache_tag=None):
        return [(cid, 0.91) for cid, _txt in items[:top_k]]


def test_p0_1_forgotten_title_never_leaks_when_short_survivor_is_substring(tmp_path: Path):
    """P0-1: Forget 'a: The launch code is UmberOrchid' alongside 'b: launch code'; restore archive -> title NEVER leaks before or after purge!"""
    inst = tmp_path / "p13_title"
    store.init_instance(inst, name="p13_title", scope="personal", record_sessions=True)
    j1 = _write_jsonl(
        tmp_path / "t1.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "a", "role": "user", "content": "The launch code is UmberOrchid"},
            {"id": "b", "role": "user", "content": "launch code"},
        ]}],
    )
    import_sessions_jsonl(inst, j1)
    snap = tmp_path / "snap_title.sqlite3"
    shutil.copy2(inst / "sessions.sqlite3", snap)

    ledger.remember(inst, key="ops.code", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.forget(inst, "ops.code", space="personal")

    # Restore pre-forget archive!
    _remove_sessions_archive(inst)
    shutil.copy2(snap, inst / "sessions.sqlite3")

    # Before purge: search, dense search, get_session, and explicit recall must ALL hide 'UmberOrchid' in title!
    hits_fts = search_sessions(inst, "launch code")
    assert hits_fts and "UmberOrchid" not in hits_fts[0]["title"]
    hits_dense = search_sessions(inst, "launch code", semantic_hook=_StubDenseHook())
    assert hits_dense and "UmberOrchid" not in hits_dense[0]["title"]
    gs = get_session(inst, "import:s1")
    assert gs["found"] is True and "UmberOrchid" not in gs["item"]["title"]
    rec = search.recall(inst, "launch code", mode="explicit_recall")
    assert "UmberOrchid" not in json.dumps(rec)

    # After unrelated import purges a: title on disk MUST also be scrubbed!
    j_other = _write_jsonl(
        tmp_path / "other.jsonl",
        [{"session_id": "s2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "o1", "role": "user", "content": "Other"}]}],
    )
    import_sessions_jsonl(inst, j_other)
    hits_after = search_sessions(inst, "launch code")
    assert hits_after and "UmberOrchid" not in hits_after[0]["title"]
    assert b"UmberOrchid" not in (inst / "sessions.sqlite3").read_bytes()


def test_p0_2_to_p0_5_legacy_sibling_legacy_alias_immediate_ledger_mirror_and_edited_import_hash(tmp_path: Path):
    """P0-2..P0-5: Legacy sibling hash recovery, legacy alias fold, immediate ledger durability, and edited-turn hash capture."""
    # P0-2: Legacy 115e9d2 / a2c8931 / c728d56 sibling tombstone (content_sha256='', _sibling_kept_) blocks [z, b] resurrection!
    for legacy_kind in ("115e9d2", "c728d56"):
        inst2 = tmp_path / f"p13_leg_sib_{legacy_kind}"
        store.init_instance(inst2, name=f"p13_leg_sib_{legacy_kind}", scope="personal", record_sessions=True)
        j_ab = _write_jsonl(
            tmp_path / f"ab_{legacy_kind}.jsonl",
            [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "a", "role": "user", "content": "Phrase ObsidianBay22"},
                {"id": "b", "role": "user", "content": "Phrase ObsidianBay22"},
            ]}],
        )
        import_sessions_jsonl(inst2, j_ab)
        ledger.remember(inst2, key="bay.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
        ledger.forget(inst2, "bay.a", space="personal")

        # Rewrite DBs to exact legacy build state (empty content_sha256, _sibling_kept_, no reconciled_tombstones)!
        lcon = store.connect_rw(inst2)
        try:
            if legacy_kind == "115e9d2":
                # Strip |sib: too (115e9d2 only stored sid#key:a@h12)
                row = lcon.execute("SELECT id, target_id FROM content_tombstones WHERE target_type = 'session'").fetchone()
                bare_tid = str(row["target_id"]).split("|", 1)[0]
                lcon.execute("UPDATE content_tombstones SET target_id = ?, content_sha256 = '' WHERE id = ?", (bare_tid, int(row["id"])))
            else:
                lcon.execute("UPDATE content_tombstones SET content_sha256 = '' WHERE target_type = 'session'")
            lcon.commit()
        finally:
            lcon.close()
        scon = sqlite3.connect(str(inst2 / "sessions.sqlite3"))
        scon.execute("DELETE FROM reconciled_tombstones")
        scon.execute("UPDATE forgotten_messages SET content_sha256 = '_sibling_kept_' WHERE msg_key = 'a'")
        scon.commit()
        scon.close()

        j_zb = _write_jsonl(
            tmp_path / f"zb_{legacy_kind}.jsonl",
            [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "z", "role": "user", "content": "Phrase ObsidianBay22"},
                {"id": "b", "role": "user", "content": "Phrase ObsidianBay22"},
            ]}],
        )
        import_sessions_jsonl(inst2, j_zb)
        assert sessions_query(inst2, "SELECT msg_key FROM messages")["rows"] == [{"msg_key": "b"}]

    # P0-3: Legacy 115e9d2 / a2c8931 renamed alias (two rows: a@h12 + bare b with same hash & forgotten_at) preserves c in [b, c]!
    inst3 = tmp_path / "p13_leg_alias"
    store.init_instance(inst3, name="p13_leg_alias", scope="personal", record_sessions=True)
    j3_a = _write_jsonl(
        tmp_path / "p13_a.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a", "role": "user", "content": "Phrase GarnetCove33"}]}],
    )
    import_sessions_jsonl(inst3, j3_a)
    ledger.remember(inst3, key="cove.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    j3_b = _write_jsonl(
        tmp_path / "p13_b.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "b", "role": "user", "content": "Phrase GarnetCove33"}]}],
    )
    import_sessions_jsonl(inst3, j3_b)
    ledger.forget(inst3, "cove.a", space="personal")

    # Simulate exact 115e9d2 / a2c8931 two-row schema (a@h12 without |akh: + separate bare b row with same hash & forgotten_at)!
    lcon3 = store.connect_rw(inst3)
    try:
        row3 = lcon3.execute("SELECT id, space, target_id, content_sha256, reason_code, actor, forgotten_at FROM content_tombstones WHERE target_type = 'session'").fetchone()
        base_a = str(row3["target_id"]).split("|", 1)[0]
        lcon3.execute("UPDATE content_tombstones SET target_id = ? WHERE id = ?", (base_a, int(row3["id"])))
        lcon3.execute(
            "INSERT INTO content_tombstones (space, target_type, target_id, content_sha256, subject_hash, reason_code, actor, forgotten_at) VALUES (?, 'session', 'import:s1#key:b', ?, NULL, ?, ?, ?)",
            (row3["space"], row3["content_sha256"], row3["reason_code"], row3["actor"], row3["forgotten_at"]),
        )
        lcon3.commit()
    finally:
        lcon3.close()
    scon3 = sqlite3.connect(str(inst3 / "sessions.sqlite3"))
    scon3.execute("DELETE FROM reconciled_tombstones")
    scon3.commit()
    scon3.close()

    j3_bc = _write_jsonl(
        tmp_path / "p13_bc.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "b", "role": "user", "content": "Phrase GarnetCove33"},
            {"id": "c", "role": "user", "content": "Phrase GarnetCove33"},
        ]}],
    )
    import_sessions_jsonl(inst3, j3_bc)
    assert sessions_query(inst3, "SELECT msg_key FROM messages")["rows"] == [{"msg_key": "c"}]

    # P0-4: Forget a, import [z, c] (NO subsequent forget!), restore ledger only, import [c, z] -> z dropped, c survives!
    inst4 = tmp_path / "p13_dur"
    store.init_instance(inst4, name="p13_dur", scope="personal", record_sessions=True)
    j4_a = _write_jsonl(
        tmp_path / "p13_4a.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a", "role": "user", "content": "Phrase TopazHarbor44"}]}],
    )
    import_sessions_jsonl(inst4, j4_a)
    ledger.remember(inst4, key="harb.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.forget(inst4, "harb.a", space="personal")
    j4_zc = _write_jsonl(
        tmp_path / "p13_4zc.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "z", "role": "user", "content": "Phrase TopazHarbor44"},
            {"id": "c", "role": "user", "content": "Phrase TopazHarbor44"},
        ]}],
    )
    import_sessions_jsonl(inst4, j4_zc)
    assert sessions_query(inst4, "SELECT msg_key FROM messages")["rows"] == [{"msg_key": "c"}]
    # Ledger-only restore immediately (NO second forget!)
    _remove_sessions_archive(inst4)
    j4_cz = _write_jsonl(
        tmp_path / "p13_4cz.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "c", "role": "user", "content": "Phrase TopazHarbor44"},
            {"id": "z", "role": "user", "content": "Phrase TopazHarbor44"},
        ]}],
    )
    import_sessions_jsonl(inst4, j4_cz)
    assert sessions_query(inst4, "SELECT msg_key FROM messages")["rows"] == [{"msg_key": "c"}]

    # P0-5: Forget a:X, import a:X plus details, then import z:X plus details -> z MUST be blocked (even after ledger-only restore)!
    inst5 = tmp_path / "p13_ed"
    store.init_instance(inst5, name="p13_ed", scope="personal", record_sessions=True)
    j5_1 = _write_jsonl(
        tmp_path / "p13_51.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a", "role": "user", "content": "Draft CrimsonCliff55"}]}],
    )
    import_sessions_jsonl(inst5, j5_1)
    ledger.remember(inst5, key="cliff.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.forget(inst5, "cliff.a", space="personal")
    j5_2 = _write_jsonl(
        tmp_path / "p13_52.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a", "role": "user", "content": "Draft CrimsonCliff55 plus extra secret details"}]}],
    )
    import_sessions_jsonl(inst5, j5_2)
    j5_3 = _write_jsonl(
        tmp_path / "p13_53.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "z", "role": "user", "content": "Draft CrimsonCliff55 plus extra secret details"}]}],
    )
    import_sessions_jsonl(inst5, j5_3)
    assert search_sessions(inst5, "CrimsonCliff55") == []
    _remove_sessions_archive(inst5)
    import_sessions_jsonl(inst5, j5_3)
    assert search_sessions(inst5, "CrimsonCliff55") == []


def test_p0_6_toml_and_json_unicode_escaped_canaries_fail_verification(tmp_path: Path):
    """P0-6: TOML \\u002d and JSON \\u002d escapes in brain.toml and .deadletter.jsonl MUST fail verification."""
    # TOML unicode escape
    inst1 = tmp_path / "p13_toml_u"
    store.init_instance(inst1, name="p13_toml_u", scope="personal", record_sessions=True)
    ledger.remember(inst1, key="user.phone", value="0400 123 456", space="personal", confirmed=True)
    tp = inst1 / "brain.toml"
    tp.write_text(tp.read_text(encoding="utf-8") + '\nclaude_root = "/clients/0400\\u002d123\\u002d456"\n', encoding="utf-8")
    fgt1 = ledger.forget(inst1, "user.phone", space="personal", purge_sessions="matching")
    assert fgt1["erasure_proof"]["verified_zero_bytes"] is False
    assert "brain.toml" in fgt1["erasure_proof"]["residual_files"]

    # JSONL unicode escape
    inst2 = tmp_path / "p13_json_u"
    store.init_instance(inst2, name="p13_json_u", scope="personal", record_sessions=True)
    ledger.remember(inst2, key="user.phone", value="0400 123 456", space="personal", confirmed=True)
    (inst2 / ".deadletter.jsonl").write_text('{"note": "0400\\u002d123\\u002d456"}\n', encoding="utf-8")
    fgt2 = ledger.forget(inst2, "user.phone", space="personal", purge_sessions="matching")
    assert fgt2["erasure_proof"]["verified_zero_bytes"] is False
    assert ".deadletter.jsonl" in fgt2["erasure_proof"]["residual_files"]


def test_p0_7_p0_8_p0_9_consolidated_workspace_boundaries_and_offline_pre_v8_antigravity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """P0-7: relative prefix fails closed across chdir; P0-8: [Work, '/'] & malformed cwds fail closed; P0-9: offline v6/v7 Antigravity fails closed."""
    work_dir = tmp_path / "Work"
    pers_dir = tmp_path / "Personal"
    work_dir.mkdir()
    pers_dir.mkdir()

    # P0-7: Relative exclude_cwd_prefixes = ["./Work"] fails closed even after chdir
    inst7 = tmp_path / "p13_rel"
    store.init_instance(inst7, name="p13_rel", scope="personal", record_sessions=True)
    tp7 = inst7 / "brain.toml"
    tp7.write_text(tp7.read_text(encoding="utf-8") + '\nexclude_cwd_prefixes = ["./Work"]\n', encoding="utf-8")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    j_work = _write_jsonl(
        tmp_path / "w_abs.jsonl",
        [{"session_id": "w1", "cwd": str(work_dir / "client"), "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "1", "role": "user", "content": "SecretWorkRel77"}]}],
    )
    with pytest.raises(ConfigError):
        import_sessions_jsonl(inst7, j_work)

    # P0-8: Include-only Work vault MUST reject [Work, "/"] in JSONL AND Antigravity, AND reject malformed cwds string alongside allowed cwd!
    inst8 = tmp_path / "p13_mixed"
    store.init_instance(inst8, name="p13_mixed", scope="work", record_sessions=True)
    tp8 = inst8 / "brain.toml"
    tp8.write_text(tp8.read_text(encoding="utf-8") + f'\ninclude_cwd_prefixes = ["{work_dir}"]\n', encoding="utf-8")
    j8 = _write_jsonl(
        tmp_path / "mix8.jsonl",
        [
            {"session_id": "root_mix", "cwds": [str(work_dir), "/"], "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "1", "role": "user", "content": "RootMixLeak81"}]},
            {"session_id": "str_cwds", "cwd": str(work_dir), "cwds": str(pers_dir), "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "2", "role": "user", "content": "MalformedCwdsLeak82"}]},
            {"session_id": "ok_work", "cwd": str(work_dir / "app"), "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "3", "role": "user", "content": "CleanWorkOnly83"}]},
        ],
    )
    import_sessions_jsonl(inst8, j8)
    assert search_sessions(inst8, "RootMixLeak81") == []
    assert search_sessions(inst8, "MalformedCwdsLeak82") == []
    assert len(search_sessions(inst8, "CleanWorkOnly83")) == 1

    # Antigravity [Work, "/"] in include-only Work vault MUST be rejected!
    ag_root8 = tmp_path / "ag8" / "brain"
    lp8 = ag_root8 / "c_root" / ".system_generated" / "logs" / "transcript_full.jsonl"
    lp8.parent.mkdir(parents=True)
    _write_jsonl(lp8, [{"type": "USER_INPUT", "content": "AgRootMixLeak84", "created_at": "2026-09-01T10:00:00Z"}])
    db8 = ag_root8.parent / "conversation_summaries.db"
    dcon8 = sqlite3.connect(str(db8))
    dcon8.execute("CREATE TABLE conversation_summaries (conversation_id TEXT, title TEXT, workspace_uris TEXT)")
    dcon8.execute("INSERT INTO conversation_summaries VALUES ('c_root', 'Mix', ?)", (json.dumps([f"file://{work_dir}", "file:///"]),))
    dcon8.commit()
    dcon8.close()
    absent = tmp_path / "absent"
    roots8 = SessionRoots(claude_root=absent, codex_root=absent, grok_root=absent, hermes_db=absent / "x.db", antigravity_root=ag_root8)
    sync_sessions(inst8, roots=roots8, force=True)
    assert search_sessions(inst8, "AgRootMixLeak84") == []

    # P0-9: Offline legacy v6 mixed-object AND v7 foreign 'file://Work/client' (cached '/client') MUST be purged under exclusions!
    inst9 = tmp_path / "p13_ag_off"
    store.init_instance(inst9, name="p13_ag_off", scope="personal", record_sessions=True)
    ag_root9 = tmp_path / "ag9" / "brain"
    for cid, txt in (
        ("c_v6_mix", "LegacyV6MixedWork91"),
        ("c_v7_foreign", "LegacyV7ForeignWork92"),
        ("c_v8_ok", "VerifiedV8Personal93"),
    ):
        lp = ag_root9 / cid / ".system_generated" / "logs" / "transcript_full.jsonl"
        lp.parent.mkdir(parents=True)
        _write_jsonl(lp, [{"type": "USER_INPUT", "content": txt, "created_at": "2026-09-01T10:00:00Z"}])
    db9 = ag_root9.parent / "conversation_summaries.db"
    dcon9 = sqlite3.connect(str(db9))
    dcon9.execute("CREATE TABLE conversation_summaries (conversation_id TEXT, title TEXT, workspace_uris TEXT)")
    for cid in ("c_v6_mix", "c_v7_foreign", "c_v8_ok"):
        dcon9.execute("INSERT INTO conversation_summaries VALUES (?, 'T', ?)", (cid, json.dumps([f"file://{pers_dir}"])))
    dcon9.commit()
    dcon9.close()
    roots9 = SessionRoots(claude_root=absent, codex_root=absent, grok_root=absent, hermes_db=absent / "x.db", antigravity_root=ag_root9)
    sync_sessions(inst9, roots=roots9, force=True)

    # Simulate pre-v8 cached states (v6 dropped dict work URI -> '/Personal'; v7 dropped 'Work' netloc -> '/client')
    scon9 = sqlite3.connect(str(inst9 / "sessions.sqlite3"))
    scon9.execute("UPDATE sessions SET adapter_version = 6 WHERE id = 'antigravity:c_v6_mix'")
    scon9.execute("UPDATE sessions SET cwd = '/client', cwds_json = '[\"/client\"]', adapter_version = 7 WHERE id = 'antigravity:c_v7_foreign'")
    scon9.commit()
    scon9.close()

    # Take summaries DB offline + add exclude_cwd_prefixes -> v6 & v7 purged, v8 preserved!
    db9.unlink()
    tp9 = inst9 / "brain.toml"
    tp9.write_text(tp9.read_text(encoding="utf-8") + f'\nexclude_cwd_prefixes = ["{work_dir}"]\n', encoding="utf-8")
    sync_sessions(inst9, roots=roots9, force=True)
    assert search_sessions(inst9, "LegacyV6MixedWork91") == []
    assert search_sessions(inst9, "LegacyV7ForeignWork92") == []
    assert len(search_sessions(inst9, "VerifiedV8Personal93")) == 1


def test_p1_10_legacy_status_and_who_now_slot_suppression(tmp_path: Path):
    """P1-10: Independently phrased Phoenix migration status suppressed across all 4 legacy builds; 50e7ef3 suppresses 'who ... manager now?'."""
    j_phx = _write_jsonl(
        tmp_path / "phx13.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "1", "role": "user", "content": "The Phoenix database migration is stalled waiting on schema approval."},
        ]}],
    )
    for build_tag in ("50e7ef3", "115e9d2", "a2c8931", "c728d56"):
        inst = tmp_path / f"p13_phx_{build_tag}"
        store.init_instance(inst, name=f"p13_phx_{build_tag}", scope="work", record_sessions=True)
        import_sessions_jsonl(inst, j_phx)
        rn = ledger.remember(
            inst,
            "Blocked on QA signoff",
            kind="note",
            subject="phoenix.database.migration.status",
            space="work",
            confirmed=True,
        )
        ledger.forget(inst, rn["id"], space="work")
        con_l = sqlite3.connect(str(inst / "brain.sqlite3"))
        if build_tag in ("a2c8931", "c728d56"):
            con_l.execute("DELETE FROM content_tombstones WHERE target_id LIKE '__slotmacs_stem__%'")
        elif build_tag == "115e9d2":
            con_l.execute("DELETE FROM content_tombstones WHERE target_id LIKE '__slotmacs%'")
        else:
            con_l.execute("DELETE FROM content_tombstones WHERE target_id LIKE '__slot%'")
        con_l.commit()
        con_l.close()
        res = search.recall(inst, "How is the Phoenix database migration going?", scope="work", mode="explicit_recall")
        assert res["abstained"] is True, f"{build_tag} leaked Phoenix migration status"

    # 50e7ef3 with trailing 'now' on non-leading 'who' question
    inst_w = tmp_path / "p13_who_now"
    store.init_instance(inst_w, name="p13_who_now", scope="work", record_sessions=True)
    j_w = _write_jsonl(
        tmp_path / "who13.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "1", "role": "user", "content": "Priya leads the engineering on-call rotation manager duties."},
        ]}],
    )
    import_sessions_jsonl(inst_w, j_w)
    rn_w = ledger.remember(
        inst_w,
        "Priya is assigned",
        kind="note",
        subject="engineering.on_call.rotation.manager.name",
        space="work",
        confirmed=True,
    )
    ledger.forget(inst_w, rn_w["id"], space="work")
    con_w = sqlite3.connect(str(inst_w / "brain.sqlite3"))
    con_w.execute("DELETE FROM content_tombstones WHERE target_id LIKE '__slot%'")
    con_w.commit()
    con_w.close()
    res_w = search.recall(
        inst_w,
        "Please, who is the engineering on-call rotation manager now?",
        scope="work",
        mode="explicit_recall",
    )
    assert res_w["abstained"] is True, "50e7ef3 tombstone leaked Priya with trailing 'now'"
