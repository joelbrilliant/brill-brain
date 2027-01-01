"""Pass 12 hardening regression tests covering all 12 findings (9 P0, 3 P1) from Chad's Pass 12 audit."""
from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

import pytest

from brill_brain import ledger, search, store, truth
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


def _grok_roots(base: Path) -> SessionRoots:
    absent = base / "absent"
    return SessionRoots(
        claude_root=absent,
        codex_root=absent,
        grok_root=base / "grok",
        hermes_db=absent / "x.db",
        antigravity_root=absent,
    )


def _remove_sessions_archive(inst: Path) -> None:
    for suf in ("", "-wal", "-shm"):
        p = inst / f"sessions.sqlite3{suf}"
        if p.exists():
            p.unlink()


def test_p0_1_forget_retain_archive_reimport_renamed_key_blocked_jsonl_and_grok(tmp_path: Path):
    """P0-1: Forget a, retain archive, reimport its text as z -> blocked in BOTH JSONL and Grok, sessions_query unblocked!"""
    # JSONL
    inst = tmp_path / "p01_jsonl"
    store.init_instance(inst, name="p01_jsonl", scope="personal", record_sessions=True)
    j1 = _write_jsonl(
        tmp_path / "p01_1.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "a", "role": "user", "content": "Secret codename SilverPine88"},
        ]}],
    )
    import_sessions_jsonl(inst, j1)
    ledger.remember(inst, key="proj.pine", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    fgt = ledger.forget(inst, "proj.pine", space="personal")
    assert fgt["erasure_proof"]["verified_zero_bytes"] is True

    # Archive retained! Reimport identical text under brand-new key z.
    j2 = _write_jsonl(
        tmp_path / "p01_2.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "z", "role": "user", "content": "Secret codename SilverPine88"},
        ]}],
    )
    import_sessions_jsonl(inst, j2)
    assert search_sessions(inst, "SilverPine88") == []
    assert sessions_query(inst, "SELECT count(*) AS n FROM messages")["rows"][0]["n"] == 0
    assert b"SilverPine88" not in (inst / "sessions.sqlite3").read_bytes()

    # Grok sync
    inst_g = tmp_path / "p01_grok"
    store.init_instance(inst_g, name="p01_grok", scope="personal", record_sessions=True)
    gdir = tmp_path / "grok_p01" / "grok" / "sess-g1"
    gdir.mkdir(parents=True)
    gfile = gdir / "chat_history.jsonl"
    _write_jsonl(gfile, [{"id": "a", "type": "user", "content": "Secret codename SilverPine88"}])
    roots = _grok_roots(tmp_path / "grok_p01")
    sync_sessions(inst_g, roots=roots, force=True)
    ledger.remember(inst_g, key="proj.pine", value="Paraphrase", space="personal", confirmed=True, source_location="grok:sess-g1#1")
    fgt_g = ledger.forget(inst_g, "proj.pine", space="personal")
    assert fgt_g["erasure_proof"]["verified_zero_bytes"] is True

    # Rewrite Grok file with renamed key z (different length so mtime/size differ cleanly)
    _write_jsonl(gfile, [{"id": "z_renamed", "type": "user", "content": "Secret codename SilverPine88"}])
    sync_sessions(inst_g, roots=roots, force=True)
    assert search_sessions(inst_g, "SilverPine88") == []
    assert sessions_query(inst_g, "SELECT count(*) AS n FROM messages")["rows"][0]["n"] == 0


def test_p0_2_to_p0_6_and_p1_10_unified_turn_tombstone_lifecycle(tmp_path: Path):
    """Unified TurnTombstone invariants across P0-2, P0-3, P0-4, P0-5, P0-6, and P1-10."""
    # P0-2: [a:old, b:new], edit a->new, forget a, import [z:old, b:new] -> z:old blocked, b:new survives!
    inst2 = tmp_path / "p02"
    store.init_instance(inst2, name="p02", scope="personal", record_sessions=True)
    j2_1 = _write_jsonl(
        tmp_path / "p02_1.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "a", "role": "user", "content": "Legacy code CopperLeaf11"},
            {"id": "b", "role": "user", "content": "Current code JadeRiver22"},
        ]}],
    )
    import_sessions_jsonl(inst2, j2_1)
    ledger.remember(inst2, key="code.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    j2_edit = _write_jsonl(
        tmp_path / "p02_2.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "a", "role": "user", "content": "Current code JadeRiver22"},
            {"id": "b", "role": "user", "content": "Current code JadeRiver22"},
        ]}],
    )
    import_sessions_jsonl(inst2, j2_edit)
    ledger.forget(inst2, "code.a", space="personal")
    assert len(search_sessions(inst2, "JadeRiver22")) == 1
    assert sessions_query(inst2, "SELECT msg_key FROM messages")["rows"] == [{"msg_key": "b"}]
    j2_re = _write_jsonl(
        tmp_path / "p02_3.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "z", "role": "user", "content": "Legacy code CopperLeaf11"},
            {"id": "b", "role": "user", "content": "Current code JadeRiver22"},
        ]}],
    )
    import_sessions_jsonl(inst2, j2_re)
    assert search_sessions(inst2, "CopperLeaf11") == []
    assert len(search_sessions(inst2, "JadeRiver22")) == 1
    assert sessions_query(inst2, "SELECT msg_key FROM messages")["rows"] == [{"msg_key": "b"}]

    # P0-2 locked variant: edit a->new alongside b:new, lock forget, unlock, unrelated import, retry, ledger-only restore -> b survives & z:old/z:new blocked!
    inst2l = tmp_path / "p02_locked"
    store.init_instance(inst2l, name="p02_locked", scope="personal", record_sessions=True)
    import_sessions_jsonl(inst2l, j2_1)
    ledger.remember(inst2l, key="code.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    import_sessions_jsonl(inst2l, j2_edit)
    sl2 = sqlite3.connect(str(inst2l / "sessions.sqlite3"))
    sl2.execute("BEGIN EXCLUSIVE")
    try:
        ledger.forget(inst2l, "code.a", space="personal")
    finally:
        sl2.rollback()
        sl2.close()
    j2_other = _write_jsonl(
        tmp_path / "p02_other.jsonl",
        [{"session_id": "s_other", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "o1", "role": "user", "content": "Unrelated chat"}]}],
    )
    import_sessions_jsonl(inst2l, j2_other)
    ledger.forget(inst2l, "code.a", space="personal")
    assert sessions_query(inst2l, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"] == [{"msg_key": "b"}]
    _remove_sessions_archive(inst2l)
    import_sessions_jsonl(inst2l, j2_re)
    assert search_sessions(inst2l, "CopperLeaf11") == []
    assert sessions_query(inst2l, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"] == [{"msg_key": "b"}]

    # P0-3: [a, b] identical, forget a, restore ledger only, import [z, b] (and reversed [b, z]) -> z dropped, b survives!
    for rev in (False, True):
        inst3 = tmp_path / f"p03_{rev}"
        store.init_instance(inst3, name=f"p03_{rev}", scope="personal", record_sessions=True)
        j3_1 = _write_jsonl(
            tmp_path / f"p03_{rev}_1.jsonl",
            [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "a", "role": "user", "content": "Repeated slogan AmberMoss33"},
                {"id": "b", "role": "user", "content": "Repeated slogan AmberMoss33"},
            ]}],
        )
        import_sessions_jsonl(inst3, j3_1)
        ledger.remember(inst3, key="slogan.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
        ledger.forget(inst3, "slogan.a", space="personal")
        _remove_sessions_archive(inst3)
        msgs_re = [
            {"id": "b", "role": "user", "content": "Repeated slogan AmberMoss33"},
            {"id": "z", "role": "user", "content": "Repeated slogan AmberMoss33"},
        ] if rev else [
            {"id": "z", "role": "user", "content": "Repeated slogan AmberMoss33"},
            {"id": "b", "role": "user", "content": "Repeated slogan AmberMoss33"},
        ]
        j3_2 = _write_jsonl(tmp_path / f"p03_{rev}_2.jsonl", [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": msgs_re}])
        import_sessions_jsonl(inst3, j3_2)
        assert sessions_query(inst3, "SELECT msg_key FROM messages")["rows"] == [{"msg_key": "b"}]
        assert len(search_sessions(inst3, "AmberMoss33")) == 1

    # P0-4: Forget a (alone), restore ledger only, import [z, c] -> c visible immediately & survives unrelated import!
    inst4 = tmp_path / "p04"
    store.init_instance(inst4, name="p04", scope="personal", record_sessions=True)
    j4_1 = _write_jsonl(
        tmp_path / "p04_1.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "a", "role": "user", "content": "Phrase VelvetShore44"},
        ]}],
    )
    import_sessions_jsonl(inst4, j4_1)
    ledger.remember(inst4, key="shore.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.forget(inst4, "shore.a", space="personal")
    _remove_sessions_archive(inst4)
    j4_2 = _write_jsonl(
        tmp_path / "p04_2.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "z", "role": "user", "content": "Phrase VelvetShore44"},
            {"id": "c", "role": "user", "content": "Phrase VelvetShore44"},
        ]}],
    )
    import_sessions_jsonl(inst4, j4_2)
    assert sessions_query(inst4, "SELECT msg_key FROM messages")["rows"] == [{"msg_key": "c"}]
    assert len(search_sessions(inst4, "VelvetShore44")) == 1
    j4_unrel = _write_jsonl(
        tmp_path / "p04_unrel.jsonl",
        [{"session_id": "s2", "started_at": "2026-09-02T10:00:00Z", "messages": [
            {"id": "u1", "role": "user", "content": "Unrelated lunch plans"},
        ]}],
    )
    import_sessions_jsonl(inst4, j4_unrel)
    assert sessions_query(inst4, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"] == [{"msg_key": "c"}]
    assert len(search_sessions(inst4, "VelvetShore44")) == 1

    # P0-5: Rename a->b, forget, repeat forget & unrelated forget, restore [b, c] -> ONLY b deleted, c survives!
    inst5 = tmp_path / "p05"
    store.init_instance(inst5, name="p05", scope="personal", record_sessions=True)
    j5_a = _write_jsonl(
        tmp_path / "p05_a.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "a", "role": "user", "content": "Phrase CobaltHarbor55"},
        ]}],
    )
    import_sessions_jsonl(inst5, j5_a)
    ledger.remember(inst5, key="harbor.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.remember(inst5, key="other.note", value="OtherVal", space="personal", confirmed=True)
    j5_bc = _write_jsonl(
        tmp_path / "p05_bc.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "b", "role": "user", "content": "Phrase CobaltHarbor55"},
            {"id": "c", "role": "user", "content": "Phrase CobaltHarbor55"},
        ]}],
    )
    import_sessions_jsonl(inst5, j5_bc)
    snap_bc = tmp_path / "snap_p05_bc.sqlite3"
    shutil.copy2(inst5 / "sessions.sqlite3", snap_bc)
    j5_b = _write_jsonl(
        tmp_path / "p05_b.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "b", "role": "user", "content": "Phrase CobaltHarbor55"},
        ]}],
    )
    import_sessions_jsonl(inst5, j5_b)
    ledger.forget(inst5, "harbor.a", space="personal")
    ledger.forget(inst5, "harbor.a", space="personal")
    ledger.forget(inst5, "other.note", space="personal")
    _remove_sessions_archive(inst5)
    shutil.copy2(snap_bc, inst5 / "sessions.sqlite3")
    import_sessions_jsonl(inst5, j4_unrel)
    assert sessions_query(inst5, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"] == [{"msg_key": "c"}]
    assert len(search_sessions(inst5, "CobaltHarbor55")) == 1

    # P0-6: Start [a, b], replace with [z], forget a, restore [b, w] -> BOTH b and w survive!
    inst6 = tmp_path / "p06"
    store.init_instance(inst6, name="p06", scope="personal", record_sessions=True)
    j6_ab = _write_jsonl(
        tmp_path / "p06_ab.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "a", "role": "user", "content": "Phrase QuartzRidge66"},
            {"id": "b", "role": "user", "content": "Phrase QuartzRidge66"},
        ]}],
    )
    import_sessions_jsonl(inst6, j6_ab)
    ledger.remember(inst6, key="ridge.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    j6_bw = _write_jsonl(
        tmp_path / "p06_bw.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "b", "role": "user", "content": "Phrase QuartzRidge66"},
            {"id": "w", "role": "user", "content": "Weather is sunny"},
        ]}],
    )
    import_sessions_jsonl(inst6, j6_bw)
    snap_bw = tmp_path / "snap_p06_bw.sqlite3"
    shutil.copy2(inst6 / "sessions.sqlite3", snap_bw)
    j6_z = _write_jsonl(
        tmp_path / "p06_z.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "z", "role": "user", "content": "Phrase QuartzRidge66"},
        ]}],
    )
    import_sessions_jsonl(inst6, j6_z)
    ledger.forget(inst6, "ridge.a", space="personal")
    _remove_sessions_archive(inst6)
    shutil.copy2(snap_bw, inst6 / "sessions.sqlite3")
    import_sessions_jsonl(inst6, j4_unrel)
    rows6 = sessions_query(inst6, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1' ORDER BY msg_key")["rows"]
    assert rows6 == [{"msg_key": "b"}, {"msg_key": "w"}]

    # P1-10: Rename a->b, forget a, restore pre-forget [a, c] -> search shows c before & after purge, sessions_query unblocked after purge!
    inst10 = tmp_path / "p10"
    store.init_instance(inst10, name="p10", scope="personal", record_sessions=True)
    j10_ac = _write_jsonl(
        tmp_path / "p10_ac.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "a", "role": "user", "content": "Phrase MeadowBay10"},
            {"id": "c", "role": "user", "content": "Phrase MeadowBay10"},
        ]}],
    )
    import_sessions_jsonl(inst10, j10_ac)
    snap_ac = tmp_path / "snap_p10_ac.sqlite3"
    shutil.copy2(inst10 / "sessions.sqlite3", snap_ac)
    j10_a = _write_jsonl(
        tmp_path / "p10_a.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "a", "role": "user", "content": "Phrase MeadowBay10"},
        ]}],
    )
    import_sessions_jsonl(inst10, j10_a)
    ledger.remember(inst10, key="bay.a", value="Paraphrase", space="personal", confirmed=True, source_location="import:s1#1")
    j10_b = _write_jsonl(
        tmp_path / "p10_b.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "b", "role": "user", "content": "Phrase MeadowBay10"},
        ]}],
    )
    import_sessions_jsonl(inst10, j10_b)
    ledger.forget(inst10, "bay.a", space="personal")
    _remove_sessions_archive(inst10)
    shutil.copy2(snap_ac, inst10 / "sessions.sqlite3")
    # Before purge: search & get_session already show c (and hide a); sessions_query blocks because a is unpurged!
    assert len(search_sessions(inst10, "MeadowBay10")) == 1
    gs10 = get_session(inst10, "import:s1")
    assert gs10["found"] is True and len(gs10["item"]["messages"]) == 1 and gs10["item"]["messages"][0]["seq"] == 2
    with pytest.raises(RuntimeError):
        sessions_query(inst10, "SELECT * FROM messages")
    # After unrelated import purges a: c survives, search returns c, AND sessions_query is UNBLOCKED!
    import_sessions_jsonl(inst10, j4_unrel)
    assert len(search_sessions(inst10, "MeadowBay10")) == 1
    assert sessions_query(inst10, "SELECT msg_key FROM messages WHERE session_fk = 'import:s1'")["rows"] == [{"msg_key": "c"}]


def test_p0_7_punctuated_canary_in_text_files_fails_verification(tmp_path: Path):
    """P0-7: 0400-123-456 in ROUTER.md, brain.toml, or .deadletter.jsonl MUST fail verification when forgetting '0400 123 456'."""
    for fname in ("ROUTER.md", "brain.toml", ".deadletter.jsonl"):
        inst = tmp_path / f"p07_{fname.replace('.', '_')}"
        store.init_instance(inst, name="p07", scope="personal", record_sessions=True)
        ledger.remember(inst, key="user.phone", value="0400 123 456", space="personal", confirmed=True)
        target_p = inst / fname
        existing = target_p.read_text(encoding="utf-8") if target_p.is_file() else ""
        target_p.write_text(existing + "\n# leaked phone: 0400-123-456\n", encoding="utf-8")
        fgt = ledger.forget(inst, "user.phone", space="personal", purge_sessions="matching")
        proof = fgt["erasure_proof"]
        assert proof["verified_zero_bytes"] is False, f"{fname} leak should fail verification"
        assert fname in proof["residual_files"], f"{fname} missing from residual_files: {proof['residual_files']}"


def test_p0_8_relative_include_and_exclude_cwd_prefixes_enforced(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """P0-8: Relative include_cwd_prefixes=['./Work'] and exclude_cwd_prefixes=['./Work'] MUST be enforced (never dropped!)."""
    monkeypatch.chdir(tmp_path)
    work_dir = tmp_path / "Work"
    pers_dir = tmp_path / "Personal"
    work_dir.mkdir()
    pers_dir.mkdir()

    # 1. include_cwd_prefixes = ["./Work"] blocks Personal sessions in both JSONL and Grok!
    inst_inc = tmp_path / "p08_inc"
    store.init_instance(inst_inc, name="p08_inc", scope="work", record_sessions=True)
    tp = inst_inc / "brain.toml"
    tp.write_text(tp.read_text(encoding="utf-8") + '\ninclude_cwd_prefixes = ["./Work"]\n', encoding="utf-8")
    j_mix = _write_jsonl(
        tmp_path / "p08_mix.jsonl",
        [
            {"session_id": "w1", "cwd": str(work_dir / "proj"), "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "AllowedWorkToken88"}]},
            {"session_id": "p1", "cwd": str(pers_dir / "home"), "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "m2", "role": "user", "content": "BlockedPersToken99"}]},
        ],
    )
    import_sessions_jsonl(inst_inc, j_mix)
    assert len(search_sessions(inst_inc, "AllowedWorkToken88")) == 1
    assert search_sessions(inst_inc, "BlockedPersToken99") == []

    # Grok with include_cwd_prefixes = ["./Work"]
    groot = tmp_path / "p08_grok"
    for sname, scwd, txt in (
        ("gw1", str(work_dir / "proj"), "GrokAllowedWork88"),
        ("gp1", str(pers_dir / "home"), "GrokBlockedPers99"),
    ):
        gd = groot / "grok" / sname
        gd.mkdir(parents=True)
        (gd / "summary.json").write_text(json.dumps({"cwd": scwd}), encoding="utf-8")
        _write_jsonl(gd / "chat_history.jsonl", [{"id": "1", "type": "user", "content": txt}])
    sync_sessions(inst_inc, roots=_grok_roots(groot), force=True)
    assert len(search_sessions(inst_inc, "GrokAllowedWork88")) == 1
    assert search_sessions(inst_inc, "GrokBlockedPers99") == []

    # 2. exclude_cwd_prefixes = ["./Work"] blocks Work sessions!
    inst_exc = tmp_path / "p08_exc"
    store.init_instance(inst_exc, name="p08_exc", scope="personal", record_sessions=True)
    tp2 = inst_exc / "brain.toml"
    tp2.write_text(tp2.read_text(encoding="utf-8") + '\nexclude_cwd_prefixes = ["./Work"]\n', encoding="utf-8")
    import_sessions_jsonl(inst_exc, j_mix)
    assert search_sessions(inst_exc, "AllowedWorkToken88") == []
    assert len(search_sessions(inst_exc, "BlockedPersToken99")) == 1


def test_p0_9_cached_pre_v8_antigravity_tilde_uri_purged_offline_while_valid_v6_preserved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """P0-9: Cached v7 Antigravity /Work/client (from 115e9d2 file://~/Work/client) purged when summaries DB offline & ~/Work excluded; valid v6 personal preserved!"""
    fake_home = tmp_path / "home"
    (fake_home / "Work" / "client").mkdir(parents=True)
    pers_dir = fake_home / "Personal" / "app"
    pers_dir.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(fake_home))

    inst = tmp_path / "p09_ag"
    store.init_instance(inst, name="p09_ag", scope="personal", record_sessions=True)
    ag_root = tmp_path / "ag" / "brain"
    for cid, txt in (("conv-work-v7", "ConfidentialWorkSecret77"), ("conv-pers-v6", "AllowedPersonalNote66")):
        log_p = ag_root / cid / ".system_generated" / "logs" / "transcript_full.jsonl"
        log_p.parent.mkdir(parents=True)
        _write_jsonl(log_p, [{"type": "USER_INPUT", "content": txt, "created_at": "2026-09-01T10:00:00Z"}])

    # Seed summaries DB, sync, then simulate genuine 115e9d2 v7 cached '/Work/client' + valid v6 personal archive!
    sum_db = ag_root.parent / "conversation_summaries.db"
    scon_ag = sqlite3.connect(str(sum_db))
    scon_ag.execute("CREATE TABLE conversation_summaries (conversation_id TEXT, title TEXT, workspace_uris TEXT)")
    scon_ag.execute(
        "INSERT INTO conversation_summaries VALUES (?, ?, ?)",
        ("conv-pers-v6", "Personal", json.dumps([f"file://{pers_dir}"])),
    )
    scon_ag.execute(
        "INSERT INTO conversation_summaries VALUES (?, ?, ?)",
        ("conv-work-v7", "Work", json.dumps([f"file://{pers_dir}"])),
    )
    scon_ag.commit()
    scon_ag.close()

    absent = tmp_path / "absent"
    roots = SessionRoots(
        claude_root=absent, codex_root=absent, grok_root=absent,
        hermes_db=absent / "x.db", antigravity_root=ag_root,
    )
    sync_sessions(inst, roots=roots)

    # Downgrade rows in sessions.sqlite3 to exact pre-v8 cached shapes (115e9d2 dropped '~' authority -> '/Work/client')
    con_s = sqlite3.connect(str(inst / "sessions.sqlite3"))
    con_s.execute(
        "UPDATE sessions SET cwd = '/Work/client', cwds_json = '[\"/Work/client\"]', adapter_version = 7 WHERE id = 'antigravity:conv-work-v7'"
    )
    con_s.execute(
        "UPDATE sessions SET adapter_version = 6 WHERE id = 'antigravity:conv-pers-v6'"
    )
    con_s.commit()
    con_s.close()

    # Remove summaries DB (offline!) and configure exclude_cwd_prefixes = ["~/Work"]
    sum_db.unlink()
    tp = inst / "brain.toml"
    tp.write_text(tp.read_text(encoding="utf-8") + '\nexclude_cwd_prefixes = ["~/Work"]\n', encoding="utf-8")
    sync_sessions(inst, roots=roots)

    assert search_sessions(inst, "ConfidentialWorkSecret77") == []
    assert len(search_sessions(inst, "AllowedPersonalNote66")) == 1


def test_p1_11_and_p1_12_status_stem_and_non_leading_who_slot_suppression(tmp_path: Path):
    """P1-11: .status leaf stem MAC suppresses 'How is the Phoenix database migration going?'. P1-12: 'Please, who...' suppresses legacy .name tombstones."""
    # P1-11
    inst1 = tmp_path / "p11"
    store.init_instance(inst1, name="p11", scope="work", record_sessions=True)
    j1 = _write_jsonl(
        tmp_path / "p11.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
            {"id": "1", "role": "user", "content": "The Phoenix database migration status is blocked on schema freeze."},
        ]}],
    )
    import_sessions_jsonl(inst1, j1)
    rn1 = ledger.remember(
        inst1,
        "The Phoenix database migration status is blocked on schema freeze.",
        kind="note",
        subject="phoenix.database.migration.status",
        space="work",
        confirmed=True,
    )
    ledger.forget(inst1, rn1["id"], space="work")
    res1 = search.recall(inst1, "How is the Phoenix database migration going?", scope="work", mode="explicit_recall")
    assert res1["abstained"] is True

    # P1-12: Genuine 115e9d2 (slotbag only) AND 50e7ef3 (slot_tombstone_hash only) tombstones
    for legacy_mode in ("115e9d2", "50e7ef3"):
        inst2 = tmp_path / f"p12_{legacy_mode}"
        store.init_instance(inst2, name=f"p12_{legacy_mode}", scope="work", record_sessions=True)
        j2 = _write_jsonl(
            tmp_path / f"p12_{legacy_mode}.jsonl",
            [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [
                {"id": "1", "role": "user", "content": "Priya is the engineering on-call rotation manager."},
            ]}],
        )
        import_sessions_jsonl(inst2, j2)
        rn2 = ledger.remember(
            inst2,
            "Priya is the engineering on-call rotation manager.",
            kind="note",
            subject="engineering.on_call.rotation.manager.name",
            space="work",
            confirmed=True,
        )
        ledger.forget(inst2, rn2["id"], space="work")
        con_l = sqlite3.connect(str(inst2 / "brain.sqlite3"))
        if legacy_mode == "115e9d2":
            con_l.execute("DELETE FROM content_tombstones WHERE target_id LIKE '__slotmacs%'")
        else:
            con_l.execute("DELETE FROM content_tombstones WHERE target_id LIKE '__slot%'")
        con_l.commit()
        con_l.close()
        res2 = search.recall(
            inst2,
            "Please, who is the engineering on-call rotation manager?",
            scope="work",
            mode="explicit_recall",
        )
        assert res2["abstained"] is True, f"{legacy_mode} tombstone leaked Priya on non-leading 'who'"
