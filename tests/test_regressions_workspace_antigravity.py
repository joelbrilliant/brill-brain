"""Regression tests for workspace CWD boundaries, Antigravity URI validation, and Windows/tilde paths (v1 Passes 1–17).

Consolidates all workspace/Antigravity/URI boundary tests from former test_v1_pass{1,5,8,9,10,11,12,13,14,16,17}_hardening.py
preserving every test function name, Pass/finding ID, and assertion.
"""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import sqlite3

import pytest

from _helpers import (
    StubDenseHook,
    harness_roots,
    import_session,
    make_vault,
    restore_sessions_db,
    write_jsonl,
)
from brill_brain import ledger, mcp_server, search, store
from brill_brain.config import ConfigError
from brill_brain.sessions.store import (
    get_session,
    import_sessions_jsonl,
    search_sessions,
    sessions_query,
    sync_sessions,
)


def _append_toml(inst: Path, line: str) -> None:
    tp = inst / "brain.toml"
    tp.write_text(tp.read_text(encoding="utf-8") + f"\n{line}\n", encoding="utf-8")


def _write_agy_transcript(
    brain_root: Path,
    cid: str,
    messages: list[str],
    *,
    filename: str = "transcript_full.jsonl",
    wrap_user_request: bool = True,
    include_step_index: bool = True,
    created_at: str | None = None,
    extra_fields: dict | None = None,
) -> None:
    logs = brain_root / cid / ".system_generated" / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    rows = []
    for i, txt in enumerate(messages):
        row: dict = {
            "type": "USER_INPUT",
            "created_at": created_at if created_at is not None else f"2026-07-01T10:0{i}:00Z",
            "content": f"<USER_REQUEST>{txt}</USER_REQUEST>" if wrap_user_request else txt,
        }
        if include_step_index:
            row["step_index"] = i
        if extra_fields:
            row.update(extra_fields)
        rows.append(row)
    write_jsonl(logs / filename, rows)


def _write_agy_summaries(db_path: Path, entries: list[tuple[str, str, object]]) -> None:
    if db_path.exists():
        db_path.unlink()
    con = sqlite3.connect(str(db_path))
    try:
        con.execute("CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, title TEXT, workspace_uris TEXT)")
        con.executemany(
            "INSERT INTO conversation_summaries VALUES (?, ?, ?)",
            [(cid, title, ws if isinstance(ws, str) else json.dumps(ws)) for cid, title, ws in entries],
        )
        con.commit()
    finally:
        con.close()


def test_p0_workspace_exclusions_nested_cwd_single_slash_uri_and_missing_summaries(tmp_path: Path):
    """v1 Pass 1 P0: Nested message cwd and file:/Work URIs fail closed; missing Antigravity summaries DB preserves archived chats."""
    inst = make_vault(tmp_path, "personal")
    _append_toml(inst, 'exclude_cwd_prefixes = ["/Work"]')

    imp = import_session(
        inst,
        tmp_path,
        [
            {"role": "user", "content": "personal hello", "cwd": "/tmp/personal"},
            {"role": "user", "content": "work secret payload", "cwd": "/Work/secret"},
        ],
        session_id="sneaky",
        started_at=None,
        cwd="/tmp/personal",
    )
    assert imp["sessions_imported"] == 0 and imp["skipped_excluded"] == 1
    assert search_sessions(inst, "secret payload") == []

    ag = tmp_path / "ag"
    brain_dir = ag / "brain"
    for cid, text in (("conv-work", "WorkSecretAg"), ("conv-home", "HomeSafeAg")):
        _write_agy_transcript(
            brain_dir, cid, [text], filename="transcript.jsonl",
            extra_fields={"source": "USER_EXPLICIT", "created_at": "2026-12-01T00:00:00Z", "status": "DONE"},
        )
    sdb = ag / "conversation_summaries.db"
    _write_agy_summaries(sdb, [("conv-work", "Work", ["file:/Work/secret"]), ("conv-home", "Home", ["file:///tmp/personal"])])

    roots = harness_roots(tmp_path, antigravity=brain_dir)
    s1 = sync_sessions(inst, roots=roots, force=True)
    assert s1["sessions_indexed"] == 1
    assert search_sessions(inst, "WorkSecretAg") == []
    assert len(search_sessions(inst, "HomeSafeAg")) == 1

    sdb.rename(ag / "conversation_summaries.db.bak")
    s2 = sync_sessions(inst, roots=roots, force=True)
    assert s2["purged_excluded"] == 0 and len(search_sessions(inst, "HomeSafeAg")) == 1


def test_p0_8_jsonl_import_retroactively_purges_newly_excluded_cwd(tmp_path: Path):
    """v1 Pass 5 P0-8: Importing a personal chat after adding exclude_cwd_prefixes retroactively purges previously imported work chat."""
    inst = make_vault(tmp_path, "p08")
    work_dir = tmp_path / "Work"
    work_dir.mkdir()
    import_session(inst, tmp_path, [{"role": "user", "content": "Confidential Q4 roadmap for AcmeCorp"}], session_id="work1", cwd=str(work_dir / "client"))
    assert len(search_sessions(inst, "AcmeCorp")) == 1

    _append_toml(inst, f'exclude_cwd_prefixes = ["{work_dir}"]')
    imp_res = import_session(
        inst, tmp_path, [{"role": "user", "content": "Grocery list milk and eggs"}],
        session_id="pers1", started_at="2026-09-02T10:00:00Z", cwd=str(tmp_path / "Personal"),
    )
    assert imp_res["purged_excluded"] == 1
    assert search_sessions(inst, "AcmeCorp") == []
    rec_res = search.recall(inst, "What is the confidential Q4 roadmap for AcmeCorp?", mode="explicit_recall")
    assert rec_res["abstained"] is True and rec_res["items"] == [] and "AcmeCorp" not in rec_res["injected_text"]


def test_p0_10_and_p0_11_antigravity_upgrade_preserves_verified_and_fails_closed_on_mixed_uris(tmp_path: Path):
    """v1 Pass 8 P0-10, P0-11: Verified v8 archives survive temporary summaries DB absence; mixed string+dict URIs fail closed."""
    inst = make_vault(tmp_path, "agy_guard")
    work_dir, pers_dir = tmp_path / "Work", tmp_path / "Personal"
    work_dir.mkdir()
    pers_dir.mkdir()
    _append_toml(inst, f'exclude_cwd_prefixes = ["{work_dir}"]')

    agy_base = tmp_path / "ag"
    brain_root = agy_base / "brain"
    _write_agy_transcript(brain_root, "conv1", ["hello personal conversation about Brisbane ferry schedule"])
    db_path = agy_base / "conversation_summaries.db"
    _write_agy_summaries(db_path, [("conv1", "Ferry chat", [pers_dir.as_uri()])])

    roots = harness_roots(tmp_path, antigravity=brain_root)
    sync_sessions(inst, roots=roots, force=True)
    assert len(search_sessions(inst, "Brisbane ferry")) == 1

    db_path.unlink()
    sync_sessions(inst, roots=roots, force=True)
    assert len(search_sessions(inst, "Brisbane ferry")) == 1

    _write_agy_transcript(brain_root, "conv2", ["confidential work roadmap NebulaX99"])
    _write_agy_summaries(db_path, [("conv2", "Mixed chat", [pers_dir.as_uri(), {"uri": f"{work_dir.as_uri()}/secret"}])])
    sync_sessions(inst, roots=roots, force=True)
    assert search_sessions(inst, "NebulaX99") == []


def test_p0_1_and_p0_2_antigravity_missing_db_never_reindexes_and_json_object_uri_fails_closed(tmp_path: Path):
    """v1 Pass 9 P0-1, P0-2: Missing summaries DB never re-reads modified transcript; JSON object workspace_uris fails closed."""
    inst = make_vault(tmp_path, "agy_p9")
    work_dir, pers_dir = tmp_path / "Work", tmp_path / "Personal"
    work_dir.mkdir()
    pers_dir.mkdir()
    _append_toml(inst, f'exclude_cwd_prefixes = ["{work_dir}"]')

    agy_base = tmp_path / "ag"
    brain_root = agy_base / "brain"
    _write_agy_transcript(brain_root, "conv1", ["Personal gardening checklist"])
    db_path = agy_base / "conversation_summaries.db"
    _write_agy_summaries(db_path, [("conv1", "Garden chat", [pers_dir.as_uri()])])

    roots = harness_roots(tmp_path, antigravity=brain_root)
    sync_sessions(inst, roots=roots, force=True)
    assert len(search_sessions(inst, "gardening checklist")) == 1

    _write_agy_transcript(brain_root, "conv1", ["Personal gardening checklist", "Confidential WorkPayload771"])
    db_path.unlink()
    sync_sessions(inst, roots=roots, force=True)
    assert len(search_sessions(inst, "gardening checklist")) == 1
    assert search_sessions(inst, "WorkPayload771") == []

    _write_agy_transcript(brain_root, "conv2", ["Secret JSON object workspace OpalSecret99"])
    _write_agy_summaries(db_path, [("conv2", "Obj ws", {"uri": work_dir.as_uri()})])
    sync_sessions(inst, roots=roots, force=True)
    assert search_sessions(inst, "OpalSecret99") == []


def test_p0_1_antigravity_array_rejects_relative_and_stringified_json_uris(tmp_path: Path):
    """v1 Pass 10 P0-1: ['unknown'] and ['{\"uri\": \"file:///Work/...\"}'] fail closed."""
    inst = make_vault(tmp_path, "agy_arr")
    work_dir = tmp_path / "Work"
    work_dir.mkdir()
    _append_toml(inst, f'exclude_cwd_prefixes = ["{work_dir}"]')

    agy_base = tmp_path / "ag"
    brain_root = agy_base / "brain"
    for cid, txt in (("c_unk", "RelativeUnknownLeak99"), ("c_json", "StringifiedJsonLeak88")):
        _write_agy_transcript(brain_root, cid, [txt])
    _write_agy_summaries(
        agy_base / "conversation_summaries.db",
        [("c_unk", "Unknown ws", ["unknown"]), ("c_json", "Stringified obj", [json.dumps({"uri": work_dir.as_uri()})])],
    )
    sync_sessions(inst, roots=harness_roots(tmp_path, antigravity=brain_root), force=True)
    assert search_sessions(inst, "RelativeUnknownLeak99") == []
    assert search_sessions(inst, "StringifiedJsonLeak88") == []


def test_p0_8_p0_9_and_p1_11_antigravity_malformed_uris_upgrade_purge_and_no_crash(tmp_path: Path):
    """v1 Pass 11 P0-8, P0-9, P1-11: Malformed URIs fail closed without crashing; cached invalid v7 entries purge offline."""
    inst = make_vault(tmp_path, "agy_p11")
    pers_dir = tmp_path / "Personal"
    pers_dir.mkdir()
    _append_toml(inst, 'exclude_cwd_prefixes = ["~/Work"]')

    agy_base = tmp_path / "ag"
    brain_root = agy_base / "brain"
    cases = [
        ("c_ok", "ValidPersonalChat11", [pers_dir.as_uri()]),
        ("c_file_tilde", "LeakFileTilde22", ["file://~/Work/client"]),
        ("c_qmark", "LeakQMark33", ["?:/unknown"]),
        ("c_scheme", "LeakScheme44", ["x://unknown"]),
        ("c_bracket", "LeakBracket55", ["file://[invalid/project"]),
        ("c_baduser", "LeakBadUser66", ["~unknownplaceholder_zz999"]),
    ]
    for cid, txt, _ in cases:
        _write_agy_transcript(brain_root, cid, [txt])
    db_path = agy_base / "conversation_summaries.db"
    _write_agy_summaries(db_path, [(c, c, w) for c, _, w in cases])

    roots = harness_roots(tmp_path, antigravity=brain_root)
    sync_sessions(inst, roots=roots, force=True)
    assert len(search_sessions(inst, "ValidPersonalChat11")) == 1
    for _, txt, _ in cases[1:]:
        assert search_sessions(inst, txt) == []

    scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
    scon.execute("UPDATE sessions SET cwd = 'unknown', cwds_json = '[\"unknown\"]', adapter_version = 7 WHERE id = 'antigravity:c_ok'")
    scon.commit()
    scon.close()
    db_path.unlink()
    sync_sessions(inst, roots=roots, force=True)
    assert search_sessions(inst, "ValidPersonalChat11") == []


def test_p0_8_relative_include_and_exclude_cwd_prefixes_fail_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """v1 Pass 12 P0-8 + Pass 13 P0-7: Relative include/exclude_cwd_prefixes=['./Work'] fail closed."""
    monkeypatch.chdir(tmp_path)
    work_dir, pers_dir = tmp_path / "Work", tmp_path / "Personal"
    work_dir.mkdir()
    pers_dir.mkdir()

    j_mix = write_jsonl(
        tmp_path / "p08_mix.jsonl",
        [
            {"session_id": "w1", "cwd": str(work_dir / "proj"), "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "AllowedWorkToken88"}]},
            {"session_id": "p1", "cwd": str(pers_dir / "home"), "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "m2", "role": "user", "content": "BlockedPersToken99"}]},
        ],
    )
    groot = tmp_path / "p08_grok" / "grok"
    for sname, scwd, txt in (("gw1", str(work_dir / "proj"), "GrokAllowedWork88"), ("gp1", str(pers_dir / "home"), "GrokBlockedPers99")):
        gd = groot / sname
        gd.mkdir(parents=True)
        (gd / "summary.json").write_text(json.dumps({"cwd": scwd}), encoding="utf-8")
        write_jsonl(gd / "chat_history.jsonl", [{"id": "1", "type": "user", "content": txt}])

    inst_inc = make_vault(tmp_path, "p08_inc", scope="work")
    _append_toml(inst_inc, 'include_cwd_prefixes = ["./Work"]')
    with pytest.raises(ConfigError):
        import_sessions_jsonl(inst_inc, j_mix)
    with pytest.raises(ConfigError):
        sync_sessions(inst_inc, roots=harness_roots(tmp_path, grok=groot), force=True)

    inst_exc = make_vault(tmp_path, "p08_exc")
    _append_toml(inst_exc, 'exclude_cwd_prefixes = ["./Work"]')
    other_cwd = tmp_path / "elsewhere"
    other_cwd.mkdir()
    monkeypatch.chdir(other_cwd)
    with pytest.raises(ConfigError):
        import_sessions_jsonl(inst_exc, j_mix)


def test_p0_9_cached_pre_v8_antigravity_tilde_uri_purged_offline_while_valid_v6_preserved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """v1 Pass 12 P0-9: Cached v7 Antigravity /Work/client purged offline under ~/Work exclusion; valid v8 preserved."""
    fake_home = tmp_path / "home"
    (fake_home / "Work" / "client").mkdir(parents=True)
    pers_dir = fake_home / "Personal" / "app"
    pers_dir.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(fake_home))

    inst = make_vault(tmp_path, "p09_ag")
    ag_root = tmp_path / "ag" / "brain"
    for cid, txt in (("conv-work-v7", "ConfidentialWorkSecret77"), ("conv-pers-v6", "AllowedPersonalNote66")):
        _write_agy_transcript(ag_root, cid, [txt], wrap_user_request=False, include_step_index=False, created_at="2026-09-01T10:00:00Z")

    sum_db = ag_root.parent / "conversation_summaries.db"
    _write_agy_summaries(sum_db, [("conv-pers-v6", "Personal", [f"file://{pers_dir}"]), ("conv-work-v7", "Work", [f"file://{pers_dir}"])])
    roots = harness_roots(tmp_path, antigravity=ag_root)
    sync_sessions(inst, roots=roots)

    con_s = sqlite3.connect(str(inst / "sessions.sqlite3"))
    con_s.execute("UPDATE sessions SET cwd = '/Work/client', cwds_json = '[\"/Work/client\"]', adapter_version = 7 WHERE id = 'antigravity:conv-work-v7'")
    con_s.commit()
    con_s.close()

    sum_db.unlink()
    _append_toml(inst, 'exclude_cwd_prefixes = ["~/Work"]')
    sync_sessions(inst, roots=roots)
    assert search_sessions(inst, "ConfidentialWorkSecret77") == []
    assert len(search_sessions(inst, "AllowedPersonalNote66")) == 1


def test_p0_7_p0_8_p0_9_consolidated_workspace_boundaries_and_offline_pre_v8_antigravity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """v1 Pass 13 P0-7, P0-8, P0-9: Relative prefix after chdir, [Work, '/'] & malformed cwds, offline v6/v7 Antigravity."""
    work_dir, pers_dir = tmp_path / "Work", tmp_path / "Personal"
    work_dir.mkdir()
    pers_dir.mkdir()

    inst7 = make_vault(tmp_path, "p13_rel")
    _append_toml(inst7, 'exclude_cwd_prefixes = ["./Work"]')
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    j_work = write_jsonl(
        tmp_path / "w_abs.jsonl",
        [{"session_id": "w1", "cwd": str(work_dir / "client"), "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "1", "role": "user", "content": "SecretWorkRel77"}]}],
    )
    with pytest.raises(ConfigError):
        import_sessions_jsonl(inst7, j_work)

    inst8 = make_vault(tmp_path, "p13_mixed", scope="work")
    _append_toml(inst8, f'include_cwd_prefixes = ["{work_dir}"]')
    j8 = write_jsonl(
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

    ag_root8 = tmp_path / "ag8" / "brain"
    _write_agy_transcript(ag_root8, "c_root", ["AgRootMixLeak84"], wrap_user_request=False, include_step_index=False, created_at="2026-09-01T10:00:00Z")
    _write_agy_summaries(ag_root8.parent / "conversation_summaries.db", [("c_root", "Mix", [f"file://{work_dir}", "file:///"])])
    sync_sessions(inst8, roots=harness_roots(tmp_path, antigravity=ag_root8), force=True)
    assert search_sessions(inst8, "AgRootMixLeak84") == []

    inst9 = make_vault(tmp_path, "p13_ag_off")
    ag_root9 = tmp_path / "ag9" / "brain"
    entries9 = [("c_v6_mix", "LegacyV6MixedWork91"), ("c_v7_foreign", "LegacyV7ForeignWork92"), ("c_v8_ok", "VerifiedV8Personal93")]
    for cid, txt in entries9:
        _write_agy_transcript(ag_root9, cid, [txt], wrap_user_request=False, include_step_index=False, created_at="2026-09-01T10:00:00Z")
    db9 = ag_root9.parent / "conversation_summaries.db"
    _write_agy_summaries(db9, [(cid, "T", [f"file://{pers_dir}"]) for cid, _ in entries9])
    roots9 = harness_roots(tmp_path, antigravity=ag_root9)
    sync_sessions(inst9, roots=roots9, force=True)

    scon9 = sqlite3.connect(str(inst9 / "sessions.sqlite3"))
    scon9.execute("UPDATE sessions SET adapter_version = 6 WHERE id = 'antigravity:c_v6_mix'")
    scon9.execute("UPDATE sessions SET cwd = '/client', cwds_json = '[\"/client\"]', adapter_version = 7 WHERE id = 'antigravity:c_v7_foreign'")
    scon9.commit()
    scon9.close()

    db9.unlink()
    _append_toml(inst9, f'exclude_cwd_prefixes = ["{work_dir}"]')
    sync_sessions(inst9, roots=roots9, force=True)
    assert search_sessions(inst9, "LegacyV6MixedWork91") == []
    assert search_sessions(inst9, "LegacyV7ForeignWork92") == []
    assert len(search_sessions(inst9, "VerifiedV8Personal93")) == 1


def test_p0_5_p0_6_p0_7_p0_8_workspace_version_config_fail_closed_read_boundaries_and_windows_paths(tmp_path: Path):
    """v1 Pass 14 P0-5, P0-6, P0-7, P0-8: lossy v8 caches, invalid config fail-closed, pre-resync read boundaries, Windows C:\\Work paths."""
    work_dir, pers_dir = tmp_path / "Work", tmp_path / "Personal"
    work_dir.mkdir()
    pers_dir.mkdir()

    inst5 = make_vault(tmp_path, "p14_v8_lossy", scope="work")
    import_session(inst5, tmp_path, [{"id": "1", "role": "user", "content": "LossyV8CachedLeak88"}], session_id="s_lossy", cwd=str(work_dir))
    scon5 = sqlite3.connect(str(inst5 / "sessions.sqlite3"))
    scon5.execute("UPDATE sessions SET adapter_version = 8, workspace_version = 0 WHERE id = 'import:s_lossy'")
    scon5.commit()
    scon5.close()
    _append_toml(inst5, f'include_cwd_prefixes = ["{work_dir}"]')

    assert search_sessions(inst5, "LossyV8CachedLeak88") == []
    assert get_session(inst5, "import:s_lossy")["found"] is False
    with pytest.raises(RuntimeError):
        sessions_query(inst5, "SELECT id FROM sessions")
    sync_sessions(inst5, roots=harness_roots(tmp_path), force=True)
    assert sessions_query(inst5, "SELECT id FROM sessions")["rows"] == []

    inst6 = make_vault(tmp_path, "p14_badcfg")
    import_session(inst6, tmp_path, [{"id": "1", "role": "user", "content": "MatchingForgottenPhrase91"}], session_id="s1", cwd=str(pers_dir))
    snap6 = tmp_path / "snap6.sqlite3"
    shutil.copy2(inst6 / "sessions.sqlite3", snap6)
    ledger.remember(inst6, key="p.secret", value="MatchingForgottenPhrase91", space="personal", confirmed=True)
    ledger.forget(inst6, "p.secret", space="personal", purge_sessions="matching")
    restore_sessions_db(inst6, snap6)
    with pytest.raises(RuntimeError):
        sessions_query(inst6, "SELECT content FROM messages")

    _append_toml(inst6, 'exclude_cwd_prefixes = ["./Work"]')
    with pytest.raises(ConfigError):
        sessions_query(inst6, "SELECT content FROM messages")
    out_txt, is_err = mcp_server.run_tool(inst6, "sessions_query", {"sql": "SELECT content FROM messages"})
    assert is_err is True and "MatchingForgottenPhrase91" not in out_txt

    inst7 = make_vault(tmp_path, "p14_read_bounds")
    j7 = write_jsonl(
        tmp_path / "j7.jsonl",
        [
            {"session_id": "w_chat", "cwd": str(work_dir / "client"), "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "1", "role": "user", "content": "ExcludedWorkSecret92"}]},
            {"session_id": "p_chat", "cwd": str(pers_dir / "notes"), "started_at": "2026-09-01T10:01:00Z", "messages": [{"id": "2", "role": "user", "content": "AllowedPersonalNote93"}]},
        ],
    )
    import_sessions_jsonl(inst7, j7)
    _append_toml(inst7, f'exclude_cwd_prefixes = ["{work_dir}"]')
    assert search_sessions(inst7, "ExcludedWorkSecret92") == []
    hits_dense7 = search_sessions(inst7, "ExcludedWorkSecret92", semantic_hook=StubDenseHook())
    assert "import:w_chat" not in {h["session_id"] for h in hits_dense7} and "ExcludedWorkSecret92" not in json.dumps(hits_dense7)
    assert get_session(inst7, "import:w_chat")["found"] is False
    assert search.recall(inst7, "ExcludedWorkSecret92", mode="explicit_recall")["abstained"] is True
    assert len(search_sessions(inst7, "AllowedPersonalNote93")) == 1
    assert get_session(inst7, "import:p_chat")["found"] is True
    with pytest.raises(RuntimeError):
        sessions_query(inst7, "SELECT content FROM messages")

    inst8 = make_vault(tmp_path, "p14_win_paths")
    _append_toml(inst8, 'exclude_cwd_prefixes = ["C:\\\\Work"]')
    j8 = write_jsonl(
        tmp_path / "j8.jsonl",
        [
            {"session_id": "win_excl", "cwd": "C:\\Work\\Client", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "1", "role": "user", "content": "WinWorkSecret94"}]},
            {"session_id": "win_uri_excl", "cwd": "file:///C:/Work/Alpha", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "2", "role": "user", "content": "WinUriWorkSecret95"}]},
            {"session_id": "win_ok_sib", "cwd": "C:\\Workshop\\Hobby", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "3", "role": "user", "content": "WinAllowedWorkshop96"}]},
            {"session_id": "win_ok_dotdot", "cwd": "C:\\Work\\..\\Personal\\Notes", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "4", "role": "user", "content": "WinAllowedDotDot97"}]},
        ],
    )
    import_sessions_jsonl(inst8, j8)
    assert search_sessions(inst8, "WinWorkSecret94") == []
    assert search_sessions(inst8, "WinUriWorkSecret95") == []
    assert len(search_sessions(inst8, "WinAllowedWorkshop96")) == 1
    assert len(search_sessions(inst8, "WinAllowedDotDot97")) == 1


def test_p0_4_file_uri_windows_drive_root_exclusion(tmp_path: Path):
    """v1 Pass 16 P0-4: Excluding 'file:///C:/' blocks exact cwd 'file:///C:/' across JSONL and Claude sync."""
    inst = make_vault(tmp_path, "p16_win_root")
    _append_toml(inst, 'exclude_cwd_prefixes = ["file:///C:/"]')

    j = write_jsonl(
        tmp_path / "win_root.jsonl",
        [
            {"session_id": "c_root", "cwd": "file:///C:/", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "1", "role": "user", "content": "WinRootExcluded61"}]},
            {"session_id": "d_ok", "cwd": "file:///D:/Notes", "started_at": "2026-09-01T10:01:00Z", "messages": [{"id": "2", "role": "user", "content": "WinDriveDAllowed62"}]},
        ],
    )
    import_sessions_jsonl(inst, j)
    assert search_sessions(inst, "WinRootExcluded61") == []
    assert len(search_sessions(inst, "WinDriveDAllowed62")) == 1

    claude_root = tmp_path / "claude_win" / "proj"
    write_jsonl(
        claude_root / "cw.jsonl",
        [{"type": "user", "uuid": "u1", "cwd": "file:///C:/", "timestamp": "2026-09-01T10:00:00Z", "message": {"role": "user", "content": "ClaudeWinRootExcluded63"}}],
    )
    sync_sessions(inst, roots=harness_roots(tmp_path, claude=claude_root.parent), force=True)
    assert search_sessions(inst, "ClaudeWinRootExcluded63") == []


def test_p1_2_tilde_instance_path_enforces_workspace_boundaries(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """v1 Pass 16 P1-2: Passing '~/vault' expands '~' consistently across search, dense, get_session, and SQL."""
    fake_home = tmp_path / "fakehome"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    work_dir, pers_dir = tmp_path / "Work", tmp_path / "Personal"
    work_dir.mkdir()
    pers_dir.mkdir()

    vault_abs = make_vault(fake_home, "vault")
    j = write_jsonl(
        tmp_path / "tilde.jsonl",
        [
            {"session_id": "w1", "cwd": str(work_dir / "client"), "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "1", "role": "user", "content": "TildeWorkSecret81"}]},
            {"session_id": "p1", "cwd": str(pers_dir / "notes"), "started_at": "2026-09-01T10:01:00Z", "messages": [{"id": "2", "role": "user", "content": "TildePersonalNote82"}]},
        ],
    )
    import_sessions_jsonl(vault_abs, j)
    _append_toml(vault_abs, f'exclude_cwd_prefixes = ["{work_dir}"]')

    tilde_inst = "~/vault"
    assert search_sessions(tilde_inst, "TildeWorkSecret81") == []
    assert "import:w1" not in {h["session_id"] for h in search_sessions(tilde_inst, "TildeWorkSecret81", semantic_hook=StubDenseHook())}
    assert get_session(tilde_inst, "import:w1")["found"] is False
    assert get_session(tilde_inst, "import:p1")["found"] is True
    with pytest.raises(RuntimeError):
        sessions_query(tilde_inst, "SELECT content FROM messages")


def test_p0_2_a4a99ba_cached_file_c_root_workspace_v1_rejected_and_purged(tmp_path: Path):
    """v1 Pass 17 P0-2: Cached a4a99ba file:///C:/ sessions (workspace_version=1, cwd='file:///C:') fail closed and purge."""
    inst = make_vault(tmp_path, "p17_a4a_root")
    import_session(inst, tmp_path, [{"id": "1", "role": "user", "content": "LegacyA4ACRootSecret92"}], session_id="s_root", cwd="file:///C:/")
    scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
    scon.execute("UPDATE sessions SET cwd = 'file:///C:', cwds_json = '[\"file:///C:\"]', adapter_version = 9, workspace_version = 1 WHERE id = 'import:s_root'")
    scon.commit()
    scon.close()
    _append_toml(inst, 'exclude_cwd_prefixes = ["file:///C:/"]')

    assert search_sessions(inst, "LegacyA4ACRootSecret92") == []
    assert search_sessions(inst, "LegacyA4ACRootSecret92", semantic_hook=StubDenseHook()) == []
    assert get_session(inst, "import:s_root")["found"] is False
    with pytest.raises(RuntimeError):
        sessions_query(inst, "SELECT id FROM sessions")

    sync_sessions(inst, roots=harness_roots(tmp_path), force=True)
    assert sessions_query(inst, "SELECT id FROM sessions")["rows"] == []
