"""Phase 2 session tests: B2 title secret scrub, H1 tombstone race & backup restore, H2 unified audit forget,
M2 Hermes per-session caching + stale T3 title refresh, and 3-sync idempotency.
"""
from __future__ import annotations

import json
import os
import sqlite3
import stat
import tarfile
from pathlib import Path

import pytest

from brill_brain import cli, ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import get_session, search_sessions, sessions_query, sessions_status, sync_sessions


def _write_t3_antigravity_session(profile_root: Path, conv_id: str, user_msg: str, asst_msg: str) -> None:
    logs = profile_root / conv_id / ".system_generated" / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    envelope = (
        "<t3_code_instructions>\n## T3 Code interaction mode: Default\nLong system prompt...\n</t3_code_instructions>\n\n"
        f"<user_request>\n{user_msg}\n</user_request>"
        "<runtime_info>You are running in T3 Code</runtime_info>"
    )
    rows = [
        {"type": "USER_INPUT", "step_index": 1, "created_at": "2026-12-30T01:00:00Z", "content": envelope},
        {"type": "PLANNER_RESPONSE", "step_index": 2, "created_at": "2026-12-30T01:00:05Z", "content": asst_msg},
    ]
    (logs / "transcript.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")


def _write_claude_session(claude_root: Path, sess_id: str, user_msg: str, asst_msg: str) -> None:
    proj = claude_root / "demo-proj"
    proj.mkdir(parents=True, exist_ok=True)
    rows = [
        {"type": "user", "sessionId": sess_id, "cwd": "/tmp/demo", "timestamp": "2026-12-30T02:00:00Z", "uuid": "u1", "message": {"role": "user", "content": user_msg}},
        {"type": "assistant", "sessionId": sess_id, "cwd": "/tmp/demo", "timestamp": "2026-12-30T02:00:04Z", "uuid": "a1", "message": {"role": "assistant", "content": [{"type": "text", "text": asst_msg}]}},
    ]
    (proj / f"{sess_id}.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")


def _write_hermes_db(db_path: Path, count: int = 3) -> None:
    con = sqlite3.connect(str(db_path))
    con.executescript("""
        CREATE TABLE sessions (id TEXT PRIMARY KEY, source TEXT, title TEXT, cwd TEXT, started_at REAL, ended_at REAL);
        CREATE TABLE messages (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, role TEXT, content TEXT, timestamp REAL);
    """)
    for i in range(1, count + 1):
        sid = f"h-sess-{i}"
        con.execute("INSERT INTO sessions VALUES (?, 'cli', ?, '/tmp/h', ?, ?)", (sid, f"Hermes chat {i}", 1700000000.0 + i, 1700000010.0 + i))
        con.execute("INSERT INTO messages (session_id, role, content, timestamp) VALUES (?, 'user', ?, ?)", (sid, f"Question {i} on deployment", 1700000001.0 + i))
        con.execute("INSERT INTO messages (session_id, role, content, timestamp) VALUES (?, 'assistant', ?, ?)", (sid, f"Answer {i} on deployment", 1700000005.0 + i))
    con.commit()
    con.close()


def test_sessions_default_off_until_consented(tmp_path: Path):
    inst = tmp_path / "brain"
    store.init_instance(inst, name="brain", record_sessions=False)
    res = sync_sessions(inst)
    assert res["status"] == "disabled"
    assert not (inst / "sessions.sqlite3").exists()


def test_b2_secret_never_leaks_into_session_title_or_db(tmp_path: Path):
    """B2 regression: secret in first user prompt must NEVER survive in sessions.title, get_session, or search."""
    inst = tmp_path / "brain"
    claude_root = tmp_path / "claude_projects"
    secret = "sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
    _write_claude_session(
        claude_root,
        "claude-secret-1",
        f"My secret key is {secret} do not store it",
        "Acknowledged, using environment variables for deployment keys instead.",
    )
    store.init_instance(inst, name="brain", record_sessions=True)
    roots = SessionRoots(
        claude_root=claude_root,
        codex_root=tmp_path / "x1",
        grok_root=tmp_path / "x2",
        hermes_db=tmp_path / "x3.db",
        antigravity_root=tmp_path / "x4",
    )
    s1 = sync_sessions(inst, roots=roots)
    assert s1["skipped_secrets"] == 1

    # Even when searching for the retained assistant reply, the returned title must NOT contain the secret!
    hits = search_sessions(inst, "environment variables deployment")
    assert len(hits) == 1
    assert secret not in hits[0]["title"]

    sess_item = get_session(inst, "claude:claude-secret-1")["item"]
    assert secret not in sess_item["title"]

    con = sqlite3.connect(str(inst / "sessions.sqlite3"))
    try:
        for tbl in ("sessions", "messages", "messages_fts"):
            blob = json.dumps(con.execute(f"SELECT * FROM {tbl}").fetchall())
            assert secret not in blob, f"secret leaked into sessions.sqlite3.{tbl}"
    finally:
        con.close()


def test_t3_idempotency_hermes_per_session_cache_and_stale_title_refresh(tmp_path: Path):
    """M2 regression: 3 Hermes sessions sync 3, 0, 0; stale adapter_version=1 T3 title refreshes cleanly."""
    inst = tmp_path / "brain"
    t3_root = tmp_path / "t3_brain"
    hermes_db = tmp_path / "hermes_state.db"
    _write_t3_antigravity_session(
        t3_root,
        "conv-alpha-1",
        "Set up automated nightly PostgreSQL snapshots",
        "Configured pg_dump cron job and verified checksum.",
    )
    _write_hermes_db(hermes_db, count=3)

    store.init_instance(inst, name="brain", record_sessions=True, antigravity_profiles={"t3": str(t3_root)})
    roots = SessionRoots(
        claude_root=tmp_path / "x1",
        codex_root=tmp_path / "x2",
        grok_root=tmp_path / "x3",
        hermes_db=hermes_db,
        antigravity_root=tmp_path / "x4",
        antigravity_profiles=(("t3", t3_root),),
    )

    s1 = sync_sessions(inst, roots=roots)
    s2 = sync_sessions(inst, roots=roots)
    s3 = sync_sessions(inst, roots=roots)
    assert s1["sessions_indexed"] == 4  # 1 T3 + 3 Hermes
    assert s2["sessions_indexed"] == 0  # Hermes 3 unchanged -> 0!
    assert s3["sessions_indexed"] == 0

    mode = stat.S_IMODE(os.stat(inst / "sessions.sqlite3").st_mode)
    assert mode == 0o600

    # Simulate an older cached T3 row with <t3_code_instructions> title and adapter_version=1
    con = sqlite3.connect(str(inst / "sessions.sqlite3"))
    con.execute(
        "UPDATE sessions SET title = '<t3_code_instructions> old wrapper', adapter_version = 1 WHERE id = 'antigravity:t3:conv-alpha-1'"
    )
    con.commit()
    con.close()

    # Re-sync MUST invalidate and repair the stale T3 title!
    s4 = sync_sessions(inst, roots=roots)
    assert s4["sessions_indexed"] == 1
    row = sessions_query(inst, "SELECT title FROM sessions WHERE id = 'antigravity:t3:conv-alpha-1'")["rows"][0]
    assert row["title"] == "Set up automated nightly PostgreSQL snapshots"


def test_h1_h2_session_tombstone_survives_backup_restore_and_cli_audit(tmp_path: Path):
    """H1 & H2 regression: `sessions forget` writes audit log; backup restore never resurrects forgotten chat."""
    inst = tmp_path / "brain"
    claude_root = tmp_path / "claude"
    _write_claude_session(claude_root, "chat-99", "Private chat topic zeta", "Reply zeta")
    store.init_instance(inst, name="brain", record_sessions=True)
    roots = SessionRoots(
        claude_root=claude_root,
        codex_root=tmp_path / "x1",
        grok_root=tmp_path / "x2",
        hermes_db=tmp_path / "x3.db",
        antigravity_root=tmp_path / "x4",
    )
    sync_sessions(inst, roots=roots)
    assert sessions_status(inst)["sessions"] == 1

    # CLI `sessions forget` MUST go through ledger.forget and log an audit entry!
    rc = cli.main(["sessions", "forget", "claude:chat-99", "--instance", str(inst), "--reason", "cleanup"])
    assert rc == 0
    lcon = sqlite3.connect(str(inst / "brain.sqlite3"))
    wl_count = lcon.execute("SELECT count(*) FROM write_log WHERE target_type='session' AND target_id='claude:chat-99'").fetchone()[0]
    lcon.close()
    assert wl_count == 1

    # Back up brain.sqlite3, restore into a brand-new folder (NO sessions.sqlite3 copied!), and sync again:
    bk = store.backup_instance(inst, tmp_path / "bk", label="after-forget")
    restored = tmp_path / "restored"
    restored.mkdir()
    with tarfile.open(bk["bundle"], "r:gz") as tar:
        if hasattr(tarfile, "data_filter"):
            tar.extractall(restored, filter="data")
        else:
            tar.extractall(restored)

    sync_sessions(restored, roots=roots)
    assert sessions_status(restored)["sessions"] == 0
    assert search_sessions(restored, "zeta") == []
