"""Comprehensive regression tests locking ALL 15 Pass 4 findings (B1, H1-H5, M1-M7, L1-L2)."""
from __future__ import annotations

import json
import os
import shlex
import sqlite3
import stat
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
from brill_brain import cli, connect, doctor, ledger, mcp_server, search, store, wording  # noqa: E402
from brill_brain.sessions.adapters import SessionRoots  # noqa: E402
from brill_brain.sessions.store import get_session, search_sessions, sessions_query, sync_sessions  # noqa: E402


def _make_cli_wrapper(tmp_path: Path) -> Path:
    wrapper = tmp_path / "brill-brain"
    src_dir = ROOT / "src"
    wrapper.write_text(
        f"#!/bin/sh\nPYTHONPATH={shlex.quote(str(src_dir))} exec {shlex.quote(sys.executable)} -m brill_brain.cli \"$@\"\n",
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    return wrapper


def test_pass4_b1_h3_h4_unreadable_ledger_readonly_mcp_and_fts_shadow_scrubbing(tmp_path: Path):
    """B1, H3, H4 regressions:
    - B1: When brain.sqlite3 is unreadable, ALL session reads (get, search, sessions_query) fail closed!
    - H3: Unlocked MCP sessions_query NEVER mutates sessions.sqlite3 (strictly read-only).
    - H4: Forgotten session text is physically absent from messages_fts_data/WAL AND shadow tables are blocked in SQL.
    """
    inst = tmp_path / "b1-h3-h4"
    claude_root = tmp_path / "claude"
    proj = claude_root / "p"
    proj.mkdir(parents=True)
    marker = "UniqueSyntheticMarkerPass4XYZ777"
    for sid, txt in (("s-keep", "KeepHealthyChatAlpha"), ("s-drop", f"Sensitive {marker} payload")):
        (proj / f"{sid}.jsonl").write_text(
            json.dumps({
                "type": "user", "sessionId": sid, "timestamp": "2026-12-30T01:00:00Z", "uuid": f"u-{sid}",
                "message": {"role": "user", "content": txt},
            }) + "\n",
            encoding="utf-8",
        )
    store.init_instance(inst, name="b1-h3-h4", record_sessions=True)
    roots = SessionRoots(claude_root=claude_root, codex_root=tmp_path / "x1", grok_root=tmp_path / "x2", hermes_db=tmp_path / "x3", antigravity_root=tmp_path / "x4")
    sync_sessions(inst, roots=roots)

    # Hold write lock during forget so tombstone exists in ledger while archive still holds s-drop
    lock_con = sqlite3.connect(str(inst / "sessions.sqlite3"), timeout=5.0)
    lock_con.isolation_level = None
    lock_con.execute("BEGIN IMMEDIATE")
    try:
        import brill_brain.sessions.store as sstore
        orig_forget = sstore.forget_session
        sstore.forget_session = lambda d, sid, timeout=0.1: orig_forget(d, sid, timeout=0.1)
        try:
            res = ledger.forget(inst, "claude:s-drop", reason="privacy", agent="tester")
        finally:
            sstore.forget_session = orig_forget
        assert res["archive_purged"] is False

        # B1: Make brain.sqlite3 unreadable -> MCP get, search, sessions_query MUST ALL fail closed!
        db_file = inst / "brain.sqlite3"
        db_file.chmod(0o000)
        try:
            for tool_name, tool_args in (
                ("get", {"entity": "session", "id": "claude:s-drop"}),
                ("search", {"query": marker, "entities": ["session"]}),
                ("sessions_query", {"sql": "SELECT content FROM messages"}),
            ):
                txt, is_err = mcp_server.run_tool(inst, tool_name, tool_args)
                assert is_err is True, f"{tool_name} must fail closed when ledger unreadable!"
                assert marker not in txt
        finally:
            db_file.chmod(0o600)
    finally:
        lock_con.execute("ROLLBACK")
        lock_con.close()

    # H3: After unlock, MCP sessions_query MUST NOT write/mutate sessions.sqlite3!
    con_before = sqlite3.connect(str(inst / "sessions.sqlite3"))
    counts_before = [
        con_before.execute("SELECT count(*) FROM sessions").fetchone()[0],
        con_before.execute("SELECT count(*) FROM messages").fetchone()[0],
        con_before.execute("SELECT count(*) FROM messages_fts").fetchone()[0],
        con_before.execute("SELECT count(*) FROM forgotten_sessions").fetchone()[0],
    ]
    con_before.close()

    txt, is_err = mcp_server.run_tool(inst, "sessions_query", {"sql": "SELECT content FROM messages"})
    assert is_err is True
    assert marker not in txt

    con_after = sqlite3.connect(str(inst / "sessions.sqlite3"))
    counts_after = [
        con_after.execute("SELECT count(*) FROM sessions").fetchone()[0],
        con_after.execute("SELECT count(*) FROM messages").fetchone()[0],
        con_after.execute("SELECT count(*) FROM messages_fts").fetchone()[0],
        con_after.execute("SELECT count(*) FROM forgotten_sessions").fetchone()[0],
    ]
    con_after.close()
    assert counts_after == counts_before, f"MCP sessions_query mutated sessions.sqlite3: {counts_before} -> {counts_after}"

    # Now finish purge via audited CLI sync -> verify H4: ZERO bytes of marker in messages_fts_data or raw DB files!
    sync_sessions(inst, roots=roots)
    ro = sqlite3.connect(f"{(inst / 'sessions.sqlite3').resolve().as_uri()}?mode=ro", uri=True)
    for tbl in ("messages_fts_data", "messages_fts_idx", "messages_fts_content"):
        for row in ro.execute(f"SELECT * FROM {tbl}").fetchall():
            for col in row:
                raw_b = col if isinstance(col, bytes) else str(col).encode()
                assert marker.lower().encode() not in raw_b.lower(), f"Marker survived in {tbl}!"
    ro.close()
    for f in inst.glob("sessions.sqlite3*"):
        assert marker.lower().encode() not in f.read_bytes().lower(), f"Marker survived in raw file {f.name}!"

    # H4: Shadow tables and sqlite_master MUST be blocked by sessions_query!
    for bad_sql in (
        "SELECT * FROM messages_fts_data",
        "SELECT * FROM \"messages_fts_data\"",
        "SELECT * FROM sqlite_master",
        "SELECT * FROM messages_fts, messages_fts_data",
    ):
        with pytest.raises(ValueError, match="not permitted"):
            sessions_query(inst, bad_sql)

    # Legitimate logical queries (including FTS MATCH) still succeed!
    ok_q = sessions_query(inst, "SELECT session_fk, content FROM messages_fts WHERE messages_fts MATCH 'KeepHealthyChatAlpha'")
    assert ok_q["count"] == 1


def test_pass4_h1_m1_m2_m3_hermes_yaml_perms_undo_readback_and_doctor_env(tmp_path: Path, monkeypatch):
    """H1, M1, M2, M3 regressions."""
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("HERMES_HOME", str(fake_home / ".hermes"))
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.setenv("PATH", "/usr/bin:/bin")

    inst = fake_home / "Brains" / "alex-ledger"
    store.init_instance(inst, name="alex-ledger", principal="Alex Rivera")
    wrapper = _make_cli_wrapper(tmp_path)

    # H1a: inline flow mapping `mcp_servers: {existing: {command: /bin/echo}}` MUST fail closed without mutating!
    hdir = fake_home / ".hermes"
    hdir.mkdir()
    hcfg = hdir / "config.yaml"
    inline_yaml = 'mcp_servers: {existing: {command: /bin/echo}}\n'
    hcfg.write_text(inline_yaml, encoding="utf-8")
    hcfg.chmod(0o600)
    r_inline = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(wrapper))
    assert r_inline["overall"] == "incomplete"
    assert hcfg.read_text(encoding="utf-8") == inline_yaml
    assert stat.S_IMODE(hcfg.stat().st_mode) == 0o600

    # H1b + M1: quoted top-level `"mcp_servers":` preserves existing server AND preserves 0600 permissions!
    quoted_yaml = '"mcp_servers":\n  other_srv:\n    url: http://127.0.0.1:8799/mcp\n'
    hcfg.write_text(quoted_yaml, encoding="utf-8")
    hcfg.chmod(0o600)
    r_qadd = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(wrapper))
    assert r_qadd["overall"] == "restart_required"
    assert stat.S_IMODE(hcfg.stat().st_mode) == 0o600
    parsed = connect._parse_hermes_mcp_servers(hcfg.read_text(encoding="utf-8"))
    assert "other_srv" in parsed and "brill-brain-alex-ledger" in parsed
    # Undo preserves other_srv AND 0600 permissions!
    r_qrm = connect.connect_all(inst, targets=["hermes"], remove=True, dry_run=False, command=str(wrapper))
    assert r_qrm["overall"] == "removed"
    assert stat.S_IMODE(hcfg.stat().st_mode) == 0o600
    parsed_after = connect._parse_hermes_mcp_servers(hcfg.read_text(encoding="utf-8"))
    assert "other_srv" in parsed_after and "brill-brain-alex-ledger" not in parsed_after
    hcfg.unlink()

    # M2: Codex stub exits 0 on remove but leaves unreadable config -> MUST return 'incomplete' / 'failed', NOT 'removed'!
    stub_bin = tmp_path / "stubs"
    stub_bin.mkdir()
    state_file = tmp_path / "codex_removed"
    (stub_bin / "codex").write_text(
        f"""#!/bin/sh
if [ "$1" = "mcp" ] && [ "$2" = "get" ]; then
  if [ -f "{state_file}" ]; then
    echo "corrupt unreadable config" >&2
    exit 1
  fi
  echo '{{"name":"brill-brain-alex-ledger","enabled":true,"transport":{{"type":"stdio","command":"{wrapper}","args":["serve","--instance","{inst.resolve()}"]}}}}'
  exit 0
fi
if [ "$1" = "mcp" ] && [ "$2" = "remove" ]; then
  touch "{state_file}"
  exit 0
fi
exit 0
""",
        encoding="utf-8",
    )
    (stub_bin / "codex").chmod(0o755)
    monkeypatch.setenv("PATH", f"{stub_bin}:/usr/bin:/bin")
    rm_m2 = connect.connect_all(inst, targets=["codex"], remove=True, dry_run=False, command=str(wrapper))
    assert rm_m2["overall"] == "incomplete"
    assert rm_m2["results"][0]["status"] == "failed"

    # M3: T3 registration with broken PYTHONHOME in transport.env MUST FAIL doctor!
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    (fake_home / ".t3" / "userdata").mkdir(parents=True)
    (fake_home / ".t3" / "userdata" / "settings.json").write_text(
        json.dumps({
            "mcpServers": {
                "brill-brain-alex-ledger": {
                    "enabled": True,
                    "transport": {
                        "type": "stdio",
                        "command": str(wrapper),
                        "args": ["serve", "--instance", str(inst.resolve())],
                        "env": {"PYTHONHOME": "/nonexistent/broken/pythonhome"},
                    },
                }
            }
        }),
        encoding="utf-8",
    )
    doc_env = doctor.run_doctor(inst, smoke=False, command=str(wrapper))
    assert doc_env["ok"] is False
    hc = next(c for c in doc_env["checks"] if c["name"] == "harness_configs")
    assert hc["status"] == "fail" and "t3" in hc["detail"]


def test_pass4_h2_h5_m4_m5_m6_m7_l1_l2_toc_checkpoints_search_and_init(tmp_path: Path, monkeypatch):
    """H2, H5, M4, M5, M6, M7, L1, L2 regressions."""
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))

    # L2: `brill-brain init --principal "Jordan Lee"` creates ~/Brains/jordan-ledger!
    rc = cli.main(["init", "--principal", "Jordan Lee"])
    assert rc == 0
    inst = (fake_home / "Brains" / "jordan-ledger").resolve()
    assert (inst / "brain.sqlite3").is_file()

    # H2: Empty TOC examples MUST explicitly include `--instance <quoted inst>`!
    toc = search.build_toc(inst)
    inst_q = shlex.quote(str(inst))
    assert f"--instance {inst_q}" in toc

    # H5: rec-cp- prefix is reserved for checkpoints (remember rejects it); legacy collision rejected too!
    with pytest.raises(ledger.LedgerError, match="reserved for project checkpoints"):
        ledger.remember(inst, "Personal note", record_id="rec-cp-research", project="personal")
    # Simulate a legacy DB row with id='rec-cp-legacy' of kind='note' in project='personal'
    wcon = store.connect_rw(inst)
    sid = "src-legacy-cp"
    wcon.execute(
        "INSERT INTO sources (id, kind, author, title, content, location, created_at) VALUES (?, 'user', 'Jordan', 'Legacy', 'Keep me', '', '2026-12-30T00:00:00Z')",
        (sid,),
    )
    wcon.execute(
        "INSERT INTO records (id, kind, title, body, status, confidence, project_id, source_id, next_step, due_date, owner, version, created_at, updated_at, updated_by) "
        "VALUES ('rec-cp-legacy', 'note', 'Legacy note', 'Keep me', 'active', 'user_confirmed', 'personal', ?, '', '', '', 1, '2026-12-30T00:00:00Z', '2026-12-30T00:00:00Z', 'user')",
        (sid,),
    )
    wcon.commit()
    wcon.close()
    with pytest.raises(ledger.LedgerError, match="collides with existing note"):
        ledger.checkpoint(inst, project="legacy", summary="Overwrite attempt", next_step="Next")

    # M7: Agent checkpoint replacing a user_confirmed checkpoint resets confidence to agent_observed!
    cp1 = ledger.checkpoint(inst, project="work", summary="Step 1", next_step="Step 2")
    ledger.correct(inst, cp1["id"], "User confirmed state", confirmed=True)
    assert search.get_item(inst, "record", cp1["id"])["item"]["confidence"] == "user_confirmed"
    ledger.checkpoint(inst, project="work", summary="Agent new state", next_step="Step 3")
    assert search.get_item(inst, "record", cp1["id"])["item"]["confidence"] == "agent_observed"

    # L1: Fact remember and correct reject `--status forgotten` and invalid statuses!
    with pytest.raises(ledger.LedgerError, match="reserved for `brill-brain forget`"):
        ledger.remember(inst, key="app.mode", value="prod", status="forgotten")
    ledger.remember(inst, key="app.mode", value="prod")
    with pytest.raises(ledger.LedgerError, match="reserved for `brill-brain forget`"):
        ledger.correct(inst, "app.mode", "staging", status="forgotten")

    # M4: Scoped search (`project="work"`) MUST NOT leak personal titles into expanded_terms!
    ledger.remember(inst, "Private retreat details", title="Purple Cedar Reserve", project="personal")
    scoped_res = search.search(inst, "PCR", project="work")
    assert scoped_res["hits"] == []
    assert "purple cedar reserve" not in json.dumps(scoped_res["expanded_terms"]).lower()

    # M6: `organized` finds `organise` in ledger search, AND sessions search finds PageMill->Page Mill, slides->deck, keep->preserve!
    ledger.remember(inst, "We organise sprint planning every Monday.", title="Sprint cadence", project="work")
    org_hits = search.search(inst, "organized sprint", entities=["record"])["hits"]
    assert any("Sprint cadence" in h["title"] for h in org_hits)

    # Verify M6 in session search too
    claude_root = tmp_path / "claude_m6"
    pdir = claude_root / "p"
    pdir.mkdir(parents=True)
    for sid_name, content in (
        ("s-pm", "Updated Page Mill export settings today."),
        ("s-deck", "Finished the quarterly deck for leadership."),
        ("s-pres", "We preserve all audit logs for five years."),
    ):
        (pdir / f"{sid_name}.jsonl").write_text(
            json.dumps({
                "type": "user", "sessionId": sid_name, "timestamp": "2026-12-30T01:00:00Z", "uuid": f"u-{sid_name}",
                "message": {"role": "user", "content": content},
            }) + "\n",
            encoding="utf-8",
        )
    store.set_sessions_record(inst, True)
    roots = SessionRoots(claude_root=claude_root, codex_root=tmp_path / "x1", grok_root=tmp_path / "x2", hermes_db=tmp_path / "x3", antigravity_root=tmp_path / "x4")
    sync_sessions(inst, roots=roots)
    assert any(h["session_id"] == "claude:s-pm" for h in search_sessions(inst, "PageMill export"))
    assert any(h["session_id"] == "claude:s-deck" for h in search_sessions(inst, "quarterly slides"))
    assert any(h["session_id"] == "claude:s-pres" for h in search_sessions(inst, "keep audit logs"))

    # M5: TOC must stay well under 50 ms even with a populated sessions archive (no PRAGMA integrity_check in TOC!)
    t0 = time.perf_counter()
    search.build_toc(inst)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 50.0, f"TOC took {elapsed_ms:.2f} ms (> 50 ms contract)"
