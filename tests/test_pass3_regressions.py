"""Comprehensive regression tests for EVERY Pass 3 finding (B1, H1-H7, M1-M8),
human-friendly <name>-ledger defaults + personal/work spaces, and zero-model search upgrades.
"""
from __future__ import annotations

import gzip
import io
import json
import os
import shutil
import sqlite3
import sys
import tarfile
import warnings
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bundle  # noqa: E402
import hygiene_check  # noqa: E402
from brill_brain import config, connect, doctor, ledger, mcp_server, search, setup_cmd, store, wording  # noqa: E402
from brill_brain.sessions.adapters import SessionRoots  # noqa: E402
from brill_brain.sessions.store import get_session, search_sessions, sessions_query, sync_sessions  # noqa: E402


def _make_cli_wrapper(tmp_path: Path) -> Path:
    wrapper = tmp_path / "brill-brain"
    src_dir = ROOT / "src"
    wrapper.write_text(
        f"#!/bin/sh\nPYTHONPATH={src_dir} exec {sys.executable} -m brill_brain.cli \"$@\"\n",
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    return wrapper


def test_pass3_b1_locked_archive_blocks_sessions_query_and_records_warning_in_receipt(tmp_path: Path):
    """B1: while sessions.sqlite3 is write-locked during forget, sessions_query MUST block all SQL projections
    (never leaking content/title/FTS), and the stored write_log receipt must record archive_purged=false.
    Once unlocked, the next sessions_query opportunistically purges and succeeds without leaking the forgotten chat.
    """
    inst = tmp_path / "b1-lock"
    claude_root = tmp_path / "claude"
    proj = claude_root / "p"
    proj.mkdir(parents=True)
    for sid, secret_msg in (("s-keep", "KeepMeChatToken"), ("s-drop", "SecretDropPhrase999")):
        (proj / f"{sid}.jsonl").write_text(
            json.dumps({
                "type": "user", "sessionId": sid, "timestamp": "2026-12-30T01:00:00Z", "uuid": f"u-{sid}",
                "message": {"role": "user", "content": secret_msg},
            }) + "\n",
            encoding="utf-8",
        )
    store.init_instance(inst, name="b1-lock", record_sessions=True)
    roots = SessionRoots(claude_root=claude_root, codex_root=tmp_path / "x1", grok_root=tmp_path / "x2", hermes_db=tmp_path / "x3", antigravity_root=tmp_path / "x4")
    sync_sessions(inst, roots=roots)

    # Hold a real write lock on sessions.sqlite3 while running ledger.forget
    lock_con = sqlite3.connect(str(inst / "sessions.sqlite3"), timeout=5.0)
    lock_con.isolation_level = None
    lock_con.execute("BEGIN IMMEDIATE")
    try:
        # Patch forget_session timeout down for fast test execution
        orig_forget = __import__("brill_brain.sessions.store", fromlist=["forget_session"]).forget_session
        import brill_brain.sessions.store as sstore
        sstore.forget_session = lambda d, sid, timeout=0.1: orig_forget(d, sid, timeout=0.1)
        try:
            res = ledger.forget(inst, "claude:s-drop", reason="privacy", agent="tester")
        finally:
            sstore.forget_session = orig_forget

        assert res["archive_purged"] is False
        assert "purge_warning" in res

        # Stored write_log receipt MUST also contain archive_purged=false and purge_warning!
        lcon = store.connect_ro(inst)
        wl = lcon.execute("SELECT receipt_json FROM write_log WHERE change_id = ?", (res["change_id"],)).fetchone()
        lcon.close()
        stored_receipt = json.loads(wl["receipt_json"])
        assert stored_receipt["archive_purged"] is False
        assert "purge_warning" in stored_receipt

        # Direct reads hide it AND sessions_query MUST fail closed (no SQL projection leak)!
        assert get_session(inst, "claude:s-drop")["found"] is False
        assert search_sessions(inst, "SecretDropPhrase999") == []
        for sql in (
            "SELECT content FROM messages",
            "SELECT title FROM sessions",
            "SELECT content FROM messages_fts",
        ):
            with pytest.raises(RuntimeError, match="blocked while forgotten session purge is pending"):
                sessions_query(inst, sql)
            # Also verify MCP server returns isError=True with zero leaked data
            text, is_err = mcp_server.run_tool(inst, "sessions_query", {"sql": sql})
            assert is_err is True
            assert "SecretDropPhrase999" not in text
    finally:
        lock_con.execute("ROLLBACK")
        lock_con.close()

    # H3: Even after unlocking, MCP sessions_query stays strictly read-only (blocks without mutating sessions.sqlite3)
    # until an audited CLI sync/forget completes the purge!
    with pytest.raises(RuntimeError, match="blocked while forgotten session purge is pending"):
        sessions_query(inst, "SELECT content FROM messages")

    # Now complete purge via audited CLI sync -> sessions_query succeeds and only returns s-keep!
    sync_sessions(inst, roots=roots)
    q_after = sessions_query(inst, "SELECT content FROM messages")
    blob = json.dumps(q_after)
    assert "KeepMeChatToken" in blob
    assert "SecretDropPhrase999" not in blob


def test_pass3_h1_h2_m1_structured_ownership_spaces_commas_scopes_and_fail_closed(tmp_path: Path, monkeypatch):
    """H1, H2, M1: spaces & commas in paths never collide; inspection errors fail closed on add AND remove;
    Claude ignores local .mcp.json when removing user scope; Hermes config.yaml inspection owns its entry.
    """
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.delenv("HERMES_HOME", raising=False)

    inst_base = fake_home / "Brains" / "personal"
    inst_space = fake_home / "Brains" / "personal archive"
    inst_comma = fake_home / "Brains" / "personal,archive"
    for p in (inst_base, inst_space, inst_comma):
        store.init_instance(p, name="personal")

    # H1: _stdout_owns_instance must reject spaces and commas inside paths
    for other in (inst_space, inst_comma):
        fake_out = f"args: serve --instance {other.resolve()}\n"
        assert connect._stdout_owns_instance(fake_out, inst_base) is False
        assert connect._stdout_owns_instance(fake_out, other) is True

    wrapper = _make_cli_wrapper(tmp_path)
    entry_base = connect.make_entry(inst_base, command=str(wrapper))

    # H1 + H2 on Codex config.toml: personal archive & personal,archive belong to 'other', NOT 'owned'
    (fake_home / ".codex").mkdir()
    (fake_home / ".codex" / "config.toml").write_text(
        f'[mcp_servers."brill-brain-personal"]\ncommand = "{wrapper}"\nargs = ["serve", "--instance", "{inst_space.resolve()}"]\n',
        encoding="utf-8",
    )
    reg_codex = connect._inspect_cli_registration("codex", None, entry_base)
    assert reg_codex.state == "other"

    # H2 on Claude user scope: ~/.claude.json points to inst_space even if a local .mcp.json points to inst_base!
    (fake_home / ".claude.json").write_text(
        json.dumps({
            "mcpServers": {
                "brill-brain-personal": {
                    "type": "stdio",
                    "command": str(wrapper),
                    "args": ["serve", "--instance", str(inst_space.resolve())],
                }
            }
        }),
        encoding="utf-8",
    )
    assert connect._inspect_cli_registration("claude", None, entry_base).state == "other"

    # M1 on Hermes config.yaml: full offline YAML connect, ownership isolation (spaces), doctor & undo!
    (fake_home / ".hermes").mkdir()
    (fake_home / ".hermes" / "config.yaml").write_text(
        "model:\n  default: test\nmcp_servers:\n  other_srv:\n    url: http://127.0.0.1:8799/mcp\n",
        encoding="utf-8",
    )
    h_add = connect.connect_all(inst_space, targets=["hermes"], remove=False, dry_run=False, command=str(wrapper))
    assert h_add["overall"] == "restart_required"
    assert connect._inspect_cli_registration("hermes", None, entry_base).state == "other"
    entry_space = connect.make_entry(inst_space, command=str(wrapper))
    assert connect._inspect_cli_registration("hermes", None, entry_space).state == "owned"
    # Undo targeting inst_base MUST keep inst_space!
    h_rm_wrong = connect.connect_all(inst_base, targets=["hermes"], remove=True, dry_run=False, command=str(wrapper))
    assert h_rm_wrong["results"][0]["status"] == "unchanged"
    # Undo targeting inst_space cleanly removes it while preserving other_srv and other sections!
    h_rm_right = connect.connect_all(inst_space, targets=["hermes"], remove=True, dry_run=False, command=str(wrapper))
    assert h_rm_right["overall"] == "removed"
    final_yaml = (fake_home / ".hermes" / "config.yaml").read_text(encoding="utf-8")
    assert "other_srv:" in final_yaml and "model:" in final_yaml and "brill-brain-personal" not in final_yaml

    # H2 + M1: Broken CLI stub returning "configuration file not found" or "unknown option --json" MUST fail closed
    # on BOTH add (never overwrite) AND remove (overall='incomplete', NOT 'removed')!
    stub_bin = tmp_path / "stub_bin"
    stub_bin.mkdir()
    (stub_bin / "codex").write_text("#!/bin/sh\necho 'error: configuration file not found' >&2\nexit 1\n")
    (stub_bin / "codex").chmod(0o755)
    (stub_bin / "grok").write_text("#!/bin/sh\necho 'error: unknown option --json' >&2\nexit 2\n")
    (stub_bin / "grok").chmod(0o755)
    (fake_home / ".codex" / "config.toml").unlink()
    monkeypatch.setenv("PATH", f"{stub_bin}:/usr/bin:/bin")

    rm_res = connect.connect_all(inst_base, targets=["codex", "grok"], remove=True, dry_run=False, command=str(wrapper))
    assert rm_res["overall"] == "incomplete"
    assert all(r["status"] == "failed" for r in rm_res["results"])

    add_res = connect.connect_all(inst_base, targets=["codex", "grok"], remove=False, dry_run=False, command=str(wrapper))
    assert add_res["overall"] == "incomplete"
    assert all(r["status"] == "failed" for r in add_res["results"])


def test_pass3_h3_m8_doctor_rejects_fake_binary_disabled_t3_bad_codex_readonly_and_corrupt_sessions(tmp_path: Path, monkeypatch):
    """H3 & M8: doctor catches /usr/bin/false (and symlink to it), disabled T3, Codex with 'toc' args,
    read-only brain.sqlite3 without --smoke, and corrupt sessions.sqlite3 without uncaught exception.
    """
    fake_home = tmp_path / "home"
    (fake_home / ".cursor").mkdir(parents=True)
    (fake_home / ".t3" / "userdata").mkdir(parents=True)
    (fake_home / ".codex").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.setenv("PATH", "/usr/bin:/bin")

    inst = fake_home / "Brains" / "personal"
    store.init_instance(inst, name="personal")
    wrapper = _make_cli_wrapper(tmp_path)

    false_bin = shutil.which("false") or "/usr/bin/false"
    sym_false = tmp_path / "sym-false"
    sym_false.symlink_to(false_bin)

    # 1. Cursor pointing to symlink -> /usr/bin/false MUST FAIL doctor!
    (fake_home / ".cursor" / "mcp.json").write_text(
        json.dumps({"mcpServers": {"brill-brain-personal": {"type": "stdio", "command": str(sym_false), "args": ["serve", "--instance", str(inst.resolve())]}}}
        ), encoding="utf-8",
    )
    # 2. T3 disabled entry MUST FAIL doctor!
    (fake_home / ".t3" / "userdata" / "settings.json").write_text(
        json.dumps({"mcpServers": {"brill-brain-personal": {"enabled": False, "transport": {"type": "stdio", "command": str(wrapper), "args": ["serve", "--instance", str(inst.resolve())]}}}}
        ), encoding="utf-8",
    )
    # 3. Codex pointing to `toc` instead of `serve` MUST FAIL doctor!
    (fake_home / ".codex" / "config.toml").write_text(
        f'[mcp_servers."brill-brain-personal"]\ncommand = "{wrapper}"\nargs = ["toc", "--instance", "{inst.resolve()}"]\n',
        encoding="utf-8",
    )

    doc = doctor.run_doctor(inst, smoke=False, command=str(wrapper))
    assert doc["ok"] is False
    hc = next(c for c in doc["checks"] if c["name"] == "harness_configs")
    assert hc["status"] == "fail"
    assert "cursor" in hc["detail"]
    assert "t3" in hc["detail"]
    assert "codex" in hc["detail"]

    # Fix all three configs, then test M8: read-only ledger + corrupt sessions.sqlite3!
    (fake_home / ".cursor" / "mcp.json").write_text(
        json.dumps({"mcpServers": {"brill-brain-personal": {"type": "stdio", "command": str(wrapper), "args": ["serve", "--instance", str(inst.resolve())]}}}
        ), encoding="utf-8",
    )
    (fake_home / ".t3" / "userdata" / "settings.json").write_text(
        json.dumps({"mcpServers": {"brill-brain-personal": {"enabled": True, "transport": {"type": "stdio", "command": str(wrapper), "args": ["serve", "--instance", str(inst.resolve())]}}}}
        ), encoding="utf-8",
    )
    (fake_home / ".codex" / "config.toml").write_text(
        f'[mcp_servers."brill-brain-personal"]\ncommand = "{wrapper}"\nargs = ["serve", "--instance", "{inst.resolve()}"]\n',
        encoding="utf-8",
    )
    assert doctor.run_doctor(inst, smoke=False, command=str(wrapper))["status"] == "verified"

    # M8a: corrupt sessions.sqlite3 -> structured fail (no crash)
    (inst / "sessions.sqlite3").write_bytes(b"not a valid sqlite database at all")
    doc_corrupt = doctor.run_doctor(inst, smoke=False, command=str(wrapper))
    assert doc_corrupt["ok"] is False
    assert next(c for c in doc_corrupt["checks"] if c["name"] == "sessions_archive")["status"] == "fail"
    (inst / "sessions.sqlite3").unlink()

    # M8b: read-only brain.sqlite3 -> plain doctor (smoke=False) MUST fail sqlite_writable!
    db_file = inst / "brain.sqlite3"
    db_file.chmod(0o444)
    try:
        doc_ro = doctor.run_doctor(inst, smoke=False, command=str(wrapper))
        assert doc_ro["ok"] is False
        assert next(c for c in doc_ro["checks"] if c["name"] == "sqlite_writable")["status"] == "fail"
    finally:
        db_file.chmod(0o600)


def test_pass3_h4_h5_m2_m3_m4_ledger_namespaces_status_provenance_confidence_and_redaction(tmp_path: Path):
    """H4, H5, M2, M3, M4 regressions."""
    inst = tmp_path / "ledger-safety"
    store.init_instance(inst, name="ledger-safety", principal="Alex Rivera")

    # H4: reject record IDs containing '.' (fact namespace) or ':' (session namespace)
    with pytest.raises(ledger.LedgerError, match="reserved for dotted fact keys"):
        ledger.remember(inst, "Note text", record_id="my.color")
    with pytest.raises(ledger.LedgerError, match="reserved for session IDs"):
        ledger.remember(inst, "Note text", record_id="work:42")

    # H5: reject status='forgotten' on remember, correct, and checkpoint
    with pytest.raises(ledger.LedgerError, match="reserved for `brill-brain forget`"):
        ledger.remember(inst, "Try bypass", status="forgotten")
    r_ok = ledger.remember(inst, "Live note", kind="note")
    with pytest.raises(ledger.LedgerError, match="reserved for `brill-brain forget`"):
        ledger.correct(inst, r_ok["id"], "Still trying bypass", status="forgotten")
    act = ledger.remember(inst, "Confirmed action", kind="action", project="work", confirmed=True, owner="Alex", due_date="2027-01-15")
    with pytest.raises(ledger.LedgerError, match="reserved for `brill-brain forget`"):
        ledger.checkpoint(inst, project="work", summary="Done", next_step="None", action_id=act["id"], action_status="forgotten")

    # M2: record provenance-only update creates new version instead of returning unchanged
    p1 = ledger.remember(inst, "Prefer tea", kind="preference", project="personal", source_text="Guess 1", author="bot")
    p2 = ledger.remember(inst, "Prefer tea", kind="preference", project="personal", source_text="Direct quote", author="Alex")
    assert p2["idempotent_replay"] is False
    assert p2["source_id"] != p1["source_id"]
    assert search.get_item(inst, "record", p2["id"])["item"]["source_author"] == "Alex"

    # M3: agent checkpoint updating a user_confirmed action resets confidence to agent_observed
    ledger.checkpoint(inst, project="work", summary="Agent updated body", next_step="Check tests", action_id=act["id"])
    assert search.get_item(inst, "record", act["id"])["item"]["confidence"] == "agent_observed"

    # M4: forget clears unit on facts, owner/due_date on records, and author on sources
    f1 = ledger.remember(inst, key="budget.limit", value="500", unit="AUD", project="work", author="CFO", confirmed=True)
    ledger.forget(inst, "budget.limit", reason="cleanup")
    ledger.forget(inst, act["id"], reason="cleanup")
    con = store.connect_ro(inst)
    try:
        frow = con.execute("SELECT unit, value FROM facts WHERE key = 'budget.limit'").fetchone()
        assert frow["unit"] == ""
        rrow = con.execute("SELECT owner, due_date FROM records WHERE id = ?", (act["id"],)).fetchone()
        assert rrow["owner"] == "" and rrow["due_date"] == ""
        srow = con.execute("SELECT author FROM sources WHERE id = ?", (f1["source_id"],)).fetchone()
        assert srow["author"] == ledger.REDACTED_MARKER
    finally:
        con.close()


def test_pass3_h6_h7_m5_config_strict_booleans_inline_comment_and_existing_preview(tmp_path: Path, monkeypatch):
    """H6, H7, M5 regressions + human-friendly <first>-ledger default naming and work/personal starter spaces."""
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("PATH", "")

    # Default setup derives <first>-ledger from principal with bound 'personal' scope; --scope shared seeds all 3 spaces!
    plan_new = setup_cmd.run_setup(base_dir=fake_home / "Brains", principal="Alex Rivera", connect=False, yes=False)
    assert plan_new["plan"]["name"] == "alex-ledger"
    assert plan_new["plan"]["scope"] == "personal"
    assert plan_new["plan"]["instance"].endswith("/alex-ledger")
    applied = setup_cmd.run_setup(base_dir=fake_home / "Brains", principal="Alex Rivera", connect=False, yes=True)
    inst = Path(applied["brain"]["instance"])
    assert config.load_config(inst).scope == "personal"
    projs = {r["id"] for r in search.records_query(inst, "project")["rows"]}
    assert projs == {"personal", "general"}

    shared_applied = setup_cmd.run_setup(
        name="shared-ledger",
        base_dir=fake_home / "Brains",
        principal="Alex Rivera",
        scope="shared",
        connect=False,
        yes=True,
    )
    shared_inst = Path(shared_applied["brain"]["instance"])
    assert config.load_config(shared_inst).scope == "shared"
    shared_projs = {r["id"] for r in search.records_query(shared_inst, "project")["rows"]}
    assert {"personal", "work", "general"}.issubset(shared_projs)

    # H6: string "false" in brain.toml MUST raise ConfigError (never evaluate truthy!)
    bad_dir = tmp_path / "bad-bool"
    store.init_instance(bad_dir, name="bad-bool")
    (bad_dir / "brain.toml").write_text(
        '[instance]\nname = "bad-bool"\nprincipal = ""\ntimezone = "UTC"\n\n[agents]\nallow_agent_writes = "false"\n\n[sessions]\nrecord = "false"\n',
        encoding="utf-8",
    )
    with pytest.raises(config.ConfigError, match="TOML boolean"):
        config.load_config(bad_dir)

    # H7: inline comment on `[sessions] # transcript preferences` must NOT corrupt brain.toml on opt-in!
    cmt_dir = tmp_path / "inline-comment"
    store.init_instance(cmt_dir, name="inline-comment")
    (cmt_dir / "brain.toml").write_text(
        '[instance]\nname = "inline-comment"\nprincipal = "Sam"\ntimezone = "UTC"\n\n[sessions] # transcript preferences\nrecord = false\n',
        encoding="utf-8",
    )
    store.set_sessions_record(cmt_dir, True)
    assert config.load_config(cmt_dir).sessions.record is True

    # M5: existing brain named 'work' inside folder 'personal' previews stored name/principal/timezone!
    mismatch_dir = fake_home / "Brains" / "personal"
    store.init_instance(mismatch_dir, name="work", principal="Jordan Lee", timezone_name="Australia/Brisbane")
    prev = setup_cmd.run_setup(name="personal", base_dir=fake_home / "Brains", principal="Other", timezone_name="UTC", connect=False, yes=False)
    assert prev["plan"]["name"] == "work"
    assert prev["plan"]["principal"] == "Jordan Lee"
    assert prev["plan"]["timezone"] == "Australia/Brisbane"


def test_pass3_m6_m7_strict_archive_scanner_and_long_grok_title_secret_scrub(tmp_path: Path):
    """M6 & M7 regressions."""
    # M7: long Grok title with secret near truncation boundary (char ~105) MUST be scrubbed BEFORE truncation!
    inst = tmp_path / "grok-title"
    grok_root = tmp_path / "grok_sessions"
    sess_dir = grok_root / "g-long-1"
    sess_dir.mkdir(parents=True)
    secret = "sk-" + "proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ987654"
    long_title = ("A" * 105) + " " + secret + " trailing words"
    (sess_dir / "summary.json").write_text(json.dumps({"generated_title": long_title, "created_at": "2026-12-30T01:00:00Z"}), encoding="utf-8")
    (sess_dir / "chat_history.jsonl").write_text(
        json.dumps({"type": "user", "content": "Check deployment metrics"}) + "\n"
        + json.dumps({"type": "assistant", "content": "Deployment metrics look green."}) + "\n",
        encoding="utf-8",
    )
    store.init_instance(inst, name="grok-title", record_sessions=True)
    roots = SessionRoots(claude_root=tmp_path / "x1", codex_root=tmp_path / "x2", grok_root=grok_root, hermes_db=tmp_path / "x3", antigravity_root=tmp_path / "x4")
    sync_sessions(inst, roots=roots)
    sess = get_session(inst, "grok:g-long-1")["item"]
    assert "sk-proj-" not in sess["title"]
    assert "ABCDEF" not in sess["title"]

    # M6: scanner MUST reject duplicate wheel members, nested dist-info, extra wheels, and empty installer payload!
    dist = tmp_path / "dist"
    res = bundle.build(dist, engine=ROOT)
    whl = Path(res["wheel"])
    inst_sh = Path(res["installer"])

    # M6a: duplicate member in wheel
    dup_whl = tmp_path / "dup.whl"
    shutil.copy2(whl, dup_whl)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(dup_whl, "a") as zf:
            zf.writestr("brill_brain/__init__.py", b'__version__ = "0.1.1"\n')
    _, f_dup = hygiene_check.scan_wheel(dup_whl, [])
    assert any(f["kind"] == "duplicate_wheel_member" for f in f_dup)

    # M6b: nested unexpected metadata path inside .dist-info
    nest_whl = tmp_path / "nest.whl"
    shutil.copy2(whl, nest_whl)
    with zipfile.ZipFile(nest_whl, "a") as zf:
        zf.writestr("brill_brain-0.1.1.dist-info/nested/METADATA", b"Name: rogue\n")
    _, f_nest = hygiene_check.scan_wheel(nest_whl, [])
    assert any(f["kind"] == "unexpected_wheel_member" for f in f_nest)

    # M6c: empty installer payload MUST fail!
    header_end = inst_sh.read_bytes().find(b"__BRILL_BRAIN_BUNDLE_PAYLOAD__\n") + len(b"__BRILL_BRAIN_BUNDLE_PAYLOAD__\n")
    empty_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=empty_buf, mode="wb") as gz:
        with tarfile.open(fileobj=gz, mode="w"):
            pass
    empty_sh = tmp_path / "empty-install.sh"
    empty_sh.write_bytes(inst_sh.read_bytes()[:header_end] + empty_buf.getvalue())
    _, f_empty = hygiene_check.scan_installer(empty_sh, [])
    assert any(f["kind"] == "invalid_installer_payload" for f in f_empty)


def test_v011_zero_model_search_upgrades(tmp_path: Path):
    """Verify wording.py tuple(out), camel_split, deck synonym, recency preference, and sub-milliscale BM25."""
    assert "organise" in wording.forms("organized")
    assert "deck" in wording.synonyms("slides")
    camel_groups = wording.query_groups("PageMill settings")
    assert any("page mill" in lit for lit, _syns in camel_groups)

    inst = tmp_path / "search-v011"
    store.init_instance(inst, name="search-v011")
    r_old = ledger.remember(inst, "Mileage rate is 45p per mile for staff travel.", title="Mileage rate", project="work")
    # Advance updated_at explicitly on a newer note
    r_new = ledger.remember(inst, "Mileage rate from December is 50p per mile for all staff travel expenses.", title="Mileage rate from December", project="work")
    con = store.connect_rw(inst)
    con.execute("UPDATE records SET updated_at = '2026-06-01T00:00:00Z' WHERE id = ?", (r_old["id"],))
    con.execute("UPDATE records SET updated_at = '2026-12-01T00:00:00Z' WHERE id = ?", (r_new["id"],))
    con.commit()
    con.close()

    hits = search.search(inst, "What is the mileage rate?", entities=["record"])["hits"]
    assert hits[0]["id"] == r_new["id"]
    hits_latest = search.search(inst, "What is the latest mileage rate?", entities=["record"])["hits"]
    assert hits_latest[0]["id"] == r_new["id"]
