"""Regression tests for ledger safety, physical scrub, CLI/setup, search, and bundle scanners (Passes 2–8).

Consolidates ledger/scrub/CLI/search/bundle coverage from former test_pass2..8_regressions.py
preserving every test case, Pass/finding ID, and assertion.
"""
from __future__ import annotations

from contextlib import contextmanager
import gzip
import io
import json
from pathlib import Path
import shlex
import shutil
import sqlite3
import sys
import tarfile
import time
from typing import Iterator
import warnings
import zipfile

import pytest

from _helpers import (
    REPO_ROOT,
    assert_erased_bytes,
    harness_roots,
    hold_db_lock,
    make_cli_wrapper,
    make_vault,
    write_claude_turns,
    write_jsonl,
)

if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))
import hygiene_check  # noqa: E402

from brill_brain import cli, config, doctor, ledger, mcp_server, search, setup_cmd, store, wording  # noqa: E402
from brill_brain.sessions.store import (  # noqa: E402
    _connect_rw as connect_sess_rw,
    get_session,
    search_sessions,
    sessions_query,
    sessions_status,
    sync_sessions,
)


@contextmanager
def _hold_ro_snapshot(db_path: Path, table: str, *, deferred: bool = False) -> Iterator[sqlite3.Connection]:
    con = sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True)
    if not deferred:
        con.isolation_level = None
    try:
        con.execute("BEGIN DEFERRED" if deferred else "BEGIN")
        con.execute(f"SELECT count(*) FROM {table}").fetchone()
        yield con
    finally:
        try:
            con.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        con.close()


def _receipt_for(inst: Path, change_id: str) -> dict:
    con = store.connect_ro(inst)
    try:
        row = con.execute("SELECT receipt_json FROM write_log WHERE change_id = ?", (change_id,)).fetchone()
        return json.loads(row["receipt_json"])
    finally:
        con.close()


def _shared_vault(base: Path, name: str, *, principal: str = "Alex", record_sessions: bool = True) -> Path:
    return make_vault(base, name, scope="shared", principal=principal, record_sessions=record_sessions)


def test_pass2_b1_remember_supersede_then_forget_redacts_original_source(tmp_path: Path):
    """Pass 2 B1: remember(coralquartz) -> remember(ocean) -> forget -> original source MUST be gone."""
    inst = _shared_vault(tmp_path, "b1", record_sessions=False)
    r1 = ledger.remember(inst, key="prefs.colour", value="coralquartz", confirmed=True)
    r2 = ledger.remember(inst, key="prefs.colour", value="ocean", confirmed=True)
    assert r2["action"] == "superseded"

    ledger.forget(inst, "prefs.colour", reason="remove colour")
    assert search.get_item(inst, "source", r1["source_id"])["found"] is False
    assert search.get_item(inst, "source", r2["source_id"])["found"] is False
    assert search.search(inst, "coralquartz")["hits"] == []
    assert search.search(inst, "ocean")["hits"] == []


def test_pass2_h5_checkpoint_and_action_use_independent_sources(tmp_path: Path):
    """Pass 2 H5: forgetting a checkpoint must NOT break or hide its surviving updated action."""
    inst = _shared_vault(tmp_path, "h5", record_sessions=False)
    act = ledger.remember(inst, "Migrate billing job", kind="action", project="billing")
    cp = ledger.checkpoint(
        inst, project="billing", summary="Dry run completed.", next_step="Cut over Monday.",
        action_id=act["id"], action_status="waiting",
    )
    ledger.forget(inst, cp["id"], reason="clear old checkpoint")
    surviving = search.get_item(inst, "record", act["id"])
    assert surviving["found"] is True and surviving["item"]["status"] == "waiting"


def test_pass2_h2_tombstoned_session_immediately_hidden_even_if_archive_unpurged(tmp_path: Path):
    """Pass 2 H2: ledger tombstone immediately hides session even if sessions.sqlite3 still holds rows."""
    inst = _shared_vault(tmp_path, "h2")
    claude_root = tmp_path / "claude"
    write_claude_turns(claude_root / "p" / "s1.jsonl", "s1", [("u1", "UniqueSessionPhrase991")])
    sync_sessions(inst, roots=harness_roots(tmp_path, claude=claude_root))

    lcon = sqlite3.connect(str(inst / "brain.sqlite3"))
    lcon.execute(
        "INSERT INTO redactions (target_type, target_id, reason, redacted_by, redacted_at) VALUES ('session', 'claude:s1', 'locked', 'test', '2026-12-30T00:00:00Z')"
    )
    lcon.commit()
    lcon.close()

    assert get_session(inst, "claude:s1")["found"] is False
    assert search_sessions(inst, "UniqueSessionPhrase991") == []


def test_pass2_mediums_preview_provenance_custom_title_historical_and_wheel_allowlist(
    tmp_path: Path, monkeypatch, built_root_bundle
):
    """Pass 2 H6/M1, H3/H4, M3/M4, H9 regressions."""
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("PATH", "")
    inst = _shared_vault(fake_home / "Brains", "personal")

    assert setup_cmd.run_setup(name="personal", base_dir=fake_home / "Brains", yes=False)["plan"]["import_past_sessions"] is True

    f1 = ledger.remember(inst, key="app.owner", value="Ops", source_text="Initial guess", author="bot", confirmed=True)
    f2 = ledger.remember(inst, key="app.owner", value="Ops", source_text="Signed charter v2", author="Alex", confirmed=True)
    assert f2["idempotent_replay"] is False and f2["source_id"] != f1["source_id"]
    assert search.fact_get(inst, "app.owner", detail=True)["facts"][0]["source_author"] == "Alex"

    src_hits = search.search(inst, "Initial guess", entities=["source"])["hits"]
    assert len(src_hits) == 1 and src_hits[0]["historical"] is True

    n1 = ledger.remember(inst, "Original Wednesday draft body", kind="note", title="Release Checklist")
    ledger.correct(inst, n1["id"], "Updated Friday final body")
    assert search.get_item(inst, "record", n1["id"])["item"]["title"] == "Release Checklist"

    bad_whl = tmp_path / "rogue.whl"
    shutil.copy2(built_root_bundle["wheel"], bad_whl)
    with zipfile.ZipFile(bad_whl, "a") as zf:
        zf.writestr("brill_brain/rogue_module.py", b"print('unexpected')\n")
    _, wf = hygiene_check.scan_wheel(bad_whl, [])
    assert any(f["kind"] == "unexpected_wheel_member" and "rogue_module.py" in f["where"] for f in wf)


def test_pass3_b1_locked_archive_blocks_sessions_query_and_records_warning_in_receipt(tmp_path: Path):
    """Pass 3 B1: locked archive during forget blocks sessions_query, records archive_purged=false, recovers on sync."""
    inst = _shared_vault(tmp_path, "b1-lock")
    claude_root = tmp_path / "claude"
    for sid, msg in (("s-keep", "KeepMeChatToken"), ("s-drop", "SecretDropPhrase999")):
        write_claude_turns(claude_root / "p" / f"{sid}.jsonl", sid, [(f"u-{sid}", msg)])
    roots = harness_roots(tmp_path, claude=claude_root)
    sync_sessions(inst, roots=roots)

    with hold_db_lock(inst / "sessions.sqlite3", mode="IMMEDIATE"):
        res = ledger.forget(inst, "claude:s-drop", reason="privacy", agent="tester")
        assert res["archive_purged"] is False and "purge_warning" in res
        stored = _receipt_for(inst, res["change_id"])
        assert stored["archive_purged"] is False and "purge_warning" in stored

        assert get_session(inst, "claude:s-drop")["found"] is False
        assert search_sessions(inst, "SecretDropPhrase999") == []
        for sql in ("SELECT content FROM messages", "SELECT title FROM sessions", "SELECT content FROM messages_fts"):
            with pytest.raises(RuntimeError, match="blocked while forgotten session purge is pending"):
                sessions_query(inst, sql)
            text, is_err = mcp_server.run_tool(inst, "sessions_query", {"sql": sql})
            assert is_err is True and "SecretDropPhrase999" not in text

    with pytest.raises(RuntimeError, match="blocked while forgotten session purge is pending"):
        sessions_query(inst, "SELECT content FROM messages")

    sync_sessions(inst, roots=roots)
    blob = json.dumps(sessions_query(inst, "SELECT content FROM messages"))
    assert "KeepMeChatToken" in blob and "SecretDropPhrase999" not in blob


def test_pass3_h4_h5_m2_m3_m4_ledger_namespaces_status_provenance_confidence_and_redaction(tmp_path: Path):
    """Pass 3 H4, H5, M2, M3, M4: reserved IDs, status='forgotten' guard, provenance update, confidence reset, redaction."""
    inst = _shared_vault(tmp_path, "ledger-safety", principal="Alex Rivera", record_sessions=False)

    with pytest.raises(ledger.LedgerError, match="reserved for dotted fact keys"):
        ledger.remember(inst, "Note text", record_id="my.color")
    with pytest.raises(ledger.LedgerError, match="reserved for session IDs"):
        ledger.remember(inst, "Note text", record_id="work:42")
    with pytest.raises(ledger.LedgerError, match="reserved for `brill-brain forget`"):
        ledger.remember(inst, "Try bypass", status="forgotten")

    r_ok = ledger.remember(inst, "Live note", kind="note")
    with pytest.raises(ledger.LedgerError, match="reserved for `brill-brain forget`"):
        ledger.correct(inst, r_ok["id"], "Still trying bypass", status="forgotten")

    act = ledger.remember(inst, "Confirmed action", kind="action", project="work", confirmed=True, owner="Alex", due_date="2027-01-15")
    with pytest.raises(ledger.LedgerError, match="reserved for `brill-brain forget`"):
        ledger.checkpoint(inst, project="work", summary="Done", next_step="None", action_id=act["id"], action_status="forgotten")

    p1 = ledger.remember(inst, "Prefer tea", kind="preference", project="personal", source_text="Guess 1", author="bot")
    p2 = ledger.remember(inst, "Prefer tea", kind="preference", project="personal", source_text="Direct quote", author="Alex")
    assert p2["idempotent_replay"] is False and p2["source_id"] != p1["source_id"]
    assert search.get_item(inst, "record", p2["id"])["item"]["source_author"] == "Alex"

    ledger.checkpoint(inst, project="work", summary="Agent updated body", next_step="Check tests", action_id=act["id"])
    assert search.get_item(inst, "record", act["id"])["item"]["confidence"] == "agent_observed"

    f1 = ledger.remember(inst, key="budget.limit", value="500", unit="AUD", project="work", author="CFO", confirmed=True)
    ledger.forget(inst, "budget.limit", reason="cleanup")
    ledger.forget(inst, act["id"], reason="cleanup")
    con = store.connect_ro(inst)
    try:
        assert con.execute("SELECT unit FROM facts WHERE key = 'budget.limit'").fetchone()["unit"] == ""
        rrow = con.execute("SELECT owner, due_date FROM records WHERE id = ?", (act["id"],)).fetchone()
        assert rrow["owner"] == "" and rrow["due_date"] == ""
        assert con.execute("SELECT author FROM sources WHERE id = ?", (f1["source_id"],)).fetchone()["author"] == ledger.REDACTED_MARKER
    finally:
        con.close()


def test_pass3_h6_h7_m5_config_strict_booleans_inline_comment_and_existing_preview(tmp_path: Path, monkeypatch):
    """Pass 3 H6, H7, M5: default naming/spaces, strict TOML booleans, inline section comment, existing preview."""
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("PATH", "")

    plan_new = setup_cmd.run_setup(base_dir=fake_home / "Brains", principal="Alex Rivera", connect=False, yes=False)
    assert plan_new["plan"]["name"] == "alex-ledger" and plan_new["plan"]["scope"] == "personal"
    assert plan_new["plan"]["instance"].endswith("/alex-ledger")
    inst = Path(setup_cmd.run_setup(base_dir=fake_home / "Brains", principal="Alex Rivera", connect=False, yes=True)["brain"]["instance"])
    assert config.load_config(inst).scope == "personal"
    assert {r["id"] for r in search.records_query(inst, "project")["rows"]} == {"personal", "general"}

    shared_inst = Path(
        setup_cmd.run_setup(name="shared-ledger", base_dir=fake_home / "Brains", principal="Alex Rivera", scope="shared", connect=False, yes=True)["brain"]["instance"]
    )
    assert config.load_config(shared_inst).scope == "shared"
    assert {"personal", "work", "general"}.issubset({r["id"] for r in search.records_query(shared_inst, "project")["rows"]})

    bad_dir = _shared_vault(tmp_path, "bad-bool", record_sessions=False)
    (bad_dir / "brain.toml").write_text(
        '[instance]\nname = "bad-bool"\nprincipal = ""\ntimezone = "UTC"\n\n[agents]\nallow_agent_writes = "false"\n\n[sessions]\nrecord = "false"\n',
        encoding="utf-8",
    )
    with pytest.raises(config.ConfigError, match="TOML boolean"):
        config.load_config(bad_dir)

    cmt_dir = _shared_vault(tmp_path, "inline-comment", record_sessions=False)
    (cmt_dir / "brain.toml").write_text(
        '[instance]\nname = "inline-comment"\nprincipal = "Sam"\ntimezone = "UTC"\n\n[sessions] # transcript preferences\nrecord = false\n',
        encoding="utf-8",
    )
    store.set_sessions_record(cmt_dir, True)
    assert config.load_config(cmt_dir).sessions.record is True

    mismatch_dir = fake_home / "Brains" / "personal"
    store.init_instance(mismatch_dir, name="work", principal="Jordan Lee", timezone_name="Australia/Brisbane")
    prev = setup_cmd.run_setup(name="personal", base_dir=fake_home / "Brains", principal="Other", timezone_name="UTC", connect=False, yes=False)
    assert (prev["plan"]["name"], prev["plan"]["principal"], prev["plan"]["timezone"]) == ("work", "Jordan Lee", "Australia/Brisbane")


def test_pass3_m6_m7_strict_archive_scanner_and_long_grok_title_secret_scrub(tmp_path: Path, built_root_bundle):
    """Pass 3 M6 & M7: secret scrub before Grok title truncation; strict wheel/installer archive scanner."""
    inst = _shared_vault(tmp_path, "grok-title")
    grok_root = tmp_path / "grok_sessions"
    sess_dir = grok_root / "g-long-1"
    sess_dir.mkdir(parents=True)
    secret = "sk-" + "proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ987654"
    (sess_dir / "summary.json").write_text(
        json.dumps({"generated_title": ("A" * 105) + " " + secret + " trailing words", "created_at": "2026-12-30T01:00:00Z"}),
        encoding="utf-8",
    )
    write_jsonl(
        sess_dir / "chat_history.jsonl",
        [{"type": "user", "content": "Check deployment metrics"}, {"type": "assistant", "content": "Deployment metrics look green."}],
    )
    sync_sessions(inst, roots=harness_roots(tmp_path, grok=grok_root))
    title = get_session(inst, "grok:g-long-1")["item"]["title"]
    assert "sk-proj-" not in title and "ABCDEF" not in title

    whl = Path(built_root_bundle["wheel"])
    inst_sh = Path(built_root_bundle["installer"])

    dup_whl = tmp_path / "dup.whl"
    shutil.copy2(whl, dup_whl)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(dup_whl, "a") as zf:
            zf.writestr("brill_brain/__init__.py", b'__version__ = "0.1.1"\n')
    assert any(f["kind"] == "duplicate_wheel_member" for f in hygiene_check.scan_wheel(dup_whl, [])[1])

    nest_whl = tmp_path / "nest.whl"
    shutil.copy2(whl, nest_whl)
    with zipfile.ZipFile(nest_whl, "a") as zf:
        zf.writestr("brill_brain-0.1.1.dist-info/nested/METADATA", b"Name: rogue\n")
    assert any(f["kind"] == "unexpected_wheel_member" for f in hygiene_check.scan_wheel(nest_whl, [])[1])

    marker = b"__BRILL_BRAIN_BUNDLE_PAYLOAD__\n"
    header_end = inst_sh.read_bytes().find(marker) + len(marker)
    empty_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=empty_buf, mode="wb") as gz:
        with tarfile.open(fileobj=gz, mode="w"):
            pass
    empty_sh = tmp_path / "empty-install.sh"
    empty_sh.write_bytes(inst_sh.read_bytes()[:header_end] + empty_buf.getvalue())
    assert any(f["kind"] == "invalid_installer_payload" for f in hygiene_check.scan_installer(empty_sh, [])[1])


def test_v011_zero_model_search_upgrades(tmp_path: Path):
    """Pass 3 v0.1.1 search upgrades: UK/US spelling, synonyms, camelCase split, and recency ordering."""
    assert "organise" in wording.forms("organized")
    assert "deck" in wording.synonyms("slides")
    assert any("page mill" in lit for lit, _ in wording.query_groups("PageMill settings"))

    inst = _shared_vault(tmp_path, "search-v011", record_sessions=False)
    r_old = ledger.remember(inst, "Mileage rate is 45p per mile for staff travel.", title="Mileage rate", project="work")
    r_new = ledger.remember(inst, "Mileage rate from December is 50p per mile for all staff travel expenses.", title="Mileage rate from December", project="work")
    con = store.connect_rw(inst)
    con.execute("UPDATE records SET updated_at = '2026-06-01T00:00:00Z' WHERE id = ?", (r_old["id"],))
    con.execute("UPDATE records SET updated_at = '2026-12-01T00:00:00Z' WHERE id = ?", (r_new["id"],))
    con.commit()
    con.close()

    assert search.search(inst, "What is the mileage rate?", entities=["record"])["hits"][0]["id"] == r_new["id"]
    assert search.search(inst, "What is the latest mileage rate?", entities=["record"])["hits"][0]["id"] == r_new["id"]


def test_pass4_b1_h3_h4_unreadable_ledger_readonly_mcp_and_fts_shadow_scrubbing(tmp_path: Path):
    """Pass 4 B1, H3, H4: unreadable ledger fails closed; MCP sessions_query never mutates; FTS shadow tables scrubbed & blocked."""
    inst = _shared_vault(tmp_path, "b1-h3-h4")
    claude_root = tmp_path / "claude"
    marker = "UniqueSyntheticMarkerPass4XYZ777"
    for sid, txt in (("s-keep", "KeepHealthyChatAlpha"), ("s-drop", f"Sensitive {marker} payload")):
        write_claude_turns(claude_root / "p" / f"{sid}.jsonl", sid, [(f"u-{sid}", txt)])
    roots = harness_roots(tmp_path, claude=claude_root)
    sync_sessions(inst, roots=roots)

    with hold_db_lock(inst / "sessions.sqlite3", mode="IMMEDIATE"):
        assert ledger.forget(inst, "claude:s-drop", reason="privacy", agent="tester")["archive_purged"] is False
        db_file = inst / "brain.sqlite3"
        db_file.chmod(0o000)
        try:
            for tool_name, tool_args in (
                ("get", {"entity": "session", "id": "claude:s-drop"}),
                ("search", {"query": marker, "entities": ["session"]}),
                ("sessions_query", {"sql": "SELECT content FROM messages"}),
            ):
                txt, is_err = mcp_server.run_tool(inst, tool_name, tool_args)
                assert is_err is True and marker not in txt
        finally:
            db_file.chmod(0o600)

    def _counts() -> list[int]:
        c = sqlite3.connect(str(inst / "sessions.sqlite3"))
        try:
            return [c.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in ("sessions", "messages", "messages_fts", "forgotten_sessions")]
        finally:
            c.close()

    before = _counts()
    txt, is_err = mcp_server.run_tool(inst, "sessions_query", {"sql": "SELECT content FROM messages"})
    assert is_err is True and marker not in txt
    assert _counts() == before

    sync_sessions(inst, roots=roots)
    ro = sqlite3.connect(f"{(inst / 'sessions.sqlite3').resolve().as_uri()}?mode=ro", uri=True)
    try:
        for tbl in ("messages_fts_data", "messages_fts_idx", "messages_fts_content"):
            for row in ro.execute(f"SELECT * FROM {tbl}").fetchall():
                for col in row:
                    raw_b = col if isinstance(col, bytes) else str(col).encode()
                    assert marker.lower().encode() not in raw_b.lower(), f"Marker survived in {tbl}!"
    finally:
        ro.close()
    assert_erased_bytes(inst, marker, files=("sessions.sqlite3", "sessions.sqlite3-wal", "sessions.sqlite3-shm"))

    for bad_sql in (
        "SELECT * FROM messages_fts_data",
        'SELECT * FROM "messages_fts_data"',
        "SELECT * FROM sqlite_master",
        "SELECT * FROM messages_fts, messages_fts_data",
    ):
        with pytest.raises(ValueError, match="not permitted"):
            sessions_query(inst, bad_sql)

    assert sessions_query(inst, "SELECT session_fk, content FROM messages_fts WHERE messages_fts MATCH 'KeepHealthyChatAlpha'")["count"] == 1


def test_pass4_h2_h5_m4_m5_m6_m7_l1_l2_toc_checkpoints_search_and_init(tmp_path: Path, monkeypatch):
    """Pass 4 H2, H5, M4–M7, L1, L2: init default name, TOC instance flag & latency, rec-cp guard, scoped search, synonyms."""
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))

    assert cli.main(["init", "--principal", "Jordan Lee"]) == 0
    inst = (fake_home / "Brains" / "jordan-ledger").resolve()
    assert (inst / "brain.sqlite3").is_file()
    assert f"--instance {shlex.quote(str(inst))}" in search.build_toc(inst)

    with pytest.raises(ledger.LedgerError, match="reserved for project checkpoints"):
        ledger.remember(inst, "Personal note", record_id="rec-cp-research", project="personal")
    wcon = store.connect_rw(inst)
    wcon.execute("INSERT INTO sources (id, kind, author, title, content, location, created_at) VALUES ('src-legacy-cp', 'user', 'Jordan', 'Legacy', 'Keep me', '', '2026-12-30T00:00:00Z')")
    wcon.execute(
        "INSERT INTO records (id, kind, title, body, status, confidence, project_id, source_id, next_step, due_date, owner, version, created_at, updated_at, updated_by) "
        "VALUES ('rec-cp-legacy', 'note', 'Legacy note', 'Keep me', 'active', 'user_confirmed', 'personal', 'src-legacy-cp', '', '', '', 1, '2026-12-30T00:00:00Z', '2026-12-30T00:00:00Z', 'user')"
    )
    wcon.commit()
    wcon.close()
    with pytest.raises(ledger.LedgerError, match="collides with existing note"):
        ledger.checkpoint(inst, project="legacy", summary="Overwrite attempt", next_step="Next")

    cp1 = ledger.checkpoint(inst, project="work", summary="Step 1", next_step="Step 2")
    ledger.correct(inst, cp1["id"], "User confirmed state", confirmed=True)
    assert search.get_item(inst, "record", cp1["id"])["item"]["confidence"] == "user_confirmed"
    ledger.checkpoint(inst, project="work", summary="Agent new state", next_step="Step 3")
    assert search.get_item(inst, "record", cp1["id"])["item"]["confidence"] == "agent_observed"

    with pytest.raises(ledger.LedgerError, match="reserved for `brill-brain forget`"):
        ledger.remember(inst, key="app.mode", value="prod", status="forgotten")
    ledger.remember(inst, key="app.mode", value="prod")
    with pytest.raises(ledger.LedgerError, match="reserved for `brill-brain forget`"):
        ledger.correct(inst, "app.mode", "staging", status="forgotten")

    ledger.remember(inst, "Private retreat details", title="Purple Cedar Reserve", project="personal")
    scoped = search.search(inst, "PCR", project="work")
    assert scoped["hits"] == [] and "purple cedar reserve" not in json.dumps(scoped["expanded_terms"]).lower()

    ledger.remember(inst, "We organise sprint planning every Monday.", title="Sprint cadence", project="work")
    assert any("Sprint cadence" in h["title"] for h in search.search(inst, "organized sprint", entities=["record"])["hits"])

    claude_root = tmp_path / "claude_m6"
    for sid_name, content in (
        ("s-pm", "Updated Page Mill export settings today."),
        ("s-deck", "Finished the quarterly deck for leadership."),
        ("s-pres", "We preserve all audit logs for five years."),
    ):
        write_claude_turns(claude_root / "p" / f"{sid_name}.jsonl", sid_name, [(f"u-{sid_name}", content)])
    store.set_sessions_record(inst, True)
    sync_sessions(inst, roots=harness_roots(tmp_path, claude=claude_root))
    assert any(h["session_id"] == "claude:s-pm" for h in search_sessions(inst, "PageMill export"))
    assert any(h["session_id"] == "claude:s-deck" for h in search_sessions(inst, "quarterly slides"))
    assert any(h["session_id"] == "claude:s-pres" for h in search_sessions(inst, "keep audit logs"))

    t0 = time.perf_counter()
    search.build_toc(inst)
    assert (time.perf_counter() - t0) * 1000.0 < 50.0


def test_pass5_h4_concurrent_reader_reports_incomplete_physical_scrub_and_recovers(tmp_path: Path):
    """Pass 5 H4: concurrent RO snapshot records incomplete physical scrub and recovers on retry."""
    inst = _shared_vault(tmp_path, "h4-concurrent")
    fact_marker, rec_marker = "ConcurrentFactSecretToken8841", "ConcurrentRecSecretToken9952"
    ledger.remember(inst, key="vault.token", value=fact_marker, confirmed=True)
    rec = ledger.remember(inst, f"Private note with {rec_marker}", kind="note")

    with _hold_ro_snapshot(inst / "brain.sqlite3", "facts"):
        rf = ledger.forget(inst, "vault.token", reason="cleanup")
        rr = ledger.forget(inst, rec["id"], reason="cleanup")
        assert rf["physical_scrub_complete"] is False and "physical_scrub_warning" in rf
        assert rr["physical_scrub_complete"] is False and "physical_scrub_warning" in rr
        wl_f = _receipt_for(inst, rf["change_id"])
        assert wl_f["physical_scrub_complete"] is False and "physical_scrub_warning" in wl_f
        assert store.verify_integrity(inst)["pending_physical_scrub"] is not None

    ledger.remember(inst, "Unrelated note triggering pending scrub", kind="note")
    assert store.verify_integrity(inst)["pending_physical_scrub"] is None
    assert_erased_bytes(inst, fact_marker, files=("brain.sqlite3", "brain.sqlite3-wal", "brain.sqlite3-shm"))
    assert_erased_bytes(inst, rec_marker, files=("brain.sqlite3", "brain.sqlite3-wal", "brain.sqlite3-shm"))

    sess_marker = "ConcurrentSessionSecretToken7733"
    claude_root = tmp_path / "claude"
    write_claude_turns(claude_root / "p" / "s1.jsonl", "s1", [("u1", f"Contains {sess_marker}")])
    roots = harness_roots(tmp_path, claude=claude_root)
    sync_sessions(inst, roots=roots)

    with _hold_ro_snapshot(inst / "sessions.sqlite3", "sessions"):
        rs = ledger.forget(inst, "claude:s1", reason="cleanup")
        assert rs["archive_purged"] is False and rs["physical_scrub_complete"] is False and "purge_warning" in rs

    assert sync_sessions(inst, roots=roots)["physical_scrub_complete"] is True
    assert_erased_bytes(inst, sess_marker, files=("sessions.sqlite3", "sessions.sqlite3-wal", "sessions.sqlite3-shm"))


def test_pass5_l2_consistent_implicit_instance_resolution_and_env_var_on_init(tmp_path: Path, monkeypatch):
    """Pass 5 L2: implicit ledger resolution after init, ambiguity error on 2 ledgers, BRILL_BRAIN_INSTANCE on init."""
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.delenv("BRILL_BRAIN_INSTANCE", raising=False)

    assert cli.main(["init", "--principal", "Jordan Lee"]) == 0
    jordan_dir = (fake_home / "Brains" / "jordan-ledger").resolve()
    assert (jordan_dir / "brain.sqlite3").is_file() and config.resolve_instance(None) == jordan_dir
    assert cli.main(["remember", "Jordan prefers dark terminals.", "--kind", "preference"]) == 0
    assert len(search.search(jordan_dir, "dark terminals", entities=["record"])["hits"]) == 1

    assert cli.main(["init", "--name", "acme-ledger"]) == 0
    with pytest.raises(config.ConfigError, match="multiple ledgers found"):
        config.resolve_instance(None)

    env_target = (tmp_path / "env-custom-ledger").resolve()
    monkeypatch.setenv("BRILL_BRAIN_INSTANCE", str(env_target))
    assert cli.main(["init", "--principal", "Jordan Lee"]) == 0
    assert (env_target / "brain.sqlite3").is_file()


def test_pass6_h4_crash_safe_pending_scrub_correct_retry_and_doctor_smoke_warn(tmp_path: Path, monkeypatch):
    """Pass 6 H4 + M: crash mid-retry keeps pending_physical_scrub; correct() clears it; doctor --smoke warns."""
    inst = _shared_vault(tmp_path, "h4-crash")
    wrapper = make_cli_wrapper(tmp_path)
    m1, m2 = "CrashSafeFactToken112233", "CrashSafeRecordToken445566"
    ledger.remember(inst, key="sec.secret1", value=m1, confirmed=True)
    ledger.remember(inst, key="sec.other", value="v1", confirmed=True)
    n1 = ledger.remember(inst, "Keep note body", kind="note")

    with _hold_ro_snapshot(inst / "brain.sqlite3", "facts"):
        assert ledger.forget(inst, "sec.secret1")["physical_scrub_complete"] is False
        assert store.verify_integrity(inst)["pending_physical_scrub"] is not None

        with monkeypatch.context() as mp:
            mp.setattr(store, "run_physical_vacuum_and_checkpoint", lambda _c: (_ for _ in ()).throw(RuntimeError("simulated mid-compaction crash")))
            with pytest.raises(RuntimeError, match="simulated mid-compaction crash"):
                ledger.remember(inst, "Write that crashes during retry", kind="note")
        assert store.verify_integrity(inst)["pending_physical_scrub"] is not None

        fake_home = tmp_path / "empty_home"
        fake_home.mkdir()
        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setenv("PATH", "/usr/bin:/bin")
        doc_smoke = doctor.run_doctor(inst, smoke=True, command=str(wrapper))
        assert next(c for c in doc_smoke["checks"] if c["name"] == "round_trip_smoke")["status"] == "warn"
        assert doc_smoke["status"] == "warn"

    ledger.correct(inst, "sec.other", "v2", reason="update")
    assert store.verify_integrity(inst)["pending_physical_scrub"] is None
    assert_erased_bytes(inst, m1, files=("brain.sqlite3", "brain.sqlite3-wal", "brain.sqlite3-shm"))

    r_drop = ledger.remember(inst, f"Secret {m2}", kind="note")
    with _hold_ro_snapshot(inst / "brain.sqlite3", "records"):
        assert ledger.forget(inst, r_drop["id"])["physical_scrub_complete"] is False
        assert store.verify_integrity(inst)["pending_physical_scrub"] is not None
    ledger.correct(inst, n1["id"], "Updated note body", reason="update")
    assert store.verify_integrity(inst)["pending_physical_scrub"] is None
    assert_erased_bytes(inst, m2, files=("brain.sqlite3", "brain.sqlite3-wal", "brain.sqlite3-shm"))


def test_pass7_h1_cas_generation_prevents_concurrent_writer_clearing_newer_pending_scrub(tmp_path: Path):
    """Pass 7 H1: Writer A completing G1 MUST NOT clear Writer B's newer G2 on brain.sqlite3 or sessions.sqlite3."""
    inst = _shared_vault(tmp_path, "cas-scrub")
    ledger.remember(inst, key="k.a", value="SecretA111")
    ledger.remember(inst, key="k.b", value="SecretB222")

    con_a = store.connect_rw(inst)
    try:
        con_a.execute("BEGIN IMMEDIATE")
        gen_a = store.mark_pending_physical_scrub_in_tx(con_a, "writer A scrub")
        con_a.commit()
        with _hold_ro_snapshot(inst / "brain.sqlite3", "facts"):
            assert ledger.forget(inst, "k.b")["physical_scrub_complete"] is False
            assert store.verify_integrity(inst)["pending_physical_scrub"] is not None
            assert store.clear_pending_physical_scrub_after_verified_scrub(con_a, gen_a) is False
            assert store.verify_integrity(inst)["pending_physical_scrub"] is not None
    finally:
        con_a.close()

    ledger.remember(inst, "Trigger uncontended cleanup", kind="note")
    assert store.verify_integrity(inst)["pending_physical_scrub"] is None
    assert_erased_bytes(inst, "secretb222", files=("brain.sqlite3", "brain.sqlite3-wal", "brain.sqlite3-shm"))

    claude_root = tmp_path / "claude"
    for sid, tok in (("s1", "SessTokenA333"), ("s2", "SessTokenB444")):
        write_claude_turns(claude_root / "p" / f"{sid}.jsonl", sid, [(f"u-{sid}", f"Content {tok}")])
    roots = harness_roots(tmp_path, claude=claude_root)
    sync_sessions(inst, roots=roots)

    scon_a = connect_sess_rw(inst)
    try:
        scon_a.execute("BEGIN IMMEDIATE")
        sgen_a = store.mark_pending_physical_scrub_in_tx(scon_a, "session writer A")
        scon_a.commit()
        with _hold_ro_snapshot(inst / "sessions.sqlite3", "sessions"):
            assert ledger.forget(inst, "claude:s2")["physical_scrub_complete"] is False
            assert sessions_status(inst)["pending_physical_scrub"] is not None
            assert store.clear_pending_physical_scrub_after_verified_scrub(scon_a, sgen_a) is False
            assert sessions_status(inst)["pending_physical_scrub"] is not None
    finally:
        scon_a.close()

    assert sync_sessions(inst, roots=roots)["physical_scrub_complete"] is True
    assert sessions_status(inst)["pending_physical_scrub"] is None
    assert_erased_bytes(inst, "sesstokenb444", files=("sessions.sqlite3", "sessions.sqlite3-wal", "sessions.sqlite3-shm"))


def test_pass8_m1_legacy_plaintext_pending_scrub_retries_without_json_error(tmp_path: Path, monkeypatch) -> None:
    """Pass 8 M1: Legacy plain-text pending_physical_scrub rows retry and clear cleanly on both DBs."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    inst = _shared_vault(tmp_path, "legacy-ledger", record_sessions=False)

    con = store.connect_rw(inst)
    try:
        store.ensure_maintenance_table(con)
        con.execute(
            "INSERT OR REPLACE INTO maintenance_state (key, value, updated_at) VALUES ('pending_physical_scrub', ?, ?)",
            ("VACUUM blocked: database is locked", store.utc_now()),
        )
        con.commit()
    finally:
        con.close()

    with _hold_ro_snapshot(inst / "brain.sqlite3", "facts", deferred=True):
        assert ledger.remember(inst, "New note during legacy retry", project="personal")["status"] == "applied"
        assert store.verify_integrity(inst)["pending_physical_scrub"] is not None
    assert ledger.remember(inst, "Second note after reader closes", project="personal")["status"] == "applied"
    assert store.verify_integrity(inst)["pending_physical_scrub"] is None

    write_jsonl(
        home / ".claude" / "projects" / "legacy-proj" / "sess1.jsonl",
        [{"type": "user", "message": {"role": "user", "content": "Legacy scrub session check"}}, {"type": "assistant", "message": {"role": "assistant", "content": "Done."}}],
    )
    sync_sessions(inst, force=True)
    scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
    try:
        store.ensure_maintenance_table(scon)
        scon.execute(
            "INSERT OR REPLACE INTO maintenance_state (key, value, updated_at) VALUES ('pending_physical_scrub', ?, ?)",
            ("VACUUM blocked: database is locked", store.utc_now()),
        )
        scon.commit()
    finally:
        scon.close()

    with _hold_ro_snapshot(inst / "sessions.sqlite3", "sessions", deferred=True):
        assert sync_sessions(inst, force=True)["physical_scrub_complete"] is False
        assert sessions_status(inst)["pending_physical_scrub"] is not None
    assert sync_sessions(inst, force=True)["physical_scrub_complete"] is True
    assert sessions_status(inst)["pending_physical_scrub"] is None


def test_pass8_l1_stale_failed_writer_never_resurrects_cleared_warning(tmp_path: Path, monkeypatch) -> None:
    """Pass 8 L1: A paused failed writer resuming after cleared cleanup must NOT re-insert an obsolete warning."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    inst = _shared_vault(tmp_path, "l1-ledger", record_sessions=False)

    con_a, con_b = store.connect_rw(inst), store.connect_rw(inst)
    try:
        con_a.execute("BEGIN IMMEDIATE")
        gen_a = store.mark_pending_physical_scrub_in_tx(con_a, "writer A pending")
        con_a.commit()
        assert store.complete_pending_physical_scrub(con_b)[0] is True
        assert store.has_pending_physical_scrub(con_b) is None
        store.set_pending_physical_scrub(con_a, "stale A blocked", expected_gen=gen_a)
        assert store.has_pending_physical_scrub(con_b) is None
    finally:
        con_a.close()
        con_b.close()

    write_jsonl(
        home / ".claude" / "projects" / "l1-proj" / "s1.jsonl",
        [{"type": "user", "message": {"role": "user", "content": "L1 session stale test"}}, {"type": "assistant", "message": {"role": "assistant", "content": "ok"}}],
    )
    sync_sessions(inst, force=True)
    scon_a = sqlite3.connect(str(inst / "sessions.sqlite3"))
    scon_b = sqlite3.connect(str(inst / "sessions.sqlite3"))
    try:
        scon_a.execute("BEGIN IMMEDIATE")
        sgen_a = store.mark_pending_physical_scrub_in_tx(scon_a, "session writer A pending")
        scon_a.commit()
        assert store.complete_pending_physical_scrub(scon_b)[0] is True
        assert store.has_pending_physical_scrub(scon_b) is None
        store.set_pending_physical_scrub(scon_a, "stale session A blocked", expected_gen=sgen_a)
        assert store.has_pending_physical_scrub(scon_b) is None
    finally:
        scon_a.close()
        scon_b.close()
