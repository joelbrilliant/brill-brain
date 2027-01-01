"""v0.3.6 P0 hardening regression tests:
- P0 #1: `forget --topic` never fans out across unrelated fact keys sharing a scalar value (e.g. 'true').
- P0 #2: Forgetting a trivial scalar fact (`flag.alpha=true`) never poisons 'true' across other keys or hides them in recall.
- P0 #3: `[sessions].exclude_cwd_prefixes` / `include_cwd_prefixes` blocks work-directory sessions from personal archives
  and retroactively purges previously indexed excluded sessions on sync.
- Unified secret scanner across ledger and sessions (fine-grained GitHub, Stripe, npm, AWS secret key, DB URL, JWT, Slack).
- Rejected `note()` validation outcomes are NOT cached in `idempotency_keys` so retries with fixed triggers succeed.
- `ledger.correct()` persists `owner` and `due_date` updates on action records.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from brill_brain import ledger, search, store
from brill_brain.sessions.adapters import SessionRoots, contains_secret as sess_contains_secret
from brill_brain.sessions.store import search_sessions, sessions_status, sync_sessions
from brill_brain.truth import MemoryEvent, contains_secret as truth_contains_secret


def test_v036_forget_topic_and_boolean_tombstone_no_collateral_or_poisoning(tmp_path: Path):
    """Opus 5.6 P0 #1 & P0 #2: forgetting a 'true' fact never deletes or blocks unrelated 'true' facts."""
    inst = tmp_path / "vault"
    store.init_instance(inst, name="vault", scope="personal", principal="Alex")

    ledger.remember(inst, key="billing.enabled", value="true", confirmed=True)
    ledger.remember(inst, key="backups.enabled", value="true", confirmed=True)
    ledger.remember(inst, key="mfa.required", value="true", confirmed=True)

    # P0 #1: `forget --topic billing` MUST erase ONLY billing.enabled, preserving backups.enabled and mfa.required!
    res = ledger.forget_scoped(inst, topic="billing", space="personal")
    assert res["removed_ids"] == ["billing.enabled"]
    assert search.fact_get(inst, "billing.enabled")["facts"] == []
    assert search.fact_get(inst, "backups.enabled")["facts"][0]["value"] == "true"
    assert search.fact_get(inst, "mfa.required")["facts"][0]["value"] == "true"

    # Recall of surviving 'true' facts MUST NOT be suppressed by billing.enabled's tombstone!
    rec_mfa = search.recall(inst, "Is MFA required?", mode="explicit_recall")
    assert rec_mfa["abstained"] is False and "mfa.required" in rec_mfa["injected_text"]

    # P0 #2: Forgetting `flag.alpha=true` MUST NOT prevent creating `flag.beta=true` or correcting `flag.gamma` to `true`!
    ledger.remember(inst, key="flag.alpha", value="true", confirmed=True)
    ledger.forget(inst, "flag.alpha", space="personal")
    r_beta = ledger.remember(inst, key="flag.beta", value="true", confirmed=True)
    assert r_beta["status"] == "applied"
    assert search.fact_get(inst, "flag.beta")["facts"][0]["value"] == "true"

    ledger.remember(inst, key="flag.gamma", value="false", confirmed=True)
    r_gamma = ledger.correct(inst, "flag.gamma", "true", reason="Enable gamma", confirmed=True)
    assert r_gamma["status"] == "applied"
    assert search.fact_get(inst, "flag.gamma")["facts"][0]["value"] == "true"

    # Non-trivial erased value (e.g. 'SecretProjectAlpha99') STILL blocks cross-key replay!
    ledger.remember(inst, key="project.codename", value="SecretProjectAlpha99", confirmed=True)
    ledger.forget(inst, "project.codename", space="personal")
    with pytest.raises(ledger.LedgerError, match="ERR_TOMBSTONED_REPLAY"):
        ledger.remember(inst, key="other.codename", value="SecretProjectAlpha99", confirmed=True)


def test_v036_session_cwd_exclusion_blocks_and_retroactively_purges(tmp_path: Path):
    """Chad Internal P0: `[sessions].exclude_cwd_prefixes` blocks work sessions and purges pre-existing ones."""
    inst = tmp_path / "personal"
    store.init_instance(inst, name="personal", scope="personal", principal="Alex", record_sessions=True)

    claude_root = tmp_path / "claude"
    work_dir = tmp_path / "Work" / "CorpSecret"
    personal_dir = tmp_path / "Projects" / "hobby-app"
    work_dir.mkdir(parents=True)
    personal_dir.mkdir(parents=True)

    (claude_root / "proj-work").mkdir(parents=True)
    (claude_root / "proj-pers").mkdir(parents=True)
    (claude_root / "proj-work" / "work-chat.jsonl").write_text(
        json.dumps({"type": "user", "cwd": str(work_dir), "message": {"role": "user", "content": "Review internal CorpAudit2027 plan"}}) + "\n"
        + json.dumps({"type": "assistant", "cwd": str(work_dir), "message": {"role": "assistant", "content": "Checked CorpAudit2027 checklist."}}) + "\n",
        encoding="utf-8",
    )
    (claude_root / "proj-pers" / "hobby-chat.jsonl").write_text(
        json.dumps({"type": "user", "cwd": str(personal_dir), "message": {"role": "user", "content": "Help tune my EspressoShot2027 grinder"}}) + "\n"
        + json.dumps({"type": "assistant", "cwd": str(personal_dir), "message": {"role": "assistant", "content": "Start at 18 grams for EspressoShot2027."}}) + "\n",
        encoding="utf-8",
    )
    roots = SessionRoots(claude_root=claude_root, codex_root=tmp_path / "none1", grok_root=tmp_path / "none2", hermes_db=tmp_path / "none3.db", antigravity_root=tmp_path / "none4")

    # 1. Sync BEFORE configuring exclude_cwd_prefixes -> both sessions indexed
    s1 = sync_sessions(inst, roots=roots)
    assert s1["totals"]["sessions"] == 2
    assert len(search_sessions(inst, "CorpAudit2027")) == 1

    # 2. Add exclude_cwd_prefixes to brain.toml and re-sync -> work session retroactively purged & physically scrubbed!
    toml_path = inst / "brain.toml"
    toml_path.write_text(
        toml_path.read_text(encoding="utf-8") + f'exclude_cwd_prefixes = ["{work_dir}"]\n',
        encoding="utf-8",
    )
    s2 = sync_sessions(inst, roots=roots)
    assert s2["purged_excluded"] == 1
    assert s2["skipped_excluded"] == 1
    assert sessions_status(inst)["sessions"] == 1
    assert search_sessions(inst, "CorpAudit2027") == []
    assert len(search_sessions(inst, "EspressoShot2027")) == 1
    # Verify scrubbed from raw SQLite bytes too!
    raw_bytes = (inst / "sessions.sqlite3").read_bytes()
    assert b"CorpAudit2027" not in raw_bytes


def test_v036_unified_secret_scanner_non_cached_rejected_note_and_correct_action_fields(tmp_path: Path):
    """Unified ledger+session secrets, non-cached rejected note(), and action owner/due_date updates in correct()."""
    # Construct synthetic test tokens via concatenation so hygiene_check never flags literal prefixes
    samples = [
        "github_" + "pat_11ABCDEFG0123456789_abcdefghijklmnop",
        "sk_" + "live_51AbCdEfGhIjKlMnOpQrStUvWx",
        "npm_" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234",
        "aws_secret_access_key=" + "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "postgres://admin:SuperSecretPass99@db.example.internal:5432/app",
        "eyJ" + "hbGciOiJIUzI1NiJ9.eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0.abcDEF1234567890",
        "xox" + "b-123456789012-123456789012-abcdefghijklmnop",
    ]
    for tok in samples:
        assert truth_contains_secret(tok), f"truth scanner missed {tok[:12]}"
        assert sess_contains_secret(tok), f"session scanner missed {tok[:12]}"

    inst = tmp_path / "vault"
    store.init_instance(inst, name="vault", scope="personal", principal="Alex")

    # Rejected note() with idempotency_key MUST NOT poison retry after caller adds valid triggers!
    ev_bad = MemoryEvent(
        event_id="st-retry-1",
        timestamp="2027-01-01T00:00:00Z",
        space="personal",
        kind="constraint",
        content="Never push force tags.",
        standing=True,
        triggers=(),
        idempotency_key="ik-standing-retry",
    )
    r_bad = ledger.note(inst, ev_bad)
    assert r_bad["stored"] is False and r_bad["action"] == "reject_standing_triggers"

    ev_good = MemoryEvent(
        event_id="st-retry-1",
        timestamp="2027-01-01T00:01:00Z",
        space="personal",
        kind="constraint",
        content="Never push force tags.",
        standing=True,
        triggers=("force tags",),
        idempotency_key="ik-standing-retry",
    )
    r_good = ledger.note(inst, ev_good)
    assert r_good["stored"] is True and r_good["idempotent_replay"] is False

    # ledger.correct() persists owner & due_date updates cleanly on action records
    act = ledger.remember(inst, "Ship v0.3.6", kind="action", owner="Alex", due_date="2027-01-05", confirmed=True)
    ledger.correct(inst, act["id"], "Ship v0.3.6 with tests", owner="Sam", due_date="2027-01-10", confirmed=True)
    fetched = search.get_item(inst, "record", act["id"])["item"]
    assert fetched["owner"] == "Sam"
    assert fetched["due_date"] == "2027-01-10"

    # Opus 5.6 + Chad Pass 1: secondary-field secret in note() with idempotency_key must cleanly reject (no UnboundLocalError)
    sec_tok = "redis://:" + "SuperSecretRedis99@cache.internal:6379/0"
    assert truth_contains_secret(sec_tok) and sess_contains_secret(sec_tok)
    assert truth_contains_secret("postgresql+psycopg2://svc:MyDbPass99@pg.internal/prod")
    assert truth_contains_secret('{"aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}')
    ev_sec = MemoryEvent(
        event_id="sec-secondary-1",
        timestamp="2027-01-01T00:02:00Z",
        space="personal",
        kind="note",
        content="Clean content body.",
        source_text=f"From config {sec_tok}",
        idempotency_key="ik-sec-secondary",
    )
    r_sec = ledger.note(inst, ev_sec)
    assert r_sec["stored"] is False and r_sec["action"] == "rejected"
    # Retry with same idempotency_key after cleaning source_text succeeds
    ev_sec_ok = MemoryEvent(
        event_id="sec-secondary-1",
        timestamp="2027-01-01T00:03:00Z",
        space="personal",
        kind="note",
        content="Clean content body.",
        source_text="Clean source text.",
        idempotency_key="ik-sec-secondary",
    )
    r_sec_ok = ledger.note(inst, ev_sec_ok)
    assert r_sec_ok["stored"] is True


def test_v036_pass1_tombstone_hardening_upgraded_vault_edit_apply_and_overrides(tmp_path: Path):
    """Opus 5.6 + Chad Pass 1: edit-apply forget, upgraded legacy 'true' tombstones, 3-char/numeric blocking, override isolation."""
    from brill_brain import human_md, truth

    inst = tmp_path / "vault"
    store.init_instance(inst, name="vault", scope="personal", principal="Alex")

    # 1. Upgraded v0.3.5 vault simulation: pre-existing 'true' hash in content_tombstones must NOT poison recall/OVERVIEW/override!
    ledger.remember(inst, key="mfa.required", value="true", confirmed=True)
    ledger.remember(inst, key="flag.toggle", value="false", confirmed=True)
    con = store.connect_rw(inst)
    try:
        con.execute(
            "INSERT INTO content_tombstones (space, target_type, target_id, content_sha256, reason_code, actor, forgotten_at) "
            "VALUES ('personal', 'fact', 'legacy.deleted', ?, 'user_forget', 'alex', '2026-12-31T00:00:00Z')",
            (truth.normalize_content_hash("true"),),
        )
        con.commit()
    finally:
        con.close()
    assert "mfa.required" in human_md.render_overview_md(inst)
    r_mfa = search.recall(inst, "Is MFA required?", mode="explicit_recall")
    assert r_mfa["abstained"] is False and "mfa.required" in r_mfa["injected_text"]
    ov = ledger.override_fact(inst, "flag.toggle", "true", expires_at="2028-01-01T00:00:00Z", space="personal")
    assert ov["status"] == "applied"

    # 2. edit-apply forget of `flag.alpha=true` must NOT tombstone 'true' or hide `mfa.required`!
    ledger.remember(inst, key="flag.alpha", value="true", confirmed=True)
    md_path = tmp_path / "edits.md"
    human_md.export_markdown(inst, md_path)
    raw_md = md_path.read_text(encoding="utf-8")
    # Locate the flag.alpha block and flip its `action = "keep"` to `action = "forget"`
    marker = 'key = "flag.alpha"'
    idx = raw_md.index(marker)
    next_keep = raw_md.index('action = "keep"', idx)
    edited_md = raw_md[:next_keep] + 'action = "forget"' + raw_md[next_keep + len('action = "keep"'):]
    assert edited_md != raw_md
    md_path.write_text(edited_md, encoding="utf-8")
    plan = human_md.plan_edit_apply(inst, md_path)
    assert len(plan.forgets) == 1
    human_md.commit_edit_apply(inst, md_path, actor="alex")
    assert "mfa.required" in human_md.render_overview_md(inst)
    assert search.recall(inst, "Is MFA required?", mode="explicit_recall")["abstained"] is False

    # 3. 3-character names and numeric IDs MUST NOT be treated as trivial scalars!
    for key, val in (("contact.lead", "Amy"), ("security.pin", "4829"), ("account.number", "4918273645")):
        ledger.remember(inst, key=key, value=val, confirmed=True)
        ledger.forget(inst, key, space="personal")
        with pytest.raises(ledger.LedgerError, match="ERR_TOMBSTONED_REPLAY"):
            ledger.remember(inst, key=f"other.{key}", value=val, confirmed=True)
        with pytest.raises(ledger.LedgerError, match="ERR_TOMBSTONED_REPLAY"):
            ledger.override_fact(inst, "flag.toggle", val, expires_at="2028-01-01T00:00:00Z", space="personal")

    # 4. Opus 5.6 Pass 2 HIGH #1: Forgetting billing.region=Brisbane MUST preserve weather.region override='Brisbane'
    # AND home.city='Brisbane' across DB, fact_get, recall, AND OVERVIEW.md (no value-hash read hiding!).
    ledger.remember(inst, key="billing.region", value="Brisbane", confirmed=True)
    ledger.remember(inst, key="home.city", value="Brisbane", confirmed=True)
    ledger.remember(inst, key="weather.region", value="Sydney", confirmed=True)
    ledger.override_fact(inst, "weather.region", "Brisbane", expires_at="2028-01-01T00:00:00Z", space="personal")
    f_res = ledger.forget_scoped(inst, topic="billing", space="personal")
    assert f_res["removed_ids"] == ["billing.region"]
    assert search.fact_get(inst, "home.city")["facts"][0]["value"] == "Brisbane"
    r_home = search.recall(inst, "What is my home city?", mode="explicit_recall")
    assert r_home["abstained"] is False and "Brisbane" in r_home["injected_text"]
    r_weather = search.recall(inst, "What is the weather region?", mode="explicit_recall")
    assert r_weather["abstained"] is False and "Brisbane" in r_weather["injected_text"]
    ov_md = human_md.render_overview_md(inst)
    assert "home.city" in ov_md and "Brisbane" in ov_md
    assert "`weather.region` = `Brisbane`" in ov_md

    # 5. Opus 5.6 Pass 2 MEDIUM: settle_inbox works for 'true' even with a legacy 'true' record tombstone!
    con_t = store.connect_rw(inst)
    try:
        con_t.execute(
            "INSERT INTO content_tombstones (space, target_type, target_id, content_sha256, reason_code, actor, forgotten_at) "
            "VALUES ('personal', 'record', 'rec-legacy-true', ?, 'user_forget', 'alex', '2026-12-31T00:00:00Z')",
            (truth.normalize_content_hash("true"),),
        )
        con_t.commit()
    finally:
        con_t.close()
    q_res = ledger.remember(inst, "true", kind="note", space="personal", source_type="assistant_inferred")
    assert q_res["record_status"] == "inbox"
    settled = ledger.settle_inbox(inst, q_res["id"], actor="alex")
    assert settled["status"] == "applied"


def test_v036_pass1_session_isolation_multicwd_changed_cwd_antigravity_and_crash_scrub(tmp_path: Path):
    """Chad P0 #1/#2/#3 + Opus 5.6 P1 #4: multi-cwd Claude, changed-cwd purge, Antigravity fail-closed, crash FTS recovery."""
    inst = tmp_path / "personal"
    store.init_instance(inst, name="personal", scope="personal", principal="Alex", record_sessions=True)

    claude_root = tmp_path / "claude"
    ag_root = tmp_path / "ag_brain"
    work_dir = tmp_path / "Work" / "CorpSecret"
    pers_dir = tmp_path / "Projects" / "hobby"
    work_dir.mkdir(parents=True)
    pers_dir.mkdir(parents=True)
    (claude_root / "p1").mkdir(parents=True)
    (ag_root / "conv-1" / ".system_generated" / "logs").mkdir(parents=True)

    # Multi-cwd Claude session: turn 1 personal, turn 2 excluded work!
    multi_file = claude_root / "p1" / "multi.jsonl"
    multi_file.write_text(
        json.dumps({"type": "user", "cwd": str(pers_dir), "message": {"role": "user", "content": "Start personal task"}}) + "\n"
        + json.dumps({"type": "user", "cwd": str(work_dir), "message": {"role": "user", "content": "SecretWorkTokenMulti99 in work dir"}}) + "\n",
        encoding="utf-8",
    )
    # Session that starts personal (allowed), gets cached, then later moves to excluded work!
    drift_file = claude_root / "p1" / "drift.jsonl"
    drift_file.write_text(
        json.dumps({"type": "user", "cwd": str(pers_dir), "message": {"role": "user", "content": "InitialDraftToken88"}}) + "\n",
        encoding="utf-8",
    )
    # Antigravity session (empty cwd) — MUST fail closed when exclude_cwd_prefixes is configured!
    (ag_root / "conv-1" / ".system_generated" / "logs" / "transcript_full.jsonl").write_text(
        json.dumps({"type": "USER_INPUT", "created_at": "2027-01-01T00:00:00Z", "content": "AntigravitySecretWork77"}) + "\n",
        encoding="utf-8",
    )

    toml_path = inst / "brain.toml"
    toml_path.write_text(
        toml_path.read_text(encoding="utf-8") + f'exclude_cwd_prefixes = ["{work_dir}"]\n',
        encoding="utf-8",
    )
    roots = SessionRoots(
        claude_root=claude_root,
        codex_root=tmp_path / "none1",
        grok_root=tmp_path / "none2",
        hermes_db=tmp_path / "none3.db",
        antigravity_root=ag_root,
    )

    s1 = sync_sessions(inst, roots=roots)
    assert search_sessions(inst, "SecretWorkTokenMulti99") == []
    assert search_sessions(inst, "AntigravitySecretWork77") == []
    assert len(search_sessions(inst, "InitialDraftToken88")) == 1

    # Now drift_file adds a turn inside work_dir -> next sync MUST purge cached drift_file + scrub bytes!
    import os, time
    drift_file.write_text(
        drift_file.read_text(encoding="utf-8")
        + json.dumps({"type": "user", "cwd": str(work_dir), "message": {"role": "user", "content": "DriftedWorkSecret66"}}) + "\n",
        encoding="utf-8",
    )
    os.utime(drift_file, (time.time() + 5, time.time() + 5))
    s2 = sync_sessions(inst, roots=roots)
    assert s2["purged_excluded"] == 1
    assert search_sessions(inst, "InitialDraftToken88") == []
    assert search_sessions(inst, "DriftedWorkSecret66") == []
    assert b"InitialDraftToken88" not in (inst / "sessions.sqlite3").read_bytes()

    # Interrupted purge crash simulation (Chad P0 #3): commit DELETE from messages_fts + pending_physical_scrub
    # WITHOUT running FTS5 rebuild/VACUUM, verify stale token remains in raw SQLite bytes, then confirm next sync scrubs it!
    con = sqlite3.connect(str(inst / "sessions.sqlite3"))
    try:
        con.execute("INSERT INTO messages_fts (session_fk, seq, role, content) VALUES ('claude:ghost', 1, 'user', 'OrphanedCrashToken55')")
        con.commit()
        con.execute("DELETE FROM messages_fts WHERE session_fk = 'claude:ghost'")
        con.execute("INSERT OR REPLACE INTO maintenance_state (key, value, updated_at) VALUES ('pending_physical_scrub', 'simulated crash', '2027-01-01T00:00:00Z')")
        con.commit()
    finally:
        con.close()
    # Flush WAL to confirm stale FTS5 segment token is present on disk before recovery
    con_chk = sqlite3.connect(str(inst / "sessions.sqlite3"))
    try:
        con_chk.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        con_chk.close()
    assert b"orphanedcrashtoken55" in (inst / "sessions.sqlite3").read_bytes().lower()
    s3 = sync_sessions(inst, roots=roots)
    assert s3["physical_scrub_complete"] is True
    assert b"orphanedcrashtoken55" not in (inst / "sessions.sqlite3").read_bytes().lower()


def test_v036_pass2_grok_info_cwd_and_secret_shaped_cwd_fail_closed(tmp_path: Path):
    """Chad Pass 2 P0 + Opus 5.6 Pass 2 HIGH #2: real Grok summary['info']['cwd'] and secret-shaped multi-cwd fail closed."""
    inst = tmp_path / "personal"
    store.init_instance(inst, name="personal", scope="personal", principal="Alex", record_sessions=True)

    mono_dir = tmp_path / "mono"
    work_sub = mono_dir / "work"
    pers_dir = tmp_path / "Projects" / "hobby"
    secret_dir = work_sub / ("ghp_" + "A" * 36)
    work_sub.mkdir(parents=True)
    pers_dir.mkdir(parents=True)
    secret_dir.mkdir(parents=True)

    # 1. Real Grok layout: git_root_dir=mono, info.cwd=mono/work (MUST be excluded!)
    grok_root = tmp_path / "grok_sessions"
    g_work = grok_root / "grok-work-sub"
    g_work.mkdir(parents=True)
    (g_work / "summary.json").write_text(
        json.dumps({"git_root_dir": str(mono_dir), "info": {"cwd": str(work_sub)}, "generated_title": "Work Sub"}),
        encoding="utf-8",
    )
    (g_work / "chat_history.jsonl").write_text(
        json.dumps({"type": "user", "content": "GrokWorkSubSecret11"}) + "\n",
        encoding="utf-8",
    )

    # 2. Personal Grok without git_root_dir, only info.cwd=pers_dir (MUST be KEPT!)
    g_pers = grok_root / "grok-pers-nogit"
    g_pers.mkdir(parents=True)
    (g_pers / "summary.json").write_text(
        json.dumps({"info": {"cwd": str(pers_dir)}, "generated_title": "Personal NoGit"}),
        encoding="utf-8",
    )
    (g_pers / "chat_history.jsonl").write_text(
        json.dumps({"type": "user", "content": "GrokPersonalKeep22"}) + "\n",
        encoding="utf-8",
    )

    # 3. Chad Pass 2 P0: Claude / Codex / Grok with personal cwd + secret-shaped second cwd MUST fail closed!
    claude_root = tmp_path / "claude"
    (claude_root / "p1").mkdir(parents=True)
    (claude_root / "p1" / "sec-claude.jsonl").write_text(
        json.dumps({"type": "user", "cwd": str(pers_dir), "message": {"role": "user", "content": "Personal turn"}}) + "\n"
        + json.dumps({"type": "user", "cwd": str(secret_dir), "message": {"role": "user", "content": "ClaudeSecretPathLeak33"}}) + "\n",
        encoding="utf-8",
    )
    codex_root = tmp_path / "codex"
    codex_root.mkdir(parents=True)
    (codex_root / "sec-codex.jsonl").write_text(
        json.dumps({"type": "session_meta", "payload": {"id": "cx-sec", "cwd": str(pers_dir), "timestamp": "2027-01-01T00:00:00Z"}}) + "\n"
        + json.dumps({"type": "turn_context", "payload": {"cwd": str(secret_dir)}}) + "\n"
        + json.dumps({"type": "response_item", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "CodexSecretPathLeak44"}]}}) + "\n",
        encoding="utf-8",
    )
    g_sec = grok_root / "grok-sec-path"
    g_sec.mkdir(parents=True)
    (g_sec / "summary.json").write_text(
        json.dumps({"git_root_dir": str(pers_dir), "info": {"cwd": str(secret_dir)}, "generated_title": "Sec Path"}),
        encoding="utf-8",
    )
    (g_sec / "chat_history.jsonl").write_text(
        json.dumps({"type": "user", "content": "GrokSecretPathLeak55"}) + "\n",
        encoding="utf-8",
    )

    roots = SessionRoots(
        claude_root=claude_root,
        codex_root=codex_root,
        grok_root=grok_root,
        hermes_db=tmp_path / "none.db",
        antigravity_root=tmp_path / "none_ag",
    )

    # First sync WITHOUT boundaries: all 5 index, secret cwd itself is NEVER written to SQLite (replaced with sentinel)!
    s0 = sync_sessions(inst, roots=roots)
    assert s0["totals"]["sessions"] == 5
    raw0 = (inst / "sessions.sqlite3").read_bytes()
    assert ("ghp_" + "A" * 36).encode() not in raw0

    # Now add exclude_cwd_prefixes = [work_sub] -> Grok work sub AND all 3 secret-cwd sessions purged retroactively!
    toml_path = inst / "brain.toml"
    toml_path.write_text(
        toml_path.read_text(encoding="utf-8") + f'exclude_cwd_prefixes = ["{work_sub}"]\n',
        encoding="utf-8",
    )
    s1 = sync_sessions(inst, roots=roots)
    assert s1["purged_excluded"] == 4
    assert sessions_status(inst)["sessions"] == 1
    assert len(search_sessions(inst, "GrokPersonalKeep22")) == 1
    for leak in ("GrokWorkSubSecret11", "ClaudeSecretPathLeak33", "CodexSecretPathLeak44", "GrokSecretPathLeak55"):
        assert search_sessions(inst, leak) == []
        assert leak.encode() not in (inst / "sessions.sqlite3").read_bytes()
