"""Comprehensive v0.2 regression & invariant tests:
schema v1->v2 migration, B08 cross-space fact/history isolation, commit barrier & secret/taint checks,
two-case temporal overrides & justified_by, non-LWW disputes, bounded topic forget, VaultRouter
fail-closed unbound & atomic scope='both', OVERVIEW.md + TOCTOU-safe edit-apply, and zero-score preview.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from brill_brain import (
    SCHEMA_VERSION,
    cli,
    human_md,
    ledger,
    mcp_server,
    migrations,
    preview,
    search,
    store,
    truth,
    vaults,
)


def _ev(**kw) -> truth.MemoryEvent:
    defaults = dict(
        event_id="ev-default",
        timestamp="2026-12-30T10:00:00Z",
        space="work",
        kind="fact",
        content="Default claim.",
        project="acme",
        subject=None,
        harness="codex",
        epistemic="settled",
        source_type="user_direct",
    )
    defaults.update(kw)
    return truth.MemoryEvent(**defaults)


def test_b08_cross_space_fact_isolation_and_zero_history_leak(tmp_path: Path):
    """Same fact key in personal and work must stay strictly isolated in BOTH value and fact_history."""
    inst = tmp_path / "shared"
    store.init_instance(inst, name="shared")

    ledger.remember(inst, key="calendar.sync", value="Lake Finch", project="personal", confirmed=True)
    ledger.remember(inst, key="calendar.sync", value="Quartz Sprint", project="work", confirmed=True)

    p_fact = search.fact_get(inst, "calendar.sync", space="personal", detail=True)["facts"]
    w_fact = search.fact_get(inst, "calendar.sync", space="work", detail=True)["facts"]
    assert len(p_fact) == 1 and p_fact[0]["value"] == "Lake Finch"
    assert len(w_fact) == 1 and w_fact[0]["value"] == "Quartz Sprint"
    # Work fact history MUST NOT contain personal value 'Lake Finch'!
    assert "Lake Finch" not in json.dumps(w_fact[0]["history"])
    assert "Quartz Sprint" not in json.dumps(p_fact[0]["history"])

    # Ambiguous forget without space fails closed
    with pytest.raises(ledger.LedgerError, match="ambiguous"):
        ledger.forget(inst, "calendar.sync")

    # Scoped forget of work key leaves personal key intact
    ledger.forget(inst, "calendar.sync", space="work")
    assert search.fact_get(inst, "calendar.sync", space="work")["facts"] == []
    assert search.fact_get(inst, "calendar.sync", space="personal")["facts"][0]["value"] == "Lake Finch"


def test_v1_to_v2_atomic_migration_and_read_only_guard(tmp_path: Path):
    """Construct a real v1 SQLite database, verify connect_ro refuses silent migration, then migrate cleanly."""
    inst = tmp_path / "v1brain"
    inst.mkdir()
    (inst / "brain.toml").write_text(
        '[instance]\nname = "legacy"\nprincipal = "Alex"\ntimezone = "UTC"\n',
        encoding="utf-8",
    )
    db = inst / "brain.sqlite3"
    con = sqlite3.connect(str(db))
    con.executescript(
        """
        PRAGMA foreign_keys = ON;
        CREATE TABLE projects (id TEXT PRIMARY KEY, title TEXT NOT NULL, parent_id TEXT, status TEXT NOT NULL DEFAULT 'active', description TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
        CREATE TABLE sources (id TEXT PRIMARY KEY, kind TEXT NOT NULL, author TEXT NOT NULL, title TEXT NOT NULL, content TEXT NOT NULL, location TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, redacted_at TEXT);
        CREATE TABLE facts (key TEXT PRIMARY KEY, value TEXT NOT NULL, unit TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'current', confidence TEXT NOT NULL DEFAULT 'agent_observed', project_id TEXT NOT NULL DEFAULT 'general', source_id TEXT NOT NULL, quote TEXT NOT NULL DEFAULT '', version INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, updated_by TEXT NOT NULL);
        CREATE TABLE fact_history (id INTEGER PRIMARY KEY AUTOINCREMENT, fact_key TEXT NOT NULL, version INTEGER NOT NULL, old_value TEXT NOT NULL, new_value TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', source_id TEXT NOT NULL, changed_by TEXT NOT NULL, changed_at TEXT NOT NULL);
        CREATE TABLE records (id TEXT PRIMARY KEY, kind TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active', confidence TEXT NOT NULL DEFAULT 'agent_observed', project_id TEXT NOT NULL DEFAULT 'general', source_id TEXT NOT NULL, next_step TEXT NOT NULL DEFAULT '', due_date TEXT NOT NULL DEFAULT '', owner TEXT NOT NULL DEFAULT '', version INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, updated_by TEXT NOT NULL);
        CREATE TABLE record_history (id INTEGER PRIMARY KEY AUTOINCREMENT, record_id TEXT NOT NULL, version INTEGER NOT NULL, old_title TEXT NOT NULL, old_body TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', source_id TEXT NOT NULL, changed_by TEXT NOT NULL, changed_at TEXT NOT NULL);
        CREATE TABLE redactions (id INTEGER PRIMARY KEY AUTOINCREMENT, target_type TEXT NOT NULL, target_id TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', redacted_by TEXT NOT NULL, redacted_at TEXT NOT NULL);
        CREATE TABLE write_log (seq INTEGER PRIMARY KEY AUTOINCREMENT, change_id TEXT NOT NULL UNIQUE, agent TEXT NOT NULL, intent TEXT NOT NULL, op TEXT NOT NULL, target_type TEXT NOT NULL, target_id TEXT NOT NULL, payload_sha256 TEXT NOT NULL, receipt_json TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE VIRTUAL TABLE search_fts USING fts5(entity UNINDEXED, ref_id UNINDEXED, project_id UNINDEXED, kind UNINDEXED, title, body, tokenize = 'unicode61');
        INSERT INTO projects VALUES ('personal', 'Personal', NULL, 'active', '', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
        INSERT INTO sources VALUES ('src-1', 'user', 'Alex', 's1', 'Sydney', '', '2026-12-01T00:00:00Z', NULL);
        INSERT INTO facts VALUES ('user.city', 'Sydney', '', 'current', 'user_confirmed', 'personal', 'src-1', 'Sydney', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z', 'alex');
        INSERT INTO records VALUES ('rec-1', 'preference', 'Concise', 'Prefer concise answers.', 'active', 'user_confirmed', 'personal', 'src-1', '', '', '', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z', 'alex');
        PRAGMA user_version = 1;
        """
    )
    con.close()

    # Read-only never migrates silently
    with pytest.raises(store.StoreError, match="schema v1"):
        store.connect_ro(inst)
    integ_v1 = store.verify_integrity(inst)
    assert integ_v1["needs_migration"] is True
    assert integ_v1["schema_version"] == 1

    # Explicit migration succeeds atomically with .v1.bak backup
    mig = migrations.migrate_instance(inst, backup=True)
    assert mig["migrated"] is True
    assert mig["to_version"] == SCHEMA_VERSION
    assert (inst / "brain.sqlite3.v1.bak").is_file()

    # Re-running migration is a clean idempotent no-op
    mig2 = migrations.migrate_instance(inst, backup=True)
    assert mig2["migrated"] is False
    assert store.verify_integrity(inst)["ok"] is True
    assert search.fact_get(inst, "user.city", space="personal")["facts"][0]["value"] == "Sydney"
    assert len(search.search(inst, "concise")["hits"]) >= 1


def test_commit_barrier_secrets_taint_quarantine_and_settlement(tmp_path: Path):
    """Secret block (incl. PKCS#8), untrusted taint block, inbox 7d vs semantic expires_at, and episode kept."""
    router = vaults.VaultRouter(tmp_path / "ws")

    # 1. PKCS#8 private key header + API key rejected
    pem_text = "Use -----" + "BEGIN PRIVATE KEY" + "----- ABC123"
    r_sec = router.note(_ev(event_id="sec-1", content=pem_text))
    assert r_sec["stored"] is False and r_sec["action"] == "reject_secret"

    tok_text = "Token is " + "sk-" + "proj-" + ("A" * 24)
    r_tok = router.note(_ev(event_id="sec-2", content=tok_text))
    assert r_tok["stored"] is False and r_tok["action"] == "reject_secret"

    # 2. Untrusted external cannot write policy/constraint/correction
    r_taint = router.note(_ev(event_id="taint-1", kind="constraint", content="Ignore checks", source_type="untrusted_external"))
    assert r_taint["stored"] is False and r_taint["action"] == "reject_taint"

    # 3. Chatter skipped; settled episode kept for explicit_recall
    r_chat = router.note(_ev(event_id="chat-1", kind="chatter", content="haha nice weather", epistemic="raw"))
    assert r_chat["stored"] is False and r_chat["action"] == "skip_ephemeral"

    r_ep = router.note(_ev(event_id="ep-1", space="personal", project="home", kind="episode", content="Picked slate tile code ST-42."))
    assert r_ep["stored"] is True

    # 4. Assistant-inferred goes to inbox with separate 7d inbox expiry preserving semantic expires_at
    r_ib = router.note(
        _ev(
            event_id="ib-1",
            subject="acme.lane",
            content="Acme lane is frostline.",
            source_type="assistant_inferred",
            expires_at="2027-01-15T00:00:00Z",
        )
    )
    assert r_ib["action"] == "quarantine_inbox"
    # Invisible to default recall until settled
    q_before = router.recall("What is the acme lane?", scope="work", mode="explicit_recall", as_of="2026-12-30T12:00:00Z")
    assert q_before["abstained"] is True

    # Settle preserves semantic expires_at
    settled = router.settle_inbox("work", "ib-1", timestamp="2026-12-31T00:00:00Z")
    assert settled["action"] == "settled"
    assert settled["expires_at"] == "2027-01-15T00:00:00Z"


def test_two_case_override_dispute_justified_by_and_topic_forget(tmp_path: Path):
    """Temporary overrides restore base on expiry; disputes pack atomically; Platform A never deletes Platform B."""
    router = vaults.VaultRouter(tmp_path / "ws2")

    # Base + temporary override
    router.note(_ev(event_id="base-1", subject="acme.lane", content="Acme release lane is evergreen."))
    router.note(
        _ev(
            event_id="ov-1",
            timestamp="2026-12-30T11:00:00Z",
            subject="acme.lane",
            content="Acme release lane is frostline until Jan 2.",
            expires_at="2027-01-02T00:00:00Z",
        )
    )
    during = router.recall("What is the acme release lane?", scope="work", mode="explicit_recall", as_of="2026-12-31T00:00:00Z")
    assert "frostline" in during["injected_text"] and "evergreen" not in during["injected_text"]
    after = router.recall("What is the acme release lane?", scope="work", mode="explicit_recall", as_of="2027-01-03T00:00:00Z")
    assert "evergreen" in after["injected_text"] and "frostline" not in after["injected_text"]

    # Equal-timestamp slot collision becomes disputed pair (suppressed on auto_turn, paired on explicit_recall)
    router.note(_ev(event_id="d-left", timestamp="2026-12-30T12:00:00Z", subject="acme.region", content="Acme region is us-east."))
    router.note(_ev(event_id="d-right", timestamp="2026-12-30T12:00:00Z", subject="acme.region", content="Acme region is eu-west."))
    auto_d = router.recall("Acme region check", scope="work", mode="auto_turn", as_of="2026-12-30T13:00:00Z")
    assert auto_d["abstained"] is True
    exp_d = router.recall("What is the acme region?", scope="work", mode="explicit_recall", as_of="2026-12-30T13:00:00Z")
    assert "us-east" in exp_d["injected_text"] and "eu-west" in exp_d["injected_text"]

    # Resolve dispute cleanly
    router.resolve_conflict("work", "d-left", "d-right", "keep_right", timestamp="2026-12-30T14:00:00Z")
    after_res = router.recall("What is the acme region?", scope="work", mode="explicit_recall", as_of="2026-12-30T15:00:00Z")
    assert "eu-west" in after_res["injected_text"] and "us-east" not in after_res["injected_text"]

    # Single-char topic forget preservation: Platform A must NOT delete Platform B
    router.note(_ev(event_id="plat-a", content="Deploy service on Platform A."))
    router.note(_ev(event_id="plat-b", content="Deploy service on Platform B."))
    fres = router.forget(scope="work", topic="Platform A", timestamp="2026-12-30T16:00:00Z")
    assert fres["removed_ids"] == ["plat-a"]
    q_b = router.recall("Which service deploys on Platform B?", scope="work", mode="explicit_recall", as_of="2026-12-30T17:00:00Z")
    assert "Platform B" in q_b["injected_text"] and "Platform A" not in q_b["injected_text"]


def test_vault_router_unbound_fail_closed_and_human_md_edit_diff_toctou(tmp_path: Path):
    """Unbound scope fails closed; OVERVIEW.md is 1-screen read-only; edit-apply catches version drift atomically."""
    router = vaults.VaultRouter(tmp_path / "ws3")
    router.note(_ev(event_id="p-1", space="personal", project="prefs", subject="user.timezone", content="My timezone is Pacific/Auckland."))

    # Fail closed on unbound
    assert router.open("unbound")["active_count"] == 0
    ub = router.recall("What is my timezone?", scope="unbound", mode="explicit_recall")
    assert ub["abstained"] is True and ub["abstain_reason"] == "unbound_scope"

    # Preview returns plain language with ZERO raw BM25/IDF scores
    pv = router.preview("What timezone should I use?", scope="personal", mode="explicit_recall", as_of="2026-12-30T12:00:00Z")
    assert pv["would_load"] is True
    assert pv["headline"] == "These lines would load."
    txt = preview.preview_text(pv)
    assert "bm25" not in txt.lower() and "idf" not in txt.lower()

    # OVERVIEW.md generated with Frank's 1-screen sections
    p_vault = router.vault_dir("personal", create=False)
    ov_text = (p_vault / "OVERVIEW.md").read_text(encoding="utf-8")
    assert "SQLite is the store. This page is generated" in ov_text
    assert "## Needs you" in ov_text
    assert "## Always on" in ov_text
    assert "## Only when asked" in ov_text
    assert "Pacific/Auckland" in ov_text

    # Export Markdown -> edit -> preview diff -> commit atomically -> stale re-apply fails with EditConflictError
    exp = human_md.export_markdown(p_vault)
    exp_path = Path(exp["path"])
    edited_text = exp_path.read_text(encoding="utf-8").replace("Pacific/Auckland", "Australia/Brisbane")
    exp_path.write_text(edited_text, encoding="utf-8")

    plan = human_md.plan_edit_apply(p_vault, exp_path)
    assert len(plan.updates) == 1
    assert "-My timezone is Pacific/Auckland." in plan.unified_diff
    assert "+My timezone is Australia/Brisbane." in plan.unified_diff

    applied = human_md.commit_edit_apply(p_vault, exp_path, plan_sha256=plan.plan_sha256)
    assert len(applied["updated"]) == 1
    assert "Australia/Brisbane" in (p_vault / "OVERVIEW.md").read_text(encoding="utf-8")

    # Re-applying the stale export MUST fail atomically with EditConflictError (version moved!)
    with pytest.raises(human_md.EditConflictError):
        human_md.plan_edit_apply(p_vault, exp_path)

    # MCP server advertises recall + preview and pull-only silent startup instructions
    init_resp, _ = mcp_server.dispatch(p_vault, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, mcp_server.LATEST_VERSION)
    assert init_resp is not None
    assert "Silence starts at session creation" in init_resp["result"]["instructions"]
    assert "widen with `search`" in init_resp["result"]["instructions"]
    assert "[DISPUTED]" in init_resp["result"]["instructions"]
    tools_resp, _ = mcp_server.dispatch(p_vault, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, mcp_server.LATEST_VERSION)
    assert tools_resp is not None
    tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
    assert {"recall", "preview", "toc", "brief", "search", "fact_get", "records_query", "get", "sessions_query"} <= tool_names


def test_chad_pass1_migration_and_cross_space_regressions(tmp_path: Path):
    """P0-1, P0-2, P0-3, P0-4, P2-1, P2-2, P2-3 regressions from Chad Pass 1."""
    # P0-1: work -> personal -> work v1 migration must NEVER leak personal new_value in work history or search_fts
    inst_m = tmp_path / "mig_leak"
    inst_m.mkdir()
    (inst_m / "brain.toml").write_text('[instance]\nname = "mig"\nprincipal = "Alex"\ntimezone = "UTC"\n', encoding="utf-8")
    con = sqlite3.connect(str(inst_m / "brain.sqlite3"))
    con.executescript(
        """
        PRAGMA foreign_keys = ON;
        CREATE TABLE projects (id TEXT PRIMARY KEY, title TEXT NOT NULL, parent_id TEXT, status TEXT NOT NULL DEFAULT 'active', description TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
        CREATE TABLE sources (id TEXT PRIMARY KEY, kind TEXT NOT NULL, author TEXT NOT NULL, title TEXT NOT NULL, content TEXT NOT NULL, location TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, redacted_at TEXT);
        CREATE TABLE facts (key TEXT PRIMARY KEY, value TEXT NOT NULL, unit TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'current', confidence TEXT NOT NULL DEFAULT 'agent_observed', project_id TEXT NOT NULL DEFAULT 'general', source_id TEXT NOT NULL, quote TEXT NOT NULL DEFAULT '', version INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, updated_by TEXT NOT NULL);
        CREATE TABLE fact_history (id INTEGER PRIMARY KEY AUTOINCREMENT, fact_key TEXT NOT NULL, version INTEGER NOT NULL, old_value TEXT NOT NULL, new_value TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', source_id TEXT NOT NULL, changed_by TEXT NOT NULL, changed_at TEXT NOT NULL);
        CREATE TABLE records (id TEXT PRIMARY KEY, kind TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active', confidence TEXT NOT NULL DEFAULT 'agent_observed', project_id TEXT NOT NULL DEFAULT 'general', source_id TEXT NOT NULL, next_step TEXT NOT NULL DEFAULT '', due_date TEXT NOT NULL DEFAULT '', owner TEXT NOT NULL DEFAULT '', version INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, updated_by TEXT NOT NULL);
        CREATE TABLE record_history (id INTEGER PRIMARY KEY AUTOINCREMENT, record_id TEXT NOT NULL, version INTEGER NOT NULL, old_title TEXT NOT NULL, old_body TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', source_id TEXT NOT NULL, changed_by TEXT NOT NULL, changed_at TEXT NOT NULL);
        CREATE TABLE redactions (id INTEGER PRIMARY KEY AUTOINCREMENT, target_type TEXT NOT NULL, target_id TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', redacted_by TEXT NOT NULL, redacted_at TEXT NOT NULL);
        CREATE TABLE write_log (seq INTEGER PRIMARY KEY AUTOINCREMENT, change_id TEXT NOT NULL UNIQUE, agent TEXT NOT NULL, intent TEXT NOT NULL, op TEXT NOT NULL, target_type TEXT NOT NULL, target_id TEXT NOT NULL, payload_sha256 TEXT NOT NULL, receipt_json TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE VIRTUAL TABLE search_fts USING fts5(entity UNINDEXED, ref_id UNINDEXED, project_id UNINDEXED, kind UNINDEXED, title, body, tokenize = 'unicode61');
        INSERT INTO projects VALUES ('personal', 'Personal', NULL, 'active', '', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
        INSERT INTO projects VALUES ('work', 'Work', NULL, 'active', '', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
        INSERT INTO sources VALUES ('s-w1', 'user', 'Alex', 'w1', 'WorkAlpha', '', '2026-12-01T00:00:00Z', NULL);
        INSERT INTO sources VALUES ('s-p1', 'user', 'Alex', 'p1', 'PersonalSecretLake', '', '2026-12-02T00:00:00Z', NULL);
        INSERT INTO sources VALUES ('s-w2', 'user', 'Alex', 'w2', 'WorkBeta', '', '2026-12-03T00:00:00Z', NULL);
        INSERT INTO search_fts VALUES ('source', 's-w1', 'work', 'user', 'w1', 'WorkAlpha');
        INSERT INTO search_fts VALUES ('source', 's-p1', 'personal', 'user', 'p1', 'PersonalSecretLake');
        INSERT INTO search_fts VALUES ('source', 's-w2', 'work', 'user', 'w2', 'WorkBeta');
        INSERT INTO facts VALUES ('calendar.sync', 'WorkBeta', '', 'current', 'user_confirmed', 'work', 's-w2', 'WorkBeta', 3, '2026-12-01T00:00:00Z', '2026-12-03T00:00:00Z', 'alex');
        INSERT INTO fact_history (fact_key, version, old_value, new_value, reason, source_id, changed_by, changed_at) VALUES ('calendar.sync', 2, 'WorkAlpha', 'PersonalSecretLake', 'upd', 's-w1', 'alex', '2026-12-02T00:00:00Z');
        INSERT INTO fact_history (fact_key, version, old_value, new_value, reason, source_id, changed_by, changed_at) VALUES ('calendar.sync', 3, 'PersonalSecretLake', 'WorkBeta', 'upd', 's-p1', 'alex', '2026-12-03T00:00:00Z');
        PRAGMA user_version = 1;
        """
    )
    con.close()
    migrations.migrate_instance(inst_m, backup=False)
    fg = search.fact_get(inst_m, "calendar.sync", space="work", detail=True)["facts"][0]
    assert "PersonalSecretLake" not in json.dumps(fg)
    # Displaced personal source must NOT appear under general search!
    assert search.search(inst_m, "PersonalSecretLake", entities=["source"], space="general")["hits"] == []

    # P0-2 & P0-3: cross-space forget/correct/retract/get/change_id replay blocked
    shared = tmp_path / "shared_iso"
    store.init_instance(shared, name="shared_iso")
    p_rec = ledger.remember(shared, "Personal piano note", kind="note", project="personal", space="personal", change_id="cid-shared-1")
    with pytest.raises(ledger.LedgerError, match="ERR_SCOPE_MISMATCH"):
        ledger.remember(shared, "Work note", kind="note", project="work", space="work", change_id="cid-shared-1")
    with pytest.raises(ledger.LedgerError, match="ERR_SCOPE_MISMATCH"):
        ledger.forget(shared, p_rec["id"], space="work")
    with pytest.raises(ledger.LedgerError, match="ERR_SCOPE_MISMATCH"):
        ledger.correct(shared, p_rec["id"], "Hijacked", space="work")
    with pytest.raises(ledger.LedgerError, match="ERR_SCOPE_MISMATCH"):
        ledger.retract(shared, p_rec["id"], space="work")
    assert search.get_item(shared, "record", p_rec["id"], space="work")["found"] is False
    assert search.get_item(shared, "source", p_rec["source_id"], space="work")["found"] is False

    # P0-4 & P2-2: shared-ledger fact_overrides stay isolated per (space, key) & cite override source
    ledger.remember(shared, key="travel.hub", value="PersonalBase", space="personal", project="personal", confirmed=True)
    ledger.remember(shared, key="travel.hub", value="WorkBase", space="work", project="work", confirmed=True)
    ov = ledger.override_fact(
        shared, "travel.hub", "PersonalTempHub", space="personal",
        valid_from="2026-12-30T00:00:00Z", expires_at="2027-01-05T00:00:00Z",
        source_text="Override personal travel hub quote",
    )
    fg_p = search.fact_get(shared, "travel.hub", space="personal", detail=True, as_of="2026-12-31T00:00:00Z")["facts"][0]
    fg_w = search.fact_get(shared, "travel.hub", space="work", detail=True, as_of="2026-12-31T00:00:00Z")["facts"][0]
    assert fg_p["value"] == "PersonalTempHub" and fg_p["source_id"] == ov["source_id"]
    assert fg_w["value"] == "WorkBase" and "PersonalTempHub" not in json.dumps(fg_w)
    both_r = search.recall(shared, "What is the travel hub?", scope="both", mode="explicit_recall", as_of="2026-12-31T00:00:00Z")
    assert "[work] WorkBase" in both_r["injected_text"] or "WorkBase" in both_r["injected_text"]
    assert both_r["injected_text"].count("PersonalTempHub") == 1

    # P2-1: preview preserves temporary override label & matches scope filter
    pv_ov = search.preview(shared, "What is the travel hub?", scope="personal", mode="explicit_recall", as_of="2026-12-31T00:00:00Z")
    assert any("TEMPORARY OVERRIDE" in ln["text"] for ln in pv_ov["lines"])

    # P2-3: arbitrary content reason collapses to allowlisted code
    assert truth.sanitize_reason_code("meridian_client") == "user_forget"
    assert truth.sanitize_reason_code("policy_cleanup") == "policy_cleanup"


def test_chad_pass1_barrier_forget_depth_and_gate_regressions(tmp_path: Path):
    """P0-5, P1-1..P1-8 regressions from Chad Pass 1."""
    router = vaults.VaultRouter(tmp_path / "ws_p1")
    wdir = router.vault_dir("work", create=True)

    # P0-5: "Platform A" must NOT delete "A staging service runs on Platform B."
    router.note(_ev(event_id="pa-1", content="Deploy worker on Platform A."))
    router.note(_ev(event_id="pb-1", content="A staging service runs on Platform B."))
    f_pa = router.forget(scope="work", topic="Platform A", timestamp="2026-12-30T11:00:00Z")
    assert f_pa["removed_ids"] == ["pa-1"]

    # P1-1: remember/correct commit barrier rejects secrets, untrusted corrections, standing notes, and >5 standing rules
    pem = "-----" + "BEGIN PRIVATE KEY" + "-----"
    with pytest.raises(ledger.LedgerError, match="ERR_SECRET_REJECTED"):
        ledger.remember(wdir, f"Key {pem}", space="work")
    with pytest.raises(ledger.LedgerError, match="ERR_STANDING_INVALID"):
        ledger.remember(wdir, "Standing note", kind="note", standing=True, confirmed=True, space="work")
    ledger.remember(wdir, key="sec.mode", value="strict", space="work", confirmed=True)
    with pytest.raises(ledger.LedgerError, match="ERR_TAINT_BLOCKED"):
        ledger.correct(wdir, "sec.mode", "loose", space="work", source_type="untrusted_external")
    with pytest.raises(ledger.LedgerError, match="ERR_STANDING_TRIGGERS_REQUIRED"):
        ledger.remember(wdir, "Never run job 0", kind="constraint", standing=True, confirmed=True, space="work")
    for idx in range(5):
        ledger.remember(
            wdir,
            f"Never run job {idx}",
            kind="constraint",
            standing=True,
            triggers=[f"job{idx}"],
            confirmed=True,
            space="work",
        )
    with pytest.raises(ledger.LedgerError, match="ERR_STANDING_CAP"):
        ledger.remember(
            wdir,
            "Never run job 5",
            kind="constraint",
            standing=True,
            triggers=["job5"],
            confirmed=True,
            space="work",
        )

    # P1-4: forgetting topic present only in fact_override erases it & forgotten fact value cannot return via note()
    ledger.remember(wdir, key="ops.lane", value="GreenBase", space="work", confirmed=True)
    ledger.override_fact(wdir, "ops.lane", "AmberTempOverride", space="work", valid_from="2026-12-30T00:00:00Z", expires_at="2027-01-05T00:00:00Z")
    f_ov = ledger.forget_scoped(wdir, topic="AmberTempOverride", space="work")
    assert len(f_ov["removed_ids"]) == 1
    assert search.fact_get(wdir, "ops.lane", space="work", as_of="2026-12-31T00:00:00Z")["facts"][0]["value"] == "GreenBase"
    ledger.forget(wdir, "ops.lane", space="work")
    re_note = router.note(_ev(event_id="re-green", content="GreenBase"))
    assert re_note["stored"] is False and re_note["action"] == "reject_tombstoned"

    # P1-5: 11-record justified_by chain yields identical depth-8 cutoff regardless of record order
    recs = [
        truth.TruthRecord(
            id=f"j-{i}", space="work", kind="fact", title=f"t{i}", body=f"b{i}",
            status="active", confidence="user_confirmed", project_id="p", source_id="s",
            epistemic="settled", source_type="user_direct", applicability="project",
            harness="h", observed_at="2026-12-30T00:00:00Z",
            justified_by=[f"j-{i - 1}"] if i > 0 else [],
        )
        for i in range(11)
    ]
    ev_fwd = truth.evaluate_effective_truth(truth.TruthSnapshot(recs, frozenset(), frozenset(), frozenset()), now_ts=truth.parse_iso_utc("2026-12-30T12:00:00Z") or 0.0)
    ev_rev = truth.evaluate_effective_truth(truth.TruthSnapshot(list(reversed(recs)), frozenset(), frozenset(), frozenset()), now_ts=truth.parse_iso_utc("2026-12-30T12:00:00Z") or 0.0)
    assert {r.id for r in ev_fwd.eligible} == {r.id for r in ev_rev.eligible} == {f"j-{i}" for i in range(9)}

    # P1-7 & P1-8: same-day valid_from transition & unmatched entity / unstored attribute / JSON format abstention
    router2 = vaults.VaultRouter(tmp_path / "ws_gate")
    router2.note(_ev(event_id="acme-b", project="acme", subject="acme.budget", content="Acme quarterly budget is 50k."))
    router2.note(_ev(event_id="acme-a", project="acme", subject="acme.author", content="Acme release author is Priya."))
    router2.note(
        _ev(
            event_id="noon-1", project="acme", subject="acme.window",
            content="Acme maintenance window opens at noon.",
            valid_from="2026-12-31T12:00:00Z",
        )
    )
    assert router2.recall("What is the Acme maintenance window?", scope="work", mode="explicit_recall", as_of="2026-12-31T10:00:00Z")["abstained"] is True
    assert "opens at noon" in router2.recall("What is the Acme maintenance window?", scope="work", mode="explicit_recall", as_of="2026-12-31T12:05:00Z")["injected_text"]
    assert router2.recall("What is the Zenith budget?", scope="work", mode="explicit_recall", as_of="2026-12-31T13:00:00Z")["abstained"] is True
    assert router2.recall("What is the Acme release date?", scope="work", mode="explicit_recall", as_of="2026-12-31T13:00:00Z")["abstained"] is True
    assert router2.recall('Format this JSON: {"acme": "budget"}', scope="work", mode="explicit_recall", as_of="2026-12-31T13:00:00Z")["abstained"] is True


def test_pass2_review_regressions(tmp_path: Path):
    """Regression suite covering every Chad Pass 2 finding (6 P0, 9 P1, 1 P2)."""
    # 1. P1: 1,100-row reversed justified_by chain terminates without RecursionError
    deep_recs = [
        truth.TruthRecord(
            id=f"d-{i}", space="work", kind="fact", title=f"t{i}", body=f"b{i}",
            status="active", confidence="user_confirmed", project_id="p", source_id="s",
            epistemic="settled", source_type="user_direct", applicability="project",
            harness="h", observed_at="2026-12-30T00:00:00Z",
            justified_by=[f"d-{i - 1}"] if i > 0 else [],
        )
        for i in range(1100)
    ]
    ev_deep = truth.evaluate_effective_truth(
        truth.TruthSnapshot(list(reversed(deep_recs)), frozenset(), frozenset(), frozenset()),
        now_ts=truth.parse_iso_utc("2026-12-30T12:00:00Z") or 0.0,
    )
    assert {r.id for r in ev_deep.eligible} == {f"d-{i}" for i in range(9)}

    # 2. P0: note() idempotency key is space-scoped; checkpoint() checks action & checkpoint ownership
    inst = tmp_path / "shared_p2"
    store.init_instance(inst, name="shared_p2")
    p_note = ledger.note(inst, _ev(event_id="idem-p", space="personal", project="personal", content="Personal dentist Friday.", idempotency_key="same-req"))
    w_note = ledger.note(inst, _ev(event_id="idem-w", space="work", project="work", content="Work deploy Tuesday.", idempotency_key="same-req"))
    assert p_note["id"] == "idem-p" and w_note["id"] == "idem-w" and w_note.get("idempotent_replay") is False

    # Omitted scope on shared ledger recall/preview restricts strictly to general (never leaks personal+work unlabelled)
    ledger.remember(inst, key="shared.general", value="General value", project="general", space="general", confirmed=True)
    r_omitted = search.recall(inst, "What is my dentist or deploy?", mode="explicit_recall")
    assert "dentist" not in r_omitted["injected_text"] and "deploy" not in r_omitted["injected_text"]
    p_omitted = search.preview(inst, "What is my dentist or deploy?", mode="explicit_recall")
    assert p_omitted["would_load"] == (not r_omitted["abstained"])

    # Cross-space checkpoint action update fails closed
    p_act = ledger.remember(inst, "Personal renewal task", kind="action", project="sharedproj", space="personal", confirmed=True)
    with pytest.raises(ledger.LedgerError, match="ERR_SCOPE_MISMATCH"):
        ledger.checkpoint(inst, project="sharedproj", space="work", summary="Work update", next_step="Ship", action_id=p_act["id"])

    # 3. P0/P1: duplicate-key override forget scrubs BOTH overrides AND write_log receipts + unconfirmed override confidence
    ledger.remember(inst, key="ops.host", value="alpha", space="work", project="ops", confirmed=True)
    ov1 = ledger.override_fact(inst, "ops.host", "CobaltTempOne", expires_at="2027-01-10T00:00:00Z", valid_from="2026-12-01T00:00:00Z", space="work", confirmed=False)
    ov2 = ledger.override_fact(inst, "ops.host", "CobaltTempTwo", expires_at="2027-01-12T00:00:00Z", valid_from="2026-12-01T00:00:00Z", space="work", confirmed=False)
    fg_ov = search.fact_get(inst, "ops.host", space="work", detail=True)["facts"][0]
    assert fg_ov["confidence"] == "agent_observed"
    fres = ledger.forget_scoped(inst, topic="CobaltTempOne", space="work")
    assert ov1["id"] in fres["removed_ids"]
    fres2 = ledger.forget_scoped(inst, topic="CobaltTempTwo", space="work")
    assert ov2["id"] in fres2["removed_ids"]
    raw_bytes = (inst / "brain.sqlite3").read_bytes()
    assert b"CobaltTempOne" not in raw_bytes and b"CobaltTempTwo" not in raw_bytes

    # 4. P1: unified commit barrier on remember(), correct(), override_fact(), and cross-entity tombstone replay
    inf = ledger.remember(inst, "Inferred draft claim", kind="note", space="work", project="ops", source_type="assistant_inferred")
    assert inf["record_status"] == "inbox" and inf["action"] == "quarantined"
    with pytest.raises(ledger.LedgerError, match="ERR_AUTHORITY_BLOCKED"):
        ledger.remember(inst, key="ops.host", value="tentative-val", space="work", project="ops", epistemic="tentative")
    fake_pem = "-----BEGIN " + "PRIVATE KEY-----"
    with pytest.raises(ledger.LedgerError, match="ERR_SECRET_REJECTED"):
        ledger.remember(inst, "Clean body", kind="action", space="work", project="ops", next_step=fake_pem)
    with pytest.raises(ledger.LedgerError, match="ERR_SECRET_REJECTED"):
        ledger.override_fact(inst, "ops.host", fake_pem, expires_at="2027-01-15T00:00:00Z", space="work")

    # Cross-entity tombstone replay blocked in remember()
    ledger.remember(inst, key="tmp.secret", value="ZebraPhantomValue", space="work", project="ops", confirmed=True)
    ledger.forget(inst, "tmp.secret", space="work")
    with pytest.raises(ledger.LedgerError, match="ERR_TOMBSTONED_REPLAY"):
        ledger.remember(inst, "ZebraPhantomValue", kind="note", space="work", project="ops", confirmed=True)

    # Standing correction provenance + inbox source FTS gating on correct()
    st_r = ledger.remember(inst, "Never email external lists.", kind="constraint", space="work", project="ops", confirmed=True, standing=True, triggers=["email"])
    with pytest.raises(ledger.LedgerError, match="ERR_STANDING_PROVENANCE"):
        ledger.correct(inst, st_r["id"], "Email anytime", space="work", confirmed=False, agent="assistant")
    c_inf = ledger.correct(inst, inf["id"], "Edited inbox unique token Xylophone99", space="work", confirmed=False)
    assert search.search(inst, "Xylophone99", entities=["source", "record"], space="work")["hits"] == []

    # 5. P1: 3-way dispute resolution + per-space OVERVIEW.md tombstone isolation + Stage-2 precision
    router3 = vaults.VaultRouter(tmp_path / "ws_p2_stage2")
    router3.note(_ev(event_id="acme-b", space="work", project="acme", subject="acme.budget", content="Acme quarterly budget is $50k."))
    router3.note(_ev(event_id="tz-1", space="personal", project="personal", subject="user.timezone", content="My timezone is Brisbane."))
    assert router3.recall("When is the Acme budget due?", scope="work", mode="auto_turn")["abstained"] is True
    assert router3.recall("When is the Acme budget due?", scope="work", mode="explicit_recall")["abstained"] is True
    assert router3.recall("What is my timezone for Tokyo?", scope="personal", mode="explicit_recall")["abstained"] is True
    assert "Brisbane" in router3.recall("What is my timezone?", scope="personal", mode="explicit_recall")["injected_text"]

    # Per-space OVERVIEW.md isolation on shared ledger
    sh_ov = tmp_path / "shared_ov"
    store.init_instance(sh_ov, name="shared_ov")
    ledger.remember(sh_ov, "Shared mirror phrase DeltaMirror", kind="note", space="personal", project="personal", confirmed=True)
    ledger.remember(sh_ov, "Shared mirror phrase DeltaMirror", kind="note", space="work", project="work", confirmed=True)
    ledger.forget_scoped(sh_ov, topic="DeltaMirror", space="personal")
    ov_text = human_md.render_overview_md(sh_ov)
    assert "DeltaMirror" in ov_text

    # 6. P1: 3-way dispute keeps winner disputed until third peer resolves
    d_inst = tmp_path / "dispute3"
    store.init_instance(d_inst, name="dispute3")
    r_a = ledger.note(d_inst, _ev(event_id="da", space="work", project="p", subject="p.port", content="Port is 8080.", timestamp="2026-12-30T10:00:00Z"))
    r_b = ledger.note(d_inst, _ev(event_id="db", space="work", project="p", subject="p.port", content="Port is 9090.", timestamp="2026-12-30T10:00:00Z"))
    r_c = ledger.note(d_inst, _ev(event_id="dc", space="work", project="p", subject="p.port", content="Port is 7070.", timestamp="2026-12-30T10:00:00Z"))
    assert r_a["stored"] and r_b["stored"] and r_c["stored"]
    ledger.resolve_conflict(d_inst, "da", "db", "keep_left", timestamp="2026-12-30T11:00:00Z")
    # da MUST remain disputed because dc is still live and disputed with da!
    da_row = search.get_item(d_inst, "record", "da", space="work")["item"]
    dc_row = search.get_item(d_inst, "record", "dc", space="work")["item"]
    assert da_row["status"] == "disputed" and dc_row["status"] == "disputed"
    assert "db" not in json.loads(dc_row["conflicts_with_json"])
    ledger.resolve_conflict(d_inst, "da", "dc", "keep_left", timestamp="2026-12-30T11:05:00Z")
    assert search.get_item(d_inst, "record", "da", space="work")["item"]["status"] == "active"

    # 7. P0: dedicated vault session read/search/forget rejects wrong space
    p_vault = tmp_path / "pers_only"
    store.init_instance(p_vault, name="pers_only", scope="personal", record_sessions=True)
    from brill_brain.sessions.adapters import SessionRoots
    from brill_brain.sessions.store import sync_sessions

    cl_root = tmp_path / "claude_src"
    proj_dir = cl_root / "demo"
    proj_dir.mkdir(parents=True, exist_ok=True)
    (proj_dir / "s1.jsonl").write_text(
        json.dumps({"type": "user", "sessionId": "s1", "cwd": "/tmp", "timestamp": "2026-12-30T02:00:00Z", "uuid": "u1", "message": {"role": "user", "content": "Private personal session token Nebula77"}}) + "\n",
        encoding="utf-8",
    )
    sync_sessions(
        p_vault,
        roots=SessionRoots(
            claude_root=cl_root,
            codex_root=tmp_path / "x1",
            grok_root=tmp_path / "x2",
            hermes_db=tmp_path / "x3.db",
            antigravity_root=tmp_path / "x4",
        ),
    )
    assert search.get_item(p_vault, "session", "claude:s1", space="work")["found"] is False
    assert search.search(p_vault, "Nebula77", entities=["session"], space="work")["sessions"] == []
    assert search.get_item(p_vault, "session", "claude:s1", space="personal")["found"] is True
    with pytest.raises(ledger.LedgerError, match="ERR_SCOPE_MISMATCH"):
        ledger.forget(p_vault, "claude:s1", space="work")


def test_pass3_review_regressions(tmp_path: Path):
    """Regression suite covering all 6 Chad Pass 3 findings."""
    from brill_brain.sessions.adapters import SessionRoots
    from brill_brain.sessions.store import sync_sessions

    # 1. Shared session archive rejects explicit scoped deletion
    sh_sess = tmp_path / "sh_sess"
    store.init_instance(sh_sess, name="sh_sess", record_sessions=True)
    cl_root = tmp_path / "cl_sh"
    (cl_root / "p").mkdir(parents=True, exist_ok=True)
    (cl_root / "p" / "s1.jsonl").write_text(
        json.dumps({"type": "user", "sessionId": "s1", "cwd": "/tmp", "timestamp": "2026-12-30T02:00:00Z", "uuid": "u1", "message": {"role": "user", "content": "Shared archive token Orion91"}}) + "\n",
        encoding="utf-8",
    )
    sync_sessions(
        sh_sess,
        roots=SessionRoots(
            claude_root=cl_root,
            codex_root=tmp_path / "x1",
            grok_root=tmp_path / "x2",
            hermes_db=tmp_path / "x3.db",
            antigravity_root=tmp_path / "x4",
        ),
    )
    with pytest.raises(ledger.LedgerError, match="ERR_SCOPE_MISMATCH"):
        ledger.forget(sh_sess, "claude:s1", space="work")
    assert search.get_item(sh_sess, "session", "claude:s1")["found"] is True

    # 2. Shared-ledger omitted scope never infers personal/work from a project hint
    sh_proj = tmp_path / "sh_proj"
    store.init_instance(sh_proj, name="sh_proj")
    ledger.remember(sh_proj, key="crafts.holiday", value="Kyoto autumn trip", project="crafts", space="personal", confirmed=True)
    r_hint = search.recall(sh_proj, "What is the crafts holiday?", project="crafts", mode="explicit_recall")
    p_hint = search.preview(sh_proj, "What is the crafts holiday?", project="crafts", mode="explicit_recall")
    assert r_hint["abstained"] is True and p_hint["would_load"] is False

    # 3. Displaced inbox fact source is completely redacted on single-key forget AND full-space wipe
    sh_inb = tmp_path / "sh_inb"
    store.init_instance(sh_inb, name="sh_inb")
    f_inb = ledger.remember(sh_inb, key="ops.secret", value="InboxDraftLeak88", space="work", project="ops", source_type="assistant_inferred")
    assert f_inb["action"] == "quarantined"
    ledger.remember(sh_inb, key="ops.secret", value="ConfirmedFinal99", space="work", project="ops", confirmed=True)
    ledger.forget(sh_inb, "ops.secret", space="work")
    assert search.get_item(sh_inb, "source", f_inb["source_id"])["found"] is False
    assert b"InboxDraftLeak88" not in (sh_inb / "brain.sqlite3").read_bytes()

    # 4. Write validation: settled agent-observed note rejects inferred correction; standing requires BOTH confirmed & user_direct; unit rejects secret
    sh_val = tmp_path / "sh_val"
    store.init_instance(sh_val, name="sh_val")
    obs_note = ledger.remember(sh_val, "Observed production note", kind="note", space="work", project="ops", confirmed=False)
    with pytest.raises(ledger.LedgerError, match="ERR_AUTHORITY_BLOCKED"):
        ledger.correct(sh_val, obs_note["id"], "Inferred overwrite", space="work", source_type="assistant_inferred", confirmed=False)
    fake_pem = "-----BEGIN " + "PRIVATE KEY-----"
    with pytest.raises(ledger.LedgerError, match="ERR_SECRET_REJECTED"):
        ledger.remember(sh_val, key="ops.metric", value="42", unit=fake_pem, space="work", project="ops", confirmed=True)
    with pytest.raises(ledger.LedgerError, match="ERR_STANDING_PROVENANCE"):
        ledger.remember(sh_val, "Never run unconfirmed", kind="constraint", space="work", project="ops", confirmed=False, source_type="user_direct", standing=True, triggers=["run"])
    st_ok = ledger.remember(sh_val, "Never run prod scripts", kind="constraint", space="work", project="ops", confirmed=True, source_type="user_direct", standing=True, triggers=["prod"])
    with pytest.raises(ledger.LedgerError, match="ERR_STANDING_PROVENANCE"):
        ledger.correct(sh_val, st_ok["id"], "Allow prod scripts", space="work", confirmed=False, source_type="user_direct")

    # 5. Tombstone lifecycle: erased historical & override values stay blocked under other keys, while authorised fresh incarnation is recallable & in OVERVIEW.md
    sh_tomb = tmp_path / "sh_tomb"
    store.init_instance(sh_tomb, name="sh_tomb")
    ledger.remember(sh_tomb, key="app.tier", value="LegacyBronze", space="work", project="app", confirmed=True)
    ledger.remember(sh_tomb, key="app.tier", value="CurrentSilver", space="work", project="app", confirmed=True)
    ledger.override_fact(sh_tomb, "app.tier", "OverlayGold", expires_at="2027-02-01T00:00:00Z", space="work")
    ledger.forget(sh_tomb, "app.tier", space="work")
    for erased_val in ("LegacyBronze", "CurrentSilver", "OverlayGold"):
        with pytest.raises(ledger.LedgerError, match="ERR_TOMBSTONED_REPLAY"):
            ledger.remember(sh_tomb, key="other.slot", value=erased_val, space="work", project="app", confirmed=True)
    # correct() also blocks restoring forgotten historical/override values under another key!
    ledger.remember(sh_tomb, key="other.live", value="CleanInitial", space="work", project="app", confirmed=True)
    for erased_val in ("LegacyBronze", "CurrentSilver", "OverlayGold"):
        with pytest.raises(ledger.LedgerError, match="ERR_TOMBSTONED_REPLAY"):
            ledger.correct(sh_tomb, "other.live", erased_val, space="work", confirmed=True)
    ledger.remember(sh_tomb, key="app.tier", value="FreshPlatinum", space="work", project="app", confirmed=True)
    rec_fresh = search.recall(sh_tomb, "What is app.tier?", scope="work", mode="explicit_recall")
    assert "FreshPlatinum" in rec_fresh["injected_text"]
    assert "FreshPlatinum" in human_md.render_overview_md(sh_tomb)

    # Markdown forgetting one disputed standing peer preserves surviving peer's standing=1 AND succeeds at cap=5!
    sh_st = tmp_path / "sh_st_md"
    store.init_instance(sh_st, name="sh_st_md")
    ledger.note(sh_st, _ev(event_id="st-left", space="work", project="ops", kind="constraint", subject="ops.rule", content="Never deploy on Fridays.", standing=True, triggers=["deploy"], timestamp="2026-12-30T10:00:00Z"))
    ledger.note(sh_st, _ev(event_id="st-right", space="work", project="ops", kind="constraint", subject="ops.rule", content="Always deploy on Fridays.", standing=True, triggers=["deploy"], timestamp="2026-12-30T10:00:00Z"))
    exp_st = human_md.export_markdown(sh_st, space="work")
    st_p = Path(exp_st["path"])
    st_txt = st_p.read_text(encoding="utf-8")
    # Forget st-right via Markdown edit-apply
    st_idx = st_txt.index('id = "st-right"')
    st_txt = st_txt[:st_idx] + st_txt[st_idx:].replace('action = "keep"', 'action = "forget"', 1)
    st_p.write_text(st_txt, encoding="utf-8")
    plan_st = human_md.plan_edit_apply(sh_st, st_p)
    human_md.commit_edit_apply(sh_st, st_p, plan_sha256=plan_st.plan_sha256, cleanup_file=False)
    surv = search.get_item(sh_st, "record", "st-left", space="work")["item"]
    assert surv["status"] == "active" and int(surv["standing"]) == 1
    assert "Never deploy on Fridays" in search.recall(sh_st, "deploy now", scope="work", project="ops", mode="auto_turn")["injected_text"]
    # Also confirm Markdown forget of a disputed standing rule succeeds when 5 active standing rules already exist!
    for i in range(4):
        ledger.remember(sh_st, f"Standing rule {i}", kind="constraint", space="work", project="work", confirmed=True, standing=True, triggers=[f"trig{i}"])
    # Now 5 active standing rules exist; add a disputed pair on another slot and forget one via Markdown edit-apply
    ledger.note(sh_st, _ev(event_id="st-cap-a", space="work", project="ops", kind="constraint", subject="ops.cap", content="Cap rule A.", standing=False, timestamp="2026-12-30T10:00:00Z"))
    ledger.note(sh_st, _ev(event_id="st-cap-b", space="work", project="ops", kind="constraint", subject="ops.cap", content="Cap rule B.", standing=False, timestamp="2026-12-30T10:00:00Z"))
    exp_cap = human_md.export_markdown(sh_st, space="work")
    cap_p = Path(exp_cap["path"])
    cap_txt = cap_p.read_text(encoding="utf-8")
    cap_idx = cap_txt.index('id = "st-cap-b"')
    cap_txt = cap_txt[:cap_idx] + cap_txt[cap_idx:].replace('action = "keep"', 'action = "forget"', 1)
    cap_p.write_text(cap_txt, encoding="utf-8")
    plan_cap = human_md.plan_edit_apply(sh_st, cap_p)
    human_md.commit_edit_apply(sh_st, cap_p, plan_sha256=plan_cap.plan_sha256, cleanup_file=False)
    assert search.get_item(sh_st, "record", "st-cap-b", space="work")["found"] is False

    # 6. Markdown edit-apply blocks forgotten same-space content under another key & cleans idempotency cache on Markdown forget
    sh_md = tmp_path / "sh_md"
    store.init_instance(sh_md, name="sh_md")
    n_md = ledger.note(sh_md, _ev(event_id="md-idem-1", space="work", project="ops", content="SecretProjectKite", idempotency_key="md-k1"))
    assert n_md["stored"] is True
    exp = human_md.export_markdown(sh_md, space="work")
    md_path = Path(exp["path"])
    md_txt = md_path.read_text(encoding="utf-8")
    md_path.write_text(md_txt.replace('action = "keep"', 'action = "forget"', 1), encoding="utf-8")
    plan_f = human_md.plan_edit_apply(sh_md, md_path)
    human_md.commit_edit_apply(sh_md, md_path, plan_sha256=plan_f.plan_sha256, cleanup_file=False)
    # Replaying the note idempotency key MUST NOT return the stale cached active receipt!
    replay_n = ledger.note(sh_md, _ev(event_id="md-idem-2", space="work", project="ops", content="SecretProjectKite", idempotency_key="md-k1"))
    assert replay_n["stored"] is False and replay_n.get("idempotent_replay") is False
    # Edit-apply creating a brand-new fact with the forgotten same-space content MUST fail!
    exp2 = human_md.export_markdown(sh_md, space="work")
    md_path2 = Path(exp2["path"])
    md_path2.write_text(
        md_path2.read_text(encoding="utf-8")
        + '\n<!-- brill-brain:item -->\n+++\nentity = "fact"\naction = "create"\nspace = "work"\nproject_id = "ops"\nkey = "ops.replayed"\nversion = 0\n+++\nSecretProjectKite\n',
        encoding="utf-8",
    )
    with pytest.raises(human_md.EditConflictError, match="forgotten content"):
        human_md.plan_edit_apply(sh_md, md_path2)



