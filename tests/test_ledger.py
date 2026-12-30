"""Phase 1 tests: SQLite ledger, opaque IDs, full redaction, state transitions, confirmation, atomic checkpoints."""
from __future__ import annotations

import json
import os
import sqlite3
import stat
import tarfile
from pathlib import Path

import pytest

from brill_brain import ledger, search, store


def test_init_and_day_one_write_succeeds(tmp_path: Path):
    inst = tmp_path / "personal"
    res = store.init_instance(inst, name="personal", principal="Alex Rivera", timezone_name="UTC")
    assert res["status"] == "created"
    assert res["record_sessions"] is False

    mode = stat.S_IMODE(os.stat(inst / "brain.sqlite3").st_mode)
    assert mode == 0o600

    r = ledger.remember(
        inst,
        "Prefer short answers with runnable commands.",
        kind="preference",
        project="personal",
        confirmed=True,
        agent="codex",
    )
    assert r["status"] == "applied"
    assert r["action"] == "created"
    assert r["confidence"] == "user_confirmed"
    # Opaque ID must not leak title text
    assert "prefer" not in r["id"].lower()
    assert "short" not in r["id"].lower()

    # Identical current-state retry is idempotent
    r_dup = ledger.remember(
        inst,
        "Prefer short answers with runnable commands.",
        kind="preference",
        project="personal",
        confirmed=True,
        agent="codex",
    )
    assert r_dup["idempotent_replay"] is True
    assert r_dup["id"] == r["id"]


def test_state_transitions_east_west_east_and_forget_recreate(tmp_path: Path):
    """H3 regression: east -> west -> east and remember -> forget -> remember must persist new values."""
    inst = tmp_path / "transitions"
    store.init_instance(inst, name="transitions")

    ledger.remember(inst, key="app.region", value="east", confirmed=True)
    ledger.remember(inst, key="app.region", value="west", confirmed=True)
    r3 = ledger.remember(inst, key="app.region", value="east", confirmed=True)
    assert r3["idempotent_replay"] is False
    assert search.fact_get(inst, "app.region")["facts"][0]["value"] == "east"

    # Checkpoint A -> B -> A
    ledger.checkpoint(inst, project="api", summary="State A", next_step="Next A")
    ledger.checkpoint(inst, project="api", summary="State B", next_step="Next B")
    cp3 = ledger.checkpoint(inst, project="api", summary="State A", next_step="Next A")
    assert cp3["idempotent_replay"] is False
    assert "State A" in search.get_item(inst, "record", "rec-cp-api")["item"]["body"]

    # Remember -> forget -> remember same text must create a fresh active record
    r_orig = ledger.remember(inst, "Use dark theme in terminal.", kind="preference", project="personal")
    ledger.forget(inst, r_orig["id"])
    r_new = ledger.remember(inst, "Use dark theme in terminal.", kind="preference", project="personal")
    assert r_new["action"] == "created"
    assert r_new["id"] != r_orig["id"]
    assert len(search.search(inst, "dark theme terminal")["hits"]) >= 1


def test_fact_metadata_persistence_and_confirmation_downgrade(tmp_path: Path):
    """H4 regression: unit/project/confidence changes persist cleanly; unconfirmed agent correct never inherits user_confirmed."""
    inst = tmp_path / "meta"
    store.init_instance(inst, name="meta", principal="Sam Patel")

    ledger.remember(inst, key="sla.response", value="5", unit="hours", project="ops", confirmed=False)
    r2 = ledger.remember(inst, key="sla.response", value="5", unit="days", project="support", confirmed=True)
    assert r2["action"] == "superseded"

    fg = search.fact_get(inst, "sla.response", detail=True)["facts"][0]
    assert fg["unit"] == "days"
    assert fg["project_id"] == "support"
    assert fg["confidence"] == "user_confirmed"

    # Unconfirmed agent correction MUST NOT inherit user_confirmed!
    c = ledger.correct(inst, "sla.response", "2", reason="Agent guess", confirmed=False, agent="assistant")
    assert c["confidence"] == "agent_observed"
    assert search.fact_get(inst, "sla.response")["facts"][0]["confidence"] == "agent_observed"

    # Version conflict still rejected
    with pytest.raises(ledger.LedgerError, match="version conflict"):
        ledger.correct(inst, "sla.response", "1", expected_version=99)


def test_forget_scrubs_corrected_fact_and_record_across_all_tables_and_sources(tmp_path: Path):
    """B1 regression: save -> correct twice -> forget leaves ZERO traces in MCP get(source) or any SQLite table."""
    inst = tmp_path / "privacy"
    store.init_instance(inst, name="privacy", principal="Jordan Lee")

    # 1. Corrected preference
    p1 = ledger.remember(inst, "AlphaTokenOriginal favorite jazz album", kind="preference", project="personal", confirmed=True)
    p2 = ledger.correct(inst, p1["id"], "BetaTokenUpdated favorite synth album", reason="GammaReasonPref", confirmed=True)
    ledger.forget(inst, p1["id"], reason="User removal")

    # 2. Corrected fact
    f1 = ledger.remember(inst, key="vault.pin_hint", value="DeltaPinOriginal", project="personal", confirmed=True)
    f2 = ledger.correct(inst, "vault.pin_hint", "EpsilonPinUpdated", reason="ZetaReasonFact", confirmed=True)
    ledger.forget(inst, "vault.pin_hint", reason="User removal")

    # Every historical & current source must be unreachable via get("source", ...)
    for sid in (p1["source_id"], p2["source_id"], f1["source_id"], f2["source_id"]):
        assert search.get_item(inst, "source", sid)["found"] is False

    # Scan EVERY table in raw SQLite for ANY sensitive substring!
    forbidden_tokens = [
        "AlphaTokenOriginal", "BetaTokenUpdated", "GammaReasonPref",
        "DeltaPinOriginal", "EpsilonPinUpdated", "ZetaReasonFact",
    ]
    con = sqlite3.connect(str(inst / "brain.sqlite3"))
    try:
        for table in ("records", "record_history", "facts", "fact_history", "sources", "write_log", "redactions", "search_fts"):
            blob = json.dumps(con.execute(f"SELECT * FROM {table}").fetchall())
            for tok in forbidden_tokens:
                assert tok not in blob, f"leaked {tok!r} in table {table}"
    finally:
        con.close()


def test_corrected_note_refreshes_title_in_search(tmp_path: Path):
    """M3 regression: correcting Wednesday -> Friday must not leave Wednesday in title or search."""
    inst = tmp_path / "titles"
    store.init_instance(inst, name="titles")

    r = ledger.remember(inst, "Weekly standup is on Wednesday mornings.", kind="note", project="general")
    ledger.correct(inst, r["id"], "Weekly standup is on Friday afternoons.", reason="Moved day")

    assert search.search(inst, "Wednesday", entities=["record"])["hits"] == []
    hits = search.search(inst, "Friday", entities=["record"])["hits"]
    assert len(hits) == 1
    assert "Friday" in hits[0]["title"]
    assert "Wednesday" not in hits[0]["title"]


def test_checkpoint_validates_action_atomically_and_backup(tmp_path: Path):
    """H5 regression: fact key, missing action, or cross-project action fails cleanly with ZERO partial commit."""
    inst = tmp_path / "proj"
    store.init_instance(inst, name="proj")

    ledger.remember(inst, key="api.port", value="8080", project="api")
    other_act = ledger.remember(inst, "Other project task", kind="action", project="other")
    api_act = ledger.remember(inst, "Ship API pagination", kind="action", project="api", next_step="Add cursor param")

    # Passing a fact key as --action MUST fail and NOT modify the fact or commit a checkpoint
    with pytest.raises(ledger.LedgerError):
        ledger.checkpoint(inst, project="api", summary="Bad overwrite", next_step="None", action_id="api.port")
    assert search.fact_get(inst, "api.port")["facts"][0]["value"] == "8080"
    assert search.get_item(inst, "record", "rec-cp-api")["found"] is False

    # Passing a missing action ID MUST fail with ZERO partial checkpoint commit
    with pytest.raises(ledger.LedgerError, match="not found"):
        ledger.checkpoint(inst, project="api", summary="Missing act", next_step="None", action_id="rec-missing")
    assert search.get_item(inst, "record", "rec-cp-api")["found"] is False

    # Cross-project action MUST fail cleanly
    with pytest.raises(ledger.LedgerError, match="belongs to project"):
        ledger.checkpoint(inst, project="api", summary="Wrong proj", next_step="None", action_id=other_act["id"])

    # Valid same-project action succeeds atomically
    cp = ledger.checkpoint(
        inst,
        project="api",
        summary="Cursor pagination merged and tested.",
        next_step="Deploy to staging.",
        where="~/Projects/demo-api",
        action_id=api_act["id"],
        action_status="done",
    )
    assert cp["id"] == "rec-cp-api"
    assert cp["updated_action"]["record_status"] == "done"

    assert store.verify_integrity(inst)["ok"] is True
    bk = store.backup_instance(inst, tmp_path / "backups", label="daily")
    with tarfile.open(bk["bundle"], "r:gz") as tar:
        assert {"brain.sqlite3", "brain.toml", "ROUTER.md", "manifest.json"}.issubset(set(tar.getnames()))
