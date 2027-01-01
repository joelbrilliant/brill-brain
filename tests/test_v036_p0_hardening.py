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
