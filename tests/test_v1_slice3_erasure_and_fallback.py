"""Slice 3 v1 foundation tests:
1. BFF06 slot deletion replay cut-off (`subject_hash` + `forgotten_at` in `content_tombstones`):
   - blocks reworded pre-deletion (`observed_at <= forgotten_at`) replays under a new event_id
   - blocks post-deletion / undated non-`user_direct` re-imports to the erased `(space, project, slot)`
   - allows fresh post-deletion `user_direct` settled revisions while still rejecting late pre-deletion replays
   - does not poison undotted topics or other projects with the same slot name
   - works identically across `ledger.note`, `ledger.remember`, `ledger.forget`, `ledger.forget_scoped`, and `human_md.commit_edit_apply`
2. Forget everywhere, with byte-verified proof (`erasure_proof`):
   - follows promoted session links (`source_kind="session"`, `source_location="harness:sid#seq"`) AND scans same-vault `sessions.sqlite3` for matching erased non-trivial canary values
   - purges matching sessions/turns while preserving unrelated turns/sessions, writes `forgotten_messages` / `forgotten_sessions` tombstones blocking re-import
   - invalidates ledger & session embedding caches, rebuilds FTS5 + VACUUM + WAL truncate on both DBs, refreshes `OVERVIEW.md`
   - scans live vault files on disk and reports honest `erasure_proof` (including `verified_zero_bytes=False` when a concurrent reader blocks compaction)
3. Explicit-recall ledger -> session fallback:
   - surfaces clearly labelled dated `source_tier="session_excerpt"` items in `explicit_recall` when no settled truth exists in `brain.sqlite3`
   - keeps `auto_turn` strictly silence-first
   - supports opt-in dense RRF fallback while keeping unrelated low-score noise silent
   - NEVER fills forgotten, superseded, expired, retracted, or disputed slots from chat
   - enforces physical vault & shared-ledger scope boundaries and mirrors cleanly in `preview()`
"""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from brill_brain import human_md, ledger, search, store, truth
from brill_brain.sessions.store import import_sessions_jsonl, search_sessions, sessions_status
from brill_brain.truth import MemoryEvent
from brill_brain.vaults import VaultRouter


def _run_cli(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    return subprocess.run(
        [sys.executable, "-m", "brill_brain.cli", *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_bff06_slot_deletion_replay_cutoff_note_and_remember(tmp_path: Path):
    """Closes BFF06: paraphrased pre-deletion and non-user_direct replays to a forgotten slot are blocked."""
    inst = tmp_path / "vault"
    store.init_instance(inst, name="vault", scope="work")

    # 1. Store settled record on Oct 1 under (work, sprint, sprint.sponsorship)
    ev1 = MemoryEvent(
        event_id="ev-spon-1",
        timestamp="2026-10-01T10:00:00Z",
        space="work",
        kind="fact",
        content="Vembrix sponsors the autumn sprint.",
        project="sprint",
        subject="sprint.sponsorship",
        harness="tester",
        epistemic="settled",
        source_type="user_direct",
    )
    r1 = ledger.note(inst, ev1)
    assert r1["stored"] is True

    # 2. Forget on Oct 4 -> stores slot subject_hash and forgotten_at
    fgt = ledger.forget(inst, "ev-spon-1", space="work", timestamp="2026-10-04T12:00:00Z")
    assert fgt["action"] == "forgotten"
    expected_shash = truth.normalize_content_hash("sprint:sprint.sponsorship")
    con = store.connect_ro(inst)
    try:
        trow = con.execute(
            "SELECT subject_hash, forgotten_at FROM content_tombstones WHERE space = 'work' AND target_id = 'ev-spon-1'"
        ).fetchone()
        assert trow is not None
        assert trow["subject_hash"] == expected_shash
        assert trow["forgotten_at"] == "2026-10-04T12:00:00Z"
    finally:
        con.close()

    # 3. Paraphrased pre-deletion replay under a brand new ID (Oct 1 <= Oct 4) -> REJECTED!
    ev_replay_pre = MemoryEvent(
        event_id="ev-spon-replay-pre",
        timestamp="2026-10-01T10:00:00Z",
        space="work",
        kind="fact",
        content="The autumn sprint is backed financially by Vembrix Corp.",
        project="sprint",
        subject="sprint.sponsorship",
        harness="importer",
        epistemic="settled",
        source_type="user_direct",
    )
    r_pre = ledger.note(inst, ev_replay_pre)
    assert r_pre["stored"] is False
    assert r_pre["action"] == "reject_tombstoned"
    assert any("ERR_TOMBSTONED_REPLAY" in w for w in r_pre["warnings"])

    # 4. Exact-cutoff timestamp replay (Oct 4 == Oct 4) -> REJECTED!
    ev_replay_eq = MemoryEvent(
        event_id="ev-spon-replay-eq",
        timestamp="2026-10-04T12:00:00Z",
        space="work",
        kind="fact",
        content="Sponsorship comes from Vembrix.",
        project="sprint",
        subject="sprint.sponsorship",
        harness="importer",
        epistemic="settled",
        source_type="user_direct",
    )
    r_eq = ledger.note(inst, ev_replay_eq)
    assert r_eq["stored"] is False
    assert r_eq["action"] == "reject_tombstoned"

    # 5. Post-deletion non-user_direct re-imports (Oct 5, tool_verified / assistant_inferred / file_canonical) -> REJECTED!
    for idx, stype in enumerate(("tool_verified", "assistant_inferred", "file_canonical", "untrusted_external")):
        r_non_user = ledger.note(
            inst,
            MemoryEvent(
                event_id=f"ev-spon-nonuser-{idx}",
                timestamp="2026-10-05T09:00:00Z",
                space="work",
                kind="fact",
                content=f"Automated sync claims Vembrix backs sprint #{idx}.",
                project="sprint",
                subject="sprint.sponsorship",
                harness="syncer",
                epistemic="settled",
                source_type=stype,  # type: ignore[arg-type]
            ),
        )
        assert r_non_user["stored"] is False
        assert r_non_user["action"] == "reject_tombstoned"

    # 6. remember() also blocks pre-deletion observed_at and undated non-user_direct writes to that slot
    with pytest.raises(ledger.LedgerError, match="ERR_TOMBSTONED_REPLAY"):
        ledger.remember(
            inst,
            "Paraphrased pre-delete sponsorship",
            kind="fact",
            key="sprint.sponsorship",
            project="sprint",
            space="work",
            confirmed=True,
            observed_at="2026-10-02T00:00:00Z",
        )
    with pytest.raises(ledger.LedgerError, match="ERR_TOMBSTONED_REPLAY"):
        ledger.remember(
            inst,
            "Undated agent re-import sponsorship",
            kind="note",
            project="sprint",
            space="work",
            subject="sprint.sponsorship",
            confirmed=False,
            source_type="tool_verified",
        )

    # 7. Different project with the same slot name is NOT blocked!
    r_other_proj = ledger.note(
        inst,
        MemoryEvent(
            event_id="ev-other-proj",
            timestamp="2026-10-01T10:00:00Z",
            space="work",
            kind="fact",
            content="Beacon sponsors the winter hackathon.",
            project="hackathon",
            subject="sprint.sponsorship",
            harness="tester",
            epistemic="settled",
            source_type="user_direct",
        ),
    )
    assert r_other_proj["stored"] is True

    # 8. Fresh post-deletion user_direct settled revision (Oct 5 > Oct 4) -> ALLOWED!
    ev_fresh = MemoryEvent(
        event_id="ev-spon-fresh",
        timestamp="2026-10-05T14:00:00Z",
        space="work",
        kind="fact",
        content="Northstar Labs now sponsors the autumn sprint.",
        project="sprint",
        subject="sprint.sponsorship",
        harness="tester",
        epistemic="settled",
        source_type="user_direct",
    )
    r_fresh = ledger.note(inst, ev_fresh)
    assert r_fresh["stored"] is True
    assert r_fresh["action"] == "accept_active"

    # 9. Even AFTER a fresh Oct 5 revision, a late Oct 1 pre-deletion replay is STILL blocked!
    r_late_pre = ledger.note(
        inst,
        MemoryEvent(
            event_id="ev-spon-late-pre",
            timestamp="2026-10-01T15:00:00Z",
            space="work",
            kind="fact",
            content="Late arriving Oct 1 archive of Vembrix sponsorship.",
            project="sprint",
            subject="sprint.sponsorship",
            harness="importer",
            epistemic="settled",
            source_type="user_direct",
        ),
    )
    assert r_late_pre["stored"] is False
    assert r_late_pre["action"] == "reject_tombstoned"

    # 10. Undotted topics must NOT create a slot cut-off blocking sibling notes
    r_topic = ledger.note(
        inst,
        MemoryEvent(
            event_id="ev-topic-1",
            timestamp="2026-10-01T10:00:00Z",
            space="work",
            kind="note",
            content="Sprint kickoff is on Monday.",
            project="sprint",
            subject="sprint-notes",
            harness="tester",
            epistemic="settled",
            source_type="user_direct",
        ),
    )
    assert r_topic["stored"] is True
    ledger.forget(inst, "ev-topic-1", space="work", timestamp="2026-10-04T12:00:00Z")
    r_topic_sib = ledger.note(
        inst,
        MemoryEvent(
            event_id="ev-topic-2",
            timestamp="2026-10-01T11:00:00Z",
            space="work",
            kind="note",
            content="Sprint retro uses Miro board.",
            project="sprint",
            subject="sprint-notes",
            harness="tester",
            epistemic="settled",
            source_type="user_direct",
        ),
    )
    assert r_topic_sib["stored"] is True


def test_bff06_markdown_edit_apply_forget_stores_slot_cutoff(tmp_path: Path):
    """Forgetting a fact via edit-apply stores slot subject_hash and blocks pre-deletion replays."""
    inst = tmp_path / "md-vault"
    store.init_instance(inst, name="md-vault", scope="work")
    ledger.remember(
        inst,
        key="deploy.region",
        value="ap-southeast-2",
        project="infra",
        space="work",
        confirmed=True,
        observed_at="2026-10-01T09:00:00Z",
    )
    exp = tmp_path / "edit.md"
    human_md.export_markdown(inst, exp, space="work")
    raw = exp.read_text(encoding="utf-8").replace('action = "keep"', 'action = "forget"', 1)
    exp.write_text(raw, encoding="utf-8")
    res = human_md.commit_edit_apply(inst, exp, actor="human")
    assert len(res["forgotten"]) == 1

    with pytest.raises(ledger.LedgerError, match="ERR_TOMBSTONED_REPLAY"):
        ledger.remember(
            inst,
            key="deploy.region",
            value="us-west-2",
            project="infra",
            space="work",
            confirmed=True,
            observed_at="2026-10-01T09:00:00Z",
        )


def test_forget_everywhere_byte_verified_proof_and_cache_invalidation(tmp_path: Path):
    """Forget follows promoted session links + matching canary turns, preserves unrelated turns, invalidates caches, and verifies 0 bytes on disk."""
    inst = tmp_path / "personal"
    store.init_instance(inst, name="personal", scope="personal", principal="Alex", record_sessions=True)

    canary = "CobaltOtter7742"
    linked_secret = "AmberFalcon9918"

    # Import 3 sessions:
    # - chat-promoted: turn #2 is linked via source_location (contains linked_secret, NOT canary)
    # - chat-mixed: turn #1 unrelated survivor, turn #2 contains canary
    # - chat-survivor: completely unrelated session that MUST survive intact
    jsonl = tmp_path / "hist.jsonl"
    jsonl.write_text(
        json.dumps({
            "session_id": "chat-promoted",
            "title": f"Discussion about {linked_secret}",
            "messages": [
                {"msg_key": "p1", "role": "user", "content": "Unrelated greeting before promoted turn.", "timestamp": "2026-09-01T10:00:00Z"},
                {"msg_key": "p2", "role": "user", "content": f"The promoted secret codename is {linked_secret}.", "timestamp": "2026-09-01T10:01:00Z"},
            ],
        }) + "\n"
        + json.dumps({
            "session_id": "chat-mixed",
            "title": f"Notes on {canary}",
            "messages": [
                {"msg_key": "m1", "role": "user", "content": "Remember to buy sourdough bread at the market.", "timestamp": "2026-09-02T10:00:00Z"},
                {"msg_key": "m2", "role": "user", "content": f"Also note the private vault tag {canary} here.", "timestamp": "2026-09-02T10:01:00Z"},
            ],
        }) + "\n"
        + json.dumps({
            "session_id": "chat-survivor",
            "title": "Hiking gear list",
            "messages": [
                {"msg_key": "s1", "role": "user", "content": "Pack waterproof jacket and trail map.", "timestamp": "2026-09-03T10:00:00Z"},
            ],
        }) + "\n",
        encoding="utf-8",
    )
    imp = import_sessions_jsonl(inst, jsonl)
    assert imp["sessions_imported"] == 3

    # Save a ledger fact with promoted link to import:chat-promoted#2 and value = canary
    ledger.remember(
        inst,
        key="vault.codename",
        value=canary,
        project="personal",
        space="personal",
        confirmed=True,
        source_kind="session",
        source_location="import:chat-promoted#2",
        source_text=f"Promoted codename {canary} from session",
    )
    assert canary in (inst / "OVERVIEW.md").read_text(encoding="utf-8")

    # Prime semantic cache with a spy hook in brill_brain.semantic._HOOK_CACHE to prove invalidation
    from brill_brain import semantic

    cleared_keys: list[str | None] = []

    class SpyClearHook:
        def clear_vault_cache(self, vault_key: str | None = None) -> None:
            cleared_keys.append(vault_key)

    spy_cfg = object()
    semantic._HOOK_CACHE[spy_cfg] = SpyClearHook()  # type: ignore[index, assignment]
    try:
        # 1. Default purge_sessions="linked" scrubs ONLY linked turn without destroying unlinked chats!
        res_linked = ledger.forget(inst, "vault.codename", space="personal", reason="privacy_erasure")
    finally:
        semantic._HOOK_CACHE.pop(spy_cfg, None)  # type: ignore[arg-type]

    proof_linked = res_linked["erasure_proof"]
    assert proof_linked["sessions_scrubbed"] == 1
    assert proof_linked["turns_scrubbed"] == 1
    assert "import:chat-promoted#2" in proof_linked["scrubbed_turn_ids"]
    assert any("import:chat-mixed" in m for m in proof_linked["unlinked_session_matches"])
    # Honest: unlinked chat-mixed still contains canary, so verified_zero_bytes MUST be False!
    assert proof_linked["verified_zero_bytes"] is False
    assert proof_linked["erasure_status"] == "failed"
    assert proof_linked["residual_hits"] > 0
    assert search_sessions(inst, linked_secret) == []
    # Unlinked chat-mixed was NOT silently destroyed under safe default (raw row preserved, hidden from search by HMAC)
    assert len(search_sessions(inst, "sourdough bread")) == 1
    assert canary.lower().encode("utf-8") in (inst / "sessions.sqlite3").read_bytes().lower()

    # Both session and ledger vault keys were cleared from semantic cache!
    resolved_root = str(inst.resolve())
    assert f"sessions:{resolved_root}" in cleared_keys
    assert str((inst / "brain.sqlite3").resolve()) in cleared_keys

    # 2. Explicit purge_sessions="matching" (e.g. CLI --everywhere) scrubs matching unlinked turns too and verifies 0 bytes!
    ledger.remember(
        inst,
        key="vault.codename",
        value=canary,
        project="personal",
        space="personal",
        confirmed=True,
        allow_tombstoned_recreate=True,
    )
    res = ledger.forget(inst, "vault.codename", space="personal", reason="privacy_erasure", purge_sessions="matching")

    proof = res["erasure_proof"]
    assert proof["verified_zero_bytes"] is True
    assert proof["erasure_status"] == "verified"
    assert proof["residual_hits"] == 0
    assert proof["residual_files"] == []
    assert proof["sessions_scrubbed"] == 1
    assert proof["turns_scrubbed"] == 1
    assert proof["caches_invalidated"] is True
    assert proof["ledger_scrub_complete"] is True
    assert proof["sessions_scrub_complete"] is True
    assert proof["overview_refreshed"] is True
    assert "brain.sqlite3" in proof["files_scanned"]
    assert "sessions.sqlite3" in proof["files_scanned"]
    assert "OVERVIEW.md" in proof["files_scanned"]
    assert len(proof["external_limitations"]) >= 3

    # Raw disk byte scan: ZERO residual bytes of canary anywhere in live vault files!
    for fname in ("brain.sqlite3", "brain.sqlite3-wal", "sessions.sqlite3", "sessions.sqlite3-wal", "OVERVIEW.md"):
        fpath = inst / fname
        if fpath.is_file():
            raw = fpath.read_bytes().lower()
            assert canary.lower().encode("utf-8") not in raw, f"canary leaked in {fname}"
            assert linked_secret.lower().encode("utf-8") not in raw, f"linked turn leaked in {fname}"

    # Unrelated turns and unrelated session survived cleanly!
    assert len(search_sessions(inst, "sourdough bread")) == 1
    assert len(search_sessions(inst, "waterproof jacket")) == 1
    assert search_sessions(inst, canary) == []
    assert search_sessions(inst, linked_secret) == []

    # Re-importing the exact same JSONL MUST NOT resurrect the scrubbed turns!
    re_imp = import_sessions_jsonl(inst, jsonl)
    assert search_sessions(inst, canary) == []
    assert search_sessions(inst, linked_secret) == []
    assert len(search_sessions(inst, "sourdough bread")) == 1

    # Direct session forget via CLI also outputs byte-verified erasure_proof
    proc = _run_cli(["forget", "import:chat-survivor", "--instance", str(inst), "--json"], cwd=tmp_path)
    assert proc.returncode == 0, proc.stderr
    cli_out = json.loads(proc.stdout)
    assert cli_out["erasure_proof"]["verified_zero_bytes"] is True
    assert cli_out["erasure_proof"]["sessions_scrubbed"] == 1
    assert cli_out["erasure_proof"]["residual_hits"] == 0
    assert b"waterproof jacket" not in (inst / "sessions.sqlite3").read_bytes().lower()


def test_forget_everywhere_reports_unverified_when_reader_blocks_compaction(tmp_path: Path):
    """If a concurrent reader blocks VACUUM/WAL truncate, erasure_proof MUST honestly report verified_zero_bytes=False."""
    inst = tmp_path / "locked"
    store.init_instance(inst, name="locked", scope="work")
    ledger.remember(inst, key="ops.canary", value="QuartzHarbor8831", space="work", confirmed=True)

    reader = sqlite3.connect(f"{(inst / 'brain.sqlite3').resolve().as_uri()}?mode=ro", uri=True)
    reader.execute("BEGIN")
    reader.execute("SELECT count(*) FROM facts").fetchone()
    try:
        res = ledger.forget(inst, "ops.canary", space="work")
        assert res["physical_scrub_complete"] is False
        assert res["erasure_proof"]["verified_zero_bytes"] is False
        assert res["erasure_proof"]["ledger_scrub_complete"] is False
    finally:
        reader.execute("ROLLBACK")
        reader.close()


def test_explicit_recall_session_fallback_silence_and_lifecycle_guards(tmp_path: Path):
    """Explicit recall falls back to dated session excerpts ONLY when safe; auto_turn stays silent; suppressed slots stay closed."""
    router = VaultRouter(tmp_path / "ws")
    pdir = router.vault_dir("personal", create=True)
    wdir = router.vault_dir("work", create=True)

    # Import personal sessions
    p_jsonl = tmp_path / "personal.jsonl"
    p_jsonl.write_text(
        json.dumps({
            "session_id": "p-kayak",
            "title": "Kayak roof rack",
            "started_at": "2026-08-10T09:00:00Z",
            "messages": [
                {"role": "user", "content": "We picked Thule Hullavator bars for the kayak roof rack.", "timestamp": "2026-08-10T09:00:00Z"},
            ],
        }) + "\n"
        + json.dumps({
            "session_id": "p-sprint",
            "title": "Sprint sponsorship chat",
            "started_at": "2026-08-11T09:00:00Z",
            "messages": [
                {"role": "user", "content": "Old chat mentioned AcmeCorp for the sprint sponsorship.", "timestamp": "2026-08-11T09:00:00Z"},
            ],
        }) + "\n"
        + json.dumps({
            "session_id": "p-expired",
            "title": "Temporary hotel wifi",
            "started_at": "2026-08-12T09:00:00Z",
            "messages": [
                {"role": "user", "content": "Hotel room code for Brisbane trip is 8842.", "timestamp": "2026-08-12T09:00:00Z"},
            ],
        }) + "\n"
        + json.dumps({
            "session_id": "p-superseded",
            "title": "Old coffee grinder",
            "started_at": "2026-08-13T09:00:00Z",
            "messages": [
                {"role": "user", "content": "Before switching, my espresso grinder was Niche Zero.", "timestamp": "2026-08-13T09:00:00Z"},
            ],
        }) + "\n"
        + json.dumps({
            "session_id": "p-disputed",
            "title": "Garage door remote",
            "started_at": "2026-08-14T09:00:00Z",
            "messages": [
                {"role": "user", "content": "Garage door frequency is 433MHz rolling code.", "timestamp": "2026-08-14T09:00:00Z"},
            ],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(pdir, p_jsonl)

    # Import work session (isolated physical vault!)
    w_jsonl = tmp_path / "work.jsonl"
    w_jsonl.write_text(
        json.dumps({
            "session_id": "w-pool",
            "title": "Billing DB pooling",
            "started_at": "2026-08-15T09:00:00Z",
            "messages": [
                {"role": "user", "content": "We deployed pgBouncer transaction pooling for billing Postgres.", "timestamp": "2026-08-15T09:00:00Z"},
            ],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(wdir, w_jsonl)

    # 1. Explicit recall with NO settled ledger truth -> falls back to dated session excerpt!
    r_exp = search.recall(pdir, "What kayak roof rack bars did we pick?", scope="personal", mode="explicit_recall")
    assert r_exp["abstained"] is False
    assert r_exp["source_tier"] == "session_excerpt"
    assert len(r_exp["items"]) == 1
    assert r_exp["items"][0]["source_tier"] == "session_excerpt"
    assert r_exp["items"][0]["date"] == "2026-08-10"
    assert "Thule Hullavator" in r_exp["injected_text"]
    assert "Nothing settled in ledger." in r_exp["injected_text"]
    assert r_exp["tokens_injected"] <= 400

    # Preview mirrors explicit_recall cleanly with zero writes
    pv = search.preview(pdir, "What kayak roof rack bars did we pick?", scope="personal", mode="explicit_recall")
    assert pv["would_load"] is True
    assert any("Thule Hullavator" in ln["text"] for ln in pv["lines"])

    # 2. auto_turn MUST stay strictly silence-first on the EXACT same query!
    r_auto = search.recall(pdir, "What kayak roof rack bars did we pick?", scope="personal", mode="auto_turn")
    assert r_auto["abstained"] is True
    assert r_auto["tokens_injected"] == 0
    assert r_auto["items"] == []

    # 3. Utility coding question on empty ledger + populated sessions MUST stay silent!
    r_util = search.recall(pdir, "Write a Python function to reverse a list", scope="personal", mode="explicit_recall")
    assert r_util["abstained"] is True
    assert r_util["tokens_injected"] == 0

    # 4. Physical vault isolation: personal query MUST NOT see work sessions (and vice versa), unbound stays closed!
    r_iso = router.recall("What pooling mode did we deploy for billing Postgres?", scope="personal", mode="explicit_recall")
    assert r_iso["abstained"] is True
    r_unb = router.recall("What kayak roof rack bars did we pick?", scope="unbound", mode="explicit_recall")
    assert r_unb["abstained"] is True
    r_work = router.recall("What pooling mode did we deploy for billing Postgres?", scope="work", mode="explicit_recall")
    assert r_work["abstained"] is False
    assert r_work["source_tier"] == "session_excerpt"
    assert "pgBouncer" in r_work["injected_text"]

    # 5. Settled ledger truth takes precedence over session excerpts
    ledger.remember(pdir, key="kayak.rack", value="Yakima JayLow", project="personal", space="personal", confirmed=True)
    r_settled = search.recall(pdir, "What is my kayak.rack?", scope="personal", mode="explicit_recall")
    assert r_settled["abstained"] is False
    assert r_settled["source_tier"] == "settled_ledger"
    assert "Yakima JayLow" in r_settled["injected_text"]
    assert "Thule Hullavator" not in r_settled["injected_text"]

    # 6. LIFECYCLE GUARD: Forgotten fact slot MUST NOT be filled from chat!
    ledger.remember(pdir, key="sprint.sponsorship", value="ZephyrHoldings", project="personal", space="personal", confirmed=True)
    ledger.forget(pdir, "sprint.sponsorship", space="personal")
    r_fgt = search.recall(pdir, "Who handles sprint sponsorship?", scope="personal", mode="explicit_recall")
    assert r_fgt["abstained"] is True
    assert "AcmeCorp" not in r_fgt["injected_text"]

    # 7. LIFECYCLE GUARD: Expired fact MUST NOT be filled from chat!
    ledger.remember(
        pdir,
        key="hotel.room_code",
        value="8842",
        project="personal",
        space="personal",
        confirmed=True,
        valid_from="2026-08-10T00:00:00Z",
        expires_at="2026-08-15T00:00:00Z",
    )
    r_expired = search.recall(
        pdir,
        "What is the hotel room code for the Brisbane trip?",
        scope="personal",
        mode="explicit_recall",
        as_of="2026-09-01T00:00:00Z",
    )
    assert r_expired["abstained"] is True
    assert "8842" not in r_expired["injected_text"]

    # 8. LIFECYCLE GUARD: Retracted / superseded record MUST NOT be filled from chat!
    rec_g = ledger.remember(
        pdir,
        "My espresso grinder is Niche Zero.",
        kind="preference",
        project="personal",
        space="personal",
        subject="coffee.grinder",
        confirmed=True,
    )
    ledger.retract(pdir, rec_g["id"], space="personal")
    r_ret = search.recall(pdir, "What is my espresso grinder?", scope="personal", mode="explicit_recall")
    assert r_ret["abstained"] is True
    assert "Niche Zero" not in r_ret["injected_text"]

    # 9. LIFECYCLE GUARD: Disputed record MUST NOT be filled from chat!
    con = store.connect_rw(pdir)
    try:
        src_id = con.execute("SELECT id FROM sources LIMIT 1").fetchone()[0]
        con.execute(
            """
            INSERT INTO records (id, kind, title, body, status, confidence, project_id, source_id,
                created_at, updated_at, updated_by, space, subject, slot, epistemic, source_type,
                applicability, harness, observed_at, conflicts_with_json, content_sha256)
            VALUES ('rec-disp-orphan', 'fact', 'Garage door frequency', 'Garage door frequency is 315MHz.',
                'disputed', 'user_confirmed', 'personal', ?, '2026-08-14T10:00:00Z', '2026-08-14T10:00:00Z',
                'human', 'personal', 'garage.frequency', 'garage.frequency', 'settled', 'user_direct',
                'project', 'human', '2026-08-14T10:00:00Z', '["rec-missing-peer"]', 'abc123')
            """,
            (src_id,),
        )
        con.commit()
    finally:
        con.close()
    r_disp = search.recall(pdir, "What is the garage door frequency?", scope="personal", mode="explicit_recall")
    assert r_disp["abstained"] is True
    assert "433MHz" not in r_disp["injected_text"]

    # 10. Unrelated forgotten/expired rows MUST NOT block valid session fallback on a different topic!
    p_extra = tmp_path / "extra.jsonl"
    p_extra.write_text(
        json.dumps({
            "session_id": "p-ceramic",
            "title": "Stoneware glaze recipe",
            "started_at": "2026-08-16T09:00:00Z",
            "messages": [
                {"role": "user", "content": "We fired the stoneware glaze at ConeSix1220C.", "timestamp": "2026-08-16T09:00:00Z"},
            ],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(pdir, p_extra)
    r_ok = search.recall(pdir, "What temperature did we fire the stoneware glaze?", scope="personal", mode="explicit_recall")
    assert r_ok["abstained"] is False
    assert r_ok["source_tier"] == "session_excerpt"
    assert "ConeSix1220C" in r_ok["injected_text"]


def test_explicit_recall_session_fallback_dense_rrf_and_shared_scope_guard(tmp_path: Path):
    """Opt-in dense embedder unlocks zero-overlap paraphrase session recall while keeping low-score noise silent."""
    inst = tmp_path / "sem"
    store.init_instance(inst, name="sem", scope="personal", record_sessions=True)
    jsonl = tmp_path / "paraphrase.jsonl"
    jsonl.write_text(
        json.dumps({
            "session_id": "s-para",
            "title": "Dental visit",
            "started_at": "2026-09-05T10:00:00Z",
            "messages": [
                {"role": "user", "content": "Booked my molar cleaning at Riverside Oral Health for Tuesday 2pm.", "timestamp": "2026-09-05T10:00:00Z"},
            ],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, jsonl)

    class MockDenseHook:
        def __init__(self, score: float) -> None:
            self._score = score

        def has_embedder(self) -> bool:
            return True

        def has_verifier(self) -> bool:
            return False

        def rank_candidates_scored(self, vault_key, write_seq, query, items, top_k, *, cache_tag=None):
            return [(cid, self._score) for cid, _ in items[:top_k]]

    # Zero-overlap paraphrase ('dentist appointment') succeeds when dense score clears floor
    r_hit = search.recall(
        inst,
        "When is my dentist appointment?",
        scope="personal",
        mode="explicit_recall",
        semantic_hook=MockDenseHook(0.62),
    )
    assert r_hit["abstained"] is False
    assert r_hit["source_tier"] == "session_excerpt"
    assert "Riverside Oral Health" in r_hit["injected_text"]

    # Low-score dense noise (< 0.35) on unrelated query stays silent!
    r_noise = search.recall(
        inst,
        "When is my dentist appointment?",
        scope="personal",
        mode="explicit_recall",
        semantic_hook=MockDenseHook(0.18),
    )
    assert r_noise["abstained"] is True

    # Shared ledger has an unscoped session archive: explicit_recall fallback MUST fail closed regardless of scope!
    shared = tmp_path / "shared"
    store.init_instance(shared, name="shared", scope="shared", record_sessions=True)
    import_sessions_jsonl(shared, jsonl)
    r_shared_scoped = search.recall(shared, "Where is my molar cleaning?", scope="work", mode="explicit_recall")
    assert r_shared_scoped["abstained"] is True
    r_shared_unscoped = search.recall(shared, "Where is my molar cleaning?", mode="explicit_recall")
    assert r_shared_unscoped["abstained"] is True
