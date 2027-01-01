"""Pass 2 Hardening regression tests covering every P0/P1/P2 finding from Opus 5.6 and Chad audits."""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

import pytest

from brill_brain import cli, gate, human_md, ledger, search, semantic, store, truth
from brill_brain.sessions.store import (
    get_session,
    import_sessions_jsonl,
    search_sessions,
)
from brill_brain.vaults import VaultRouter


def _write_jsonl(path: Path, rows: list[dict]) -> Path:
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return path


def test_opus_p0_configured_semantic_hook_ranks_and_invalidates_cache(tmp_path: Path):
    """ConfiguredSemanticHook delegates scored dense ranking, never fabricates 1.0 for rank-only, and clears cache."""
    cleared: list[str] = []

    class ScoredEmbedder:
        def rank_scored(self, vault_key, write_seq, query, candidates, top_k=5, *, cache_tag=None):
            return [(cid, 0.91 if "target" in text else 0.25) for cid, text in candidates][:top_k]

        def rank(self, vault_key, write_seq, query, candidates, top_k=5):
            return [cid for cid, _ in self.rank_scored(vault_key, write_seq, query, candidates, top_k=top_k)]

        def clear_vault_cache(self, vault_key=None):
            cleared.append(str(vault_key))

    class RankOnlyEmbedder:
        def rank(self, vault_key, write_seq, query, candidates, top_k=5):
            return [cid for cid, _ in candidates[:top_k]]

    hook_scored = semantic.ConfiguredSemanticHook(embedder=ScoredEmbedder())
    scored_res = hook_scored.rank_candidates_scored(
        "vk1",
        1,
        "find target",
        [("c1", "unrelated"), ("c2", "the target note")],
        top_k=2,
    )
    assert scored_res == [("c1", 0.25), ("c2", 0.91)]
    hook_scored.clear_vault_cache("vk1")
    assert cleared == ["vk1"]

    hook_rank_only = semantic.ConfiguredSemanticHook(embedder=RankOnlyEmbedder())
    ro_res = hook_rank_only.rank_candidates_scored("vk2", 1, "q", [("a", "one"), ("b", "two")], top_k=2)
    assert ro_res == [("a", None), ("b", None)]

    # End-to-end session hybrid search invokes ConfiguredSemanticHook properly
    inst = tmp_path / "vault"
    store.init_instance(inst, name="vault", scope="personal", record_sessions=True)
    _write_jsonl(
        tmp_path / "s.jsonl",
        [
            {"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "plain chat"}]},
            {"session_id": "s2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"role": "user", "content": "hidden target gem"}]},
        ],
    )
    import_sessions_jsonl(inst, tmp_path / "s.jsonl")
    hits = search_sessions(inst, "something semantic", semantic_hook=hook_scored, limit=2)
    assert len(hits) >= 1
    assert any(h["id"].startswith("import:s2") for h in hits)


def test_p0_shared_vault_isolation_preserves_personal_chat_on_work_forget(tmp_path: Path):
    """Forgetting a work fact in a shared vault never hides or removes unscoped personal chat on search or reimport."""
    inst = tmp_path / "shared"
    store.init_instance(inst, name="shared", scope="shared", record_sessions=True)
    jsonl = _write_jsonl(
        tmp_path / "chat.jsonl",
        [
            {
                "session_id": "trip",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [{"msg_key": "m1", "role": "user", "content": "Planning a family holiday to New York next spring."}],
            }
        ],
    )
    import_sessions_jsonl(inst, jsonl)

    ledger.remember(inst, key="office.hub", value="New York", space="work", project="work", confirmed=True)
    fgt = ledger.forget(inst, "office.hub", space="work", purge_sessions="matching")
    assert fgt["erasure_proof"]["sessions_scrubbed"] == 0
    assert len(search_sessions(inst, "New York")) == 1
    assert get_session(inst, "import:trip")["found"] is True

    # Changed reimport MUST preserve the personal New York message!
    _write_jsonl(
        jsonl,
        [
            {
                "session_id": "trip",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"msg_key": "m1", "role": "user", "content": "Planning a family holiday to New York next spring."},
                    {"msg_key": "m2", "role": "user", "content": "Also booking Broadway tickets."},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst, jsonl)
    got = get_session(inst, "import:trip")
    assert got["found"] is True
    assert len(got["item"]["messages"]) == 2
    assert len(search_sessions(inst, "New York")) == 1


def test_p0_concurrent_and_crashed_matching_forget_scope_and_recovery(tmp_path: Path):
    """Paused/crashed matching forget never escalates a default linked forget and never falsely clears its queue."""
    inst = tmp_path / "vault"
    store.init_instance(inst, name="vault", scope="personal", record_sessions=True)
    jsonl = _write_jsonl(
        tmp_path / "c.jsonl",
        [
            {
                "session_id": "s-linked",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"msg_key": "k1", "role": "user", "content": "Keep hello"},
                    {"msg_key": "k2", "role": "user", "content": "Secret mascot is Dingo"},
                ],
            },
            {
                "session_id": "s-unlinked-dingo",
                "started_at": "2026-09-02T10:00:00Z",
                "messages": [{"msg_key": "u1", "role": "user", "content": "Saw a wild Dingo on K'gari"}],
            },
            {
                "session_id": "s-python",
                "started_at": "2026-09-03T10:00:00Z",
                "messages": [{"msg_key": "p1", "role": "user", "content": "Debugging Python packaging today"}],
            },
        ],
    )
    import_sessions_jsonl(inst, jsonl)

    ledger.remember(
        inst,
        key="mascot.name",
        value="Dingo",
        space="personal",
        confirmed=True,
        source_location="import:s-linked#2",
    )
    ledger.remember(inst, key="fav.lang", value="Python", space="personal", confirmed=True)

    # Hold exclusive lock on sessions.sqlite3 while running matching forget of Dingo
    lock_con = sqlite3.connect(str(inst / "sessions.sqlite3"), timeout=0.1)
    try:
        lock_con.execute("BEGIN EXCLUSIVE")
        f_dingo = ledger.forget(inst, "mascot.name", space="personal", purge_sessions="matching")
        assert f_dingo["erasure_proof"]["verified_zero_bytes"] is False
        assert f_dingo["erasure_proof"]["erasure_status"] == "failed"
        assert f_dingo["erasure_proof"]["pending_session_scrubs"] >= 1
    finally:
        lock_con.rollback()
        lock_con.close()

    # Now run a default (linked) forget of Python -> MUST NOT escalate to matching and delete s-python!
    # AND MUST NOT clear the lost Dingo matching scrub or falsely report verified!
    f_py = ledger.forget(inst, "fav.lang", space="personal", purge_sessions="linked")
    assert f_py["erasure_proof"]["verified_zero_bytes"] is False
    assert f_py["erasure_proof"]["erasure_status"] == "failed"
    assert f_py["erasure_proof"]["pending_session_scrubs"] >= 1

    # Unrelated Python chat MUST still be intact in SQLite!
    scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
    try:
        py_rows = scon.execute("SELECT content FROM messages WHERE session_fk = 'import:s-python'").fetchall()
        dingo_unlinked = scon.execute("SELECT content FROM messages WHERE session_fk = 'import:s-unlinked-dingo'").fetchall()
    finally:
        scon.close()
    assert len(py_rows) == 1
    assert "Python" in py_rows[0][0]
    assert len(dingo_unlinked) == 1

    # Explicit full wipe clears ALL pending scrubs (including lost matching) and verifies cleanly!
    wipe = ledger.forget_scoped(inst, space="personal", forget_all_in_space=True, purge_sessions="all")
    assert wipe["erasure_proof"]["pending_session_scrubs"] == 0
    assert wipe["erasure_proof"]["verified_zero_bytes"] is True
    assert wipe["erasure_proof"]["erasure_status"] == "verified"
    assert search_sessions(inst, "Dingo") == []
    assert search_sessions(inst, "Python") == []


def test_p0_backup_restore_without_sessions_db_blocks_partial_turn_resurrection(tmp_path: Path):
    """Forgetting a promoted turn mirrors its #key tombstone inside brain.sqlite3 so restore + reimport never resurrects it."""
    inst = tmp_path / "vault"
    store.init_instance(inst, name="vault", scope="personal", record_sessions=True)
    jsonl = _write_jsonl(
        tmp_path / "mix.jsonl",
        [
            {
                "session_id": "mix1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"msg_key": "k-keep", "role": "user", "content": "Regular lunch catchup with Sam"},
                    {"msg_key": "k-secret", "role": "user", "content": "Private code word is Indigo"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst, jsonl)
    ledger.remember(
        inst,
        key="secret.word",
        value="Indigo",
        space="personal",
        confirmed=True,
        source_location="import:mix1#2",
    )

    # Simulate backup restored WITHOUT sessions.sqlite3 before forget (or crash before archive mirror)
    for suf in ("", "-wal", "-shm"):
        p = inst / f"sessions.sqlite3{suf}"
        if p.exists():
            p.unlink()

    fgt = ledger.forget(inst, "secret.word", space="personal")
    assert fgt["erasure_proof"]["verified_zero_bytes"] is True

    # Now reimport the original transcript -> Indigo turn MUST stay excluded, lunch turn MUST survive!
    import_sessions_jsonl(inst, jsonl)
    assert search_sessions(inst, "Indigo") == []
    assert len(search_sessions(inst, "lunch catchup")) == 1
    rec = search.recall(inst, "What is the private code word?", mode="explicit_recall")
    assert rec["abstained"] is True


def test_p0_session_cascade_redacts_historical_promotions_and_3step_chain(tmp_path: Path):
    """Forgetting a session erases historical promoted fact/record values (including 3-step A->session->B) while keeping current value."""
    inst = tmp_path / "vault"
    store.init_instance(inst, name="vault", scope="personal", record_sessions=True)
    jsonl = _write_jsonl(
        tmp_path / "h.jsonl",
        [
            {"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "Color is IndigoPulse77"}]},
            {"session_id": "s2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"role": "user", "content": "Middle shade is VermilionEcho88"}]},
        ],
    )
    import_sessions_jsonl(inst, jsonl)

    # 2-step: promoted IndigoPulse77 -> corrected to Ochre
    ledger.remember(
        inst,
        key="paint.primary",
        value="IndigoPulse77",
        space="personal",
        confirmed=True,
        source_location="import:s1#1",
    )
    ledger.correct(inst, "paint.primary", "Ochre", space="personal", reason="switched")

    # 3-step: Red -> VermilionEcho88 (from s2) -> Amber
    ledger.remember(inst, key="paint.accent", value="Red", space="personal", confirmed=True)
    ledger.remember(
        inst,
        key="paint.accent",
        value="VermilionEcho88",
        space="personal",
        confirmed=True,
        source_location="import:s2#1",
    )
    ledger.correct(inst, "paint.accent", "Amber", space="personal", reason="final")

    f1 = ledger.forget(inst, "import:s1")
    assert f1["erasure_proof"]["verified_zero_bytes"] is True
    fg1 = search.fact_get(inst, "paint.primary", detail=True)
    assert fg1["facts"][0]["value"] == "Ochre"
    assert "IndigoPulse77" not in json.dumps(fg1)
    assert b"IndigoPulse77" not in (inst / "brain.sqlite3").read_bytes()

    f2 = ledger.forget(inst, "import:s2")
    assert f2["erasure_proof"]["verified_zero_bytes"] is True
    fg2 = search.fact_get(inst, "paint.accent", detail=True)
    assert fg2["facts"][0]["value"] == "Amber"
    assert "VermilionEcho88" not in json.dumps(fg2)
    assert b"VermilionEcho88" not in (inst / "brain.sqlite3").read_bytes()


def test_p0_turn33_duplicate_verification_and_trivial_full_wipe(tmp_path: Path):
    """Turn 33+ duplicates are detected (and purged under matching), and full wipe of only 'yes' returns not_checked."""
    inst = tmp_path / "t33"
    store.init_instance(inst, name="t33", scope="personal", record_sessions=True)
    msgs = [{"msg_key": f"m{i}", "role": "user", "content": f"Filler message number {i}"} for i in range(1, 38)]
    msgs[34] = {"msg_key": "m35", "role": "user", "content": "Deep turn canary ZirconTurn35"}
    _write_jsonl(
        tmp_path / "long.jsonl",
        [
            {"session_id": "long1", "started_at": "2026-09-01T10:00:00Z", "messages": msgs},
            {"session_id": "dup1", "started_at": "2026-09-02T10:00:00Z", "messages": [{"msg_key": "d1", "role": "user", "content": "Deep turn canary ZirconTurn35"}]},
        ],
    )
    import_sessions_jsonl(inst, tmp_path / "long.jsonl")

    # Linked forget of long1 MUST honestly detect duplicate turn 35 in dup1!
    f_linked = ledger.forget(inst, "import:long1", purge_sessions="linked")
    assert f_linked["erasure_proof"]["verified_zero_bytes"] is False
    assert f_linked["erasure_proof"]["erasure_status"] == "failed"

    # Matching forget of a fresh pair MUST scrub duplicate turn 35 in dup2 too!
    inst2 = tmp_path / "t33m"
    store.init_instance(inst2, name="t33m", scope="personal", record_sessions=True)
    import_sessions_jsonl(inst2, tmp_path / "long.jsonl")
    f_match = ledger.forget(inst2, "import:long1", purge_sessions="matching")
    assert f_match["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst2, "ZirconTurn35") == []

    # Full wipe containing ONLY a 'yes' session MUST report canaries_checked == 0 and not_checked
    inst3a = tmp_path / "only_yes_sess"
    store.init_instance(inst3a, name="only_yes_sess", scope="personal", record_sessions=True)
    _write_jsonl(
        tmp_path / "yes.jsonl",
        [{"session_id": "y1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "yes"}]}],
    )
    import_sessions_jsonl(inst3a, tmp_path / "yes.jsonl")
    wipe_yes_sess = ledger.forget_scoped(inst3a, space="personal", forget_all_in_space=True, purge_sessions="all")
    assert wipe_yes_sess["erasure_proof"]["canaries_checked"] == 0
    assert wipe_yes_sess["erasure_proof"]["verified_zero_bytes"] is False
    assert wipe_yes_sess["erasure_proof"]["erasure_status"] == "not_checked"

    # Full wipe containing trivial fact 'yes' + 'yes' session MUST ALSO report not_checked
    inst3 = tmp_path / "only_yes"
    store.init_instance(inst3, name="only_yes", scope="personal", record_sessions=True)
    import_sessions_jsonl(inst3, tmp_path / "yes.jsonl")
    ledger.remember(inst3, key="flag.agreed", value="yes", space="personal", confirmed=True)
    wipe_yes = ledger.forget_scoped(inst3, space="personal", forget_all_in_space=True, purge_sessions="all")
    assert wipe_yes["erasure_proof"]["verified_zero_bytes"] is False
    assert wipe_yes["erasure_proof"]["erasure_status"] == "not_checked"


def test_p0_cli_all_in_space_honours_explicit_purge_sessions_linked(tmp_path: Path, capsys):
    """CLI forget --all-in-space --purge-sessions linked never escalates to wiping unrelated sessions."""
    inst = tmp_path / "cli_v"
    store.init_instance(inst, name="cli_v", scope="personal", record_sessions=True)
    _write_jsonl(
        tmp_path / "s.jsonl",
        [{"session_id": "keep1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"role": "user", "content": "Unrelated orchid notes"}]}],
    )
    import_sessions_jsonl(inst, tmp_path / "s.jsonl")
    ledger.remember(inst, key="temp.item", value="DisposablyX1", space="personal", confirmed=True)

    rc = cli.main(["forget", "--instance", str(inst), "--space", "personal", "--all-in-space", "--purge-sessions", "linked"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["erasure_proof"]["sessions_scrubbed"] == 0
    assert len(search_sessions(inst, "orchid notes")) == 1

    # Even with an unmatched --topic + --purge-sessions linked, unrelated sessions stay untouched
    rc2 = cli.main(["forget", "--instance", str(inst), "--space", "personal", "--topic", "nonexistent", "--purge-sessions", "linked"])
    assert rc2 == 0
    assert len(search_sessions(inst, "orchid notes")) == 1


def test_p0_init_instance_rejects_symlinked_database(tmp_path: Path):
    """init_instance refuses to follow a pre-existing symlinked brain.sqlite3 or config file."""
    target_file = tmp_path / "outside.sqlite3"
    target_file.write_bytes(b"")
    vault_dir = tmp_path / "bad_vault"
    vault_dir.mkdir()
    (vault_dir / "brain.sqlite3").symlink_to(target_file)

    with pytest.raises(store.StoreError, match="symlink"):
        store.init_instance(vault_dir, name="bad_vault", scope="personal")
    assert target_file.stat().st_size == 0


def test_p1_locked_vault_router_retry_markdown_cutoffs_keyed_turn_tombstone_and_keys(tmp_path: Path):
    """VaultRouter retry drains pending queue; Markdown blocks same-batch forget+move & inbox valid_from bypass; partial tombstones are keyed; ID-less & '#' keys stay distinct."""
    router = VaultRouter(tmp_path / "ws")
    inst = router.vault_dir("personal", create=True)
    _write_jsonl(
        tmp_path / "r.jsonl",
        [
            {
                "session_id": "pin1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"msg_key": "k-stay", "role": "user", "content": "Keep conversation"},
                    {"msg_key": "k-pin", "role": "user", "content": "4921"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst, tmp_path / "r.jsonl")
    ledger.remember(inst, key="door.pin", value="4921", space="personal", confirmed=True, source_location="import:pin1#2")

    # Lock sessions.sqlite3 during VaultRouter.forget -> pending recorded, physical_scrub_complete=False
    lock_con = sqlite3.connect(str(inst / "sessions.sqlite3"), timeout=0.1)
    try:
        lock_con.execute("BEGIN EXCLUSIVE")
        r1 = router.forget(scope="personal", target_id="door.pin")
        assert r1["physical_scrub_complete"] is False
        assert r1["erasure_proof"]["pending_session_scrubs"] >= 1
        # Retry while STILL locked MUST NOT lie physical_scrub_complete=True!
        r_still = router.forget(scope="personal", target_id="door.pin")
        assert r_still["physical_scrub_complete"] is False
    finally:
        lock_con.rollback()
        lock_con.close()

    # Release lock & retry VaultRouter.forget -> drains pending scrub and stores keyed HMAC in forgotten_messages!
    r2 = router.forget(scope="personal", target_id="door.pin")
    assert r2["physical_scrub_complete"] is True
    assert r2["erasure_proof"]["pending_session_scrubs"] == 0
    assert r2["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst, "4921") == []

    scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
    try:
        row_fm = scon.execute("SELECT content_sha256 FROM forgotten_messages WHERE msg_key = 'k-pin'").fetchone()
    finally:
        scon.close()
    assert row_fm is not None
    assert row_fm[0] != truth.normalize_content_hash("4921")
    lcon_ro = store.connect_ro(inst)
    try:
        v_hmac = store.read_vault_hmac_key(lcon_ro)
    finally:
        lcon_ro.close()
    assert v_hmac is not None
    assert row_fm[0] == truth.compute_content_hmac(v_hmac, "4921")

    # Markdown same-batch forget + move into deleted slot MUST fail
    r_lead = ledger.remember(
        inst,
        "Alice leads billing",
        kind="note",
        subject="billing.lead",
        space="personal",
        confirmed=True,
        observed_at="2026-09-10T10:00:00Z",
    )
    r_old = ledger.remember(
        inst,
        "Bob previously handled invoices",
        kind="note",
        subject="billing.old_note",
        space="personal",
        confirmed=True,
        observed_at="2026-09-01T10:00:00Z",
    )
    exp = tmp_path / "md1.md"
    human_md.export_markdown(inst, exp, space="personal")
    txt = exp.read_text(encoding="utf-8")
    # Mark r_lead as forget and move r_old into subject = "billing.lead"
    parts = txt.split(f'id = "{r_lead["id"]}"', 1)
    assert len(parts) == 2
    parts[1] = parts[1].replace('action = "keep"', 'action = "forget"', 1)
    txt2 = f'id = "{r_lead["id"]}"'.join(parts).replace('subject = "billing.old_note"', 'subject = "billing.lead"', 1)
    exp.write_text(txt2, encoding="utf-8")
    with pytest.raises(human_md.EditConflictError, match="ERR_TOMBSTONED_REPLAY"):
        human_md.plan_edit_apply(inst, exp)

    # Clearing valid_from on a pre-forget inbox proposal MUST still be blocked by slot cutoff
    ledger.forget(inst, r_lead["id"], space="personal", timestamp="2026-09-15T10:00:00Z")
    con = store.connect_rw(inst)
    try:
        con.execute(
            "UPDATE records SET subject = 'billing.lead', slot = 'billing.lead', status = 'inbox', epistemic = 'tentative', valid_from = '2026-09-01T10:00:00Z', observed_at = '2026-09-01T10:00:00Z' WHERE id = ?",
            (r_old["id"],),
        )
        con.commit()
    finally:
        con.close()
    exp2 = tmp_path / "md2.md"
    human_md.export_markdown(inst, exp2, space="personal", include_inbox=True)
    txt_in = exp2.read_text(encoding="utf-8")
    txt_in = txt_in.replace('status = "inbox"', 'status = "active"', 1)
    txt_in = txt_in.replace('epistemic = "tentative"', 'epistemic = "settled"', 1)
    txt_in = txt_in.replace('valid_from = "2026-09-01T10:00:00Z"', 'valid_from = ""', 1)
    exp2.write_text(txt_in, encoding="utf-8")
    with pytest.raises(human_md.EditConflictError, match="ERR_TOMBSTONED_REPLAY"):
        human_md.plan_edit_apply(inst, exp2)

    # Markdown forget of trivial 'yes' returns not_checked
    ledger.remember(inst, key="trivial.flag", value="yes", space="personal", confirmed=True)
    exp3 = tmp_path / "md3.md"
    human_md.export_markdown(inst, exp3, space="personal")
    t3 = exp3.read_text(encoding="utf-8")
    p3 = t3.split('key = "trivial.flag"', 1)
    assert len(p3) == 2
    p3[1] = p3[1].replace('action = "keep"', 'action = "forget"', 1)
    exp3.write_text('key = "trivial.flag"'.join(p3), encoding="utf-8")
    md_yes = human_md.commit_edit_apply(inst, exp3, actor="human")
    assert md_yes["erasure_proof"]["erasure_status"] == "not_checked"
    assert md_yes["erasure_proof"]["verified_zero_bytes"] is False

    # Duplicate ID-less 'yes' turns get distinct keys & '#' in msg_key survives reorder
    inst_k = tmp_path / "keys_v"
    store.init_instance(inst_k, name="keys_v", scope="personal", record_sessions=True)
    j_keys = _write_jsonl(
        tmp_path / "keys.jsonl",
        [
            {
                "session_id": "dup_yes",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"role": "user", "content": "yes"},
                    {"role": "user", "content": "yes"},
                    {"role": "user", "content": "keep note"},
                ],
            },
            {
                "session_id": "hash_id",
                "started_at": "2026-09-02T10:00:00Z",
                "messages": [
                    {"id": "msg#alpha", "role": "user", "content": "First HashAlpha11"},
                    {"id": "msg#beta", "role": "user", "content": "Second HashBeta22"},
                ],
            },
        ],
    )
    import_sessions_jsonl(inst_k, j_keys)
    ledger.remember(inst_k, key="ans.first", value="yes", space="personal", confirmed=True, source_location="import:dup_yes#1")
    ledger.forget(inst_k, "ans.first", space="personal")
    g_dup = get_session(inst_k, "import:dup_yes")
    assert len(g_dup["item"]["messages"]) == 2  # second 'yes' + 'keep note' survived!

    ledger.remember(inst_k, key="h.a", value="HashAlpha11", space="personal", confirmed=True, source_location="import:hash_id#1")
    ledger.remember(inst_k, key="h.b", value="HashBeta22", space="personal", confirmed=True, source_location="import:hash_id#2")
    ledger.forget(inst_k, "h.a", space="personal")
    # Append third turn and reimport (causes seq shift on remaining messages)
    _write_jsonl(
        j_keys,
        [
            {
                "session_id": "hash_id",
                "started_at": "2026-09-02T10:00:00Z",
                "messages": [
                    {"id": "msg#alpha", "role": "user", "content": "First HashAlpha11"},
                    {"id": "msg#beta", "role": "user", "content": "Second HashBeta22"},
                    {"id": "msg#gamma", "role": "user", "content": "Third HashGamma33"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst_k, j_keys)
    f_b = ledger.forget(inst_k, "h.b", space="personal")
    assert f_b["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst_k, "HashBeta22") == []
    assert len(search_sessions(inst_k, "HashGamma33")) == 1


def test_p1_fallback_3segment_slot_title_scrub_unicode_settle_inbox_and_idf_race(tmp_path: Path, monkeypatch):
    """3-segment slot fallback blocked, erased titles scrubbed, non-Latin tombstones work, settle_inbox blocks fact tombstones, IDF race closed."""
    inst = tmp_path / "fb"
    store.init_instance(inst, name="fb", scope="personal", record_sessions=True)
    j = _write_jsonl(
        tmp_path / "fb.jsonl",
        [
            {
                "session_id": "sp1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [{"role": "user", "content": "Jordan is the sprint sponsorship manager."}],
            },
            {
                "session_id": "tit1",
                "started_at": "2026-09-02T10:00:00Z",
                "title": "Secret ObsidianVault99 kickoff",
                "messages": [
                    {"msg_key": "t1", "role": "user", "content": "Secret ObsidianVault99 kickoff"},
                    {"msg_key": "t2", "role": "user", "content": "Buy oat milk and sourdough bread for brunch"},
                ],
            },
        ],
    )
    import_sessions_jsonl(inst, j)

    # 3-segment dotted slot suppressed on natural language recall
    r3 = ledger.remember(
        inst,
        "Jordan manages sprint sponsorship",
        kind="note",
        subject="sprint",
        slot="sprint.sponsorship.manager",
        space="personal",
        confirmed=True,
    )
    ledger.forget(inst, r3["id"], space="personal")
    rec3 = search.recall(inst, "Who is the sprint sponsorship manager?", mode="explicit_recall")
    assert rec3["abstained"] is True

    # Erased value in session title MUST be scrubbed from fallback item titles
    ledger.remember(
        inst,
        key="proj.code",
        value="ObsidianVault99",
        space="personal",
        confirmed=True,
        source_location="import:tit1#1",
    )
    ledger.forget(inst, "proj.code", space="personal")
    rec_brunch = search.recall(inst, "What should I buy for brunch?", mode="explicit_recall")
    assert rec_brunch["abstained"] is False
    assert "ObsidianVault99" not in json.dumps(rec_brunch)

    # Non-Latin Unicode phrase tombstones block re-import and recall under matching forget
    ledger.remember(inst, key="trip.jp", value="東京タワー訪問記", space="personal", confirmed=True)
    ledger.forget(inst, "trip.jp", space="personal", purge_sessions="matching")
    j_uni = _write_jsonl(
        tmp_path / "uni.jsonl",
        [{"session_id": "jp1", "started_at": "2026-09-05T10:00:00Z", "messages": [{"role": "user", "content": "昨日の東京タワー訪問記について"}]}],
    )
    import_sessions_jsonl(inst, j_uni)
    assert search_sessions(inst, "東京タワー訪問記") == []

    # settle_inbox blocks an existing inbox proposal whose content was tombstoned as a fact
    ledger.remember(inst, key="secret.tag", value="TitaniumWolf88", space="personal", confirmed=True)
    inb = ledger.remember(inst, "TitaniumWolf88", kind="note", space="personal", epistemic="tentative", confirmed=False)
    assert inb["status"] == "applied"
    ledger.forget(inst, "secret.tag", space="personal")
    with pytest.raises(ledger.LedgerError, match="reject_tombstoned"):
        ledger.settle_inbox(inst, inb["id"])

    # Paused _build_vault_stats -> forget -> resume MUST NOT repopulate stale _IDF_CACHE
    ledger.remember(inst, "EmeraldQuail55 lives near the river", kind="note", space="personal", confirmed=True)
    gate.clear_idf_cache()
    entered = threading.Event()
    proceed = threading.Event()
    orig_build = gate._build_vault_stats

    def slow_build(*args, **kwargs):
        res = orig_build(*args, **kwargs)
        entered.set()
        proceed.wait(timeout=5.0)
        return res

    monkeypatch.setattr(gate, "_build_vault_stats", slow_build)
    t_err: list[BaseException] = []

    def reader():
        try:
            search.recall(inst, "Where does EmeraldQuail55 live?", mode="explicit_recall")
        except BaseException as exc:
            t_err.append(exc)

    th = threading.Thread(target=reader)
    th.start()
    assert entered.wait(timeout=5.0)
    ledger.forget_scoped(inst, space="personal", topic="EmeraldQuail55")
    proceed.set()
    th.join(timeout=5.0)
    assert not t_err
    # Stale pre-forget stats must NOT have been cached
    assert not any("emeraldquail55" in st.idf for st in gate._IDF_CACHE.values())


def test_p2_microsecond_timestamp_and_250_session_limit_prefix_invariance(tmp_path: Path):
    """Microsecond epoch timestamps normalize to 2024 (not 1970) and 250-session dense search keeps rank #1 invariant for limit=10 vs 11."""
    inst = tmp_path / "p2"
    store.init_instance(inst, name="p2", scope="personal", record_sessions=True)
    _write_jsonl(
        tmp_path / "us.jsonl",
        [
            {
                "session_id": "us1",
                "started_at": 1704240000000000,
                "messages": [{"role": "user", "content": "Microsecond timestamp verification CobaltPine", "timestamp": 1704240000000000}],
            }
        ],
    )
    import_sessions_jsonl(inst, tmp_path / "us.jsonl")
    hits_now = search_sessions(inst, "CobaltPine")
    assert len(hits_now) == 1
    assert hits_now[0]["date"].startswith("2024-01-03")
    rec_2020 = search.recall(inst, "CobaltPine", as_of="2020-01-01T00:00:00Z", mode="explicit_recall")
    assert rec_2020["abstained"] is True

    # 250-session dense search prefix invariance across limit=10 vs limit=11
    inst2 = tmp_path / "p2_250"
    store.init_instance(inst2, name="p2_250", scope="personal", record_sessions=True)
    rows = [
        {
            "session_id": f"sess_{i:03d}",
            "started_at": f"2026-09-{(i % 28) + 1:02d}T10:00:00Z",
            "messages": [{"role": "user", "content": f"Project update alpha topic item {i}"}],
        }
        for i in range(250)
    ]
    _write_jsonl(tmp_path / "s250.jsonl", rows)
    import_sessions_jsonl(inst2, tmp_path / "s250.jsonl")

    class FixedDenseHook:
        def has_embedder(self):
            return True

        def has_verifier(self):
            return False

        def rank_candidates_scored(self, vault_key, write_seq, query, candidates, top_k=5, *, cache_tag=None):
            # Deterministic reverse-index score independent of top_k
            scored = []
            for cid, text in candidates:
                num = int(text.rsplit(" ", 1)[-1])
                scored.append((cid, 0.5 + (num / 1000.0)))
            scored.sort(key=lambda x: x[1], reverse=True)
            return scored[:top_k]

    hook = FixedDenseHook()
    r10 = [h["id"] for h in search_sessions(inst2, "alpha topic", limit=10, semantic_hook=hook)]
    r11 = [h["id"] for h in search_sessions(inst2, "alpha topic", limit=11, semantic_hook=hook)]
    assert len(r10) == 10
    assert len(r11) == 11
    assert r11[:10] == r10
