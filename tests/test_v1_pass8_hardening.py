"""Pass 8 hardening regression tests covering all 16 findings (11 P0, 4 P1, 1 P2) from Chad's Pass 8 audit."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from brill_brain import human_md, ledger, search, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import (
    import_sessions_jsonl,
    search_sessions,
    sync_sessions,
)


def _write_jsonl(path: Path, rows: list[dict]) -> Path:
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return path


def _grok_roots(base: Path) -> SessionRoots:
    absent = base / "absent"
    return SessionRoots(
        claude_root=absent,
        codex_root=absent,
        grok_root=base / "grok",
        hermes_db=absent / "x.db",
        antigravity_root=absent,
    )


def _agy_roots(base: Path) -> SessionRoots:
    absent = base / "absent"
    return SessionRoots(
        claude_root=absent,
        codex_root=absent,
        grok_root=absent,
        hermes_db=absent / "x.db",
        antigravity_root=base / "agy",
    )


def test_p0_1_legacy_bare_seq_link_never_deletes_shifted_unrelated_turn(tmp_path: Path):
    """Pre-v1 bare grok:g1#2 link after Opener removal preserves Dentist and reports unverified honestly."""
    inst = tmp_path / "legacy_seq"
    store.init_instance(inst, name="legacy_seq", scope="personal", record_sessions=True)
    base = tmp_path / "gr"
    gdir = base / "grok" / "g1"
    gdir.mkdir(parents=True)
    gf = gdir / "chat_history.jsonl"
    rows = [
        {"type": "user", "content": "Opener greeting"},
        {"type": "user", "content": "Project name MeadowCreek"},
        {"type": "user", "content": "Dentist appointment Friday"},
    ]
    gf.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    sync_sessions(inst, roots=_grok_roots(base), force=True)

    # Simulate a pre-v1 (50e7ef3) promoted source with raw bare 'grok:g1#2' location (no #key: or |hmac:).
    ledger.remember(inst, key="proj.code", value="Development codename", space="personal", confirmed=True, source_location="grok:g1#2")
    con = store.connect_rw(inst)
    try:
        con.execute("UPDATE sources SET location = 'grok:g1#2' WHERE location LIKE 'grok:g1#%'")
        con.commit()
    finally:
        con.close()

    # Remove Opener so Dentist shifts into seq #2, then sync and forget.
    gf.write_text("\n".join(json.dumps(r) for r in rows[1:]) + "\n", encoding="utf-8")
    sync_sessions(inst, roots=_grok_roots(base), force=True)
    fgt = ledger.forget(inst, "proj.code", space="personal")

    assert len(search_sessions(inst, "Dentist")) == 1, "Shifted Dentist turn must NOT be deleted"
    assert fgt["erasure_proof"]["verified_zero_bytes"] is False
    assert fgt["erasure_proof"]["erasure_status"] == "not_checked"


def test_p0_2_pending_queue_preserves_ref_hmac_on_locked_batch_forget(tmp_path: Path):
    """Renaming a paraphrased turn ID before a locked two-fact topic forget still scrubs MeadowCreek on retry."""
    inst = tmp_path / "pend_hmac"
    store.init_instance(inst, name="pend_hmac", scope="personal", record_sessions=True)
    jl1 = _write_jsonl(
        tmp_path / "s1.jsonl",
        [
            {"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "old-id", "role": "user", "content": "Project name MeadowCreek"}]},
            {"session_id": "s2", "started_at": "2026-09-01T11:00:00Z", "messages": [{"id": "m2", "role": "user", "content": "Second fact LavenderHills"}]},
        ],
    )
    import_sessions_jsonl(inst, jl1)
    ledger.remember(inst, key="alpha.one", value="Development codename", space="personal", confirmed=True, source_location="import:s1#1")
    ledger.remember(inst, key="alpha.two", value="LavenderHills", space="personal", confirmed=True, source_location="import:s2#1")

    # Rename s1 turn ID before forget
    jl2 = _write_jsonl(
        tmp_path / "s1_renamed.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "new-id", "role": "user", "content": "Project name MeadowCreek"}]}],
    )
    import_sessions_jsonl(inst, jl2)

    # Lock sessions.sqlite3 during two-fact topic forget
    scon_lock = sqlite3.connect(str(inst / "sessions.sqlite3"))
    scon_lock.execute("BEGIN EXCLUSIVE")
    try:
        f1 = ledger.forget_scoped(inst, topic="alpha", space="personal", purge_sessions="linked")
        assert f1["erasure_proof"]["verified_zero_bytes"] is False
    finally:
        scon_lock.rollback()
        scon_lock.close()

    # Retry after unlock
    f2 = ledger.forget_scoped(inst, topic="alpha", space="personal", purge_sessions="linked")
    assert f2["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst, "MeadowCreek") == []
    assert search_sessions(inst, "LavenderHills") == []
    assert b"meadowcreek" not in (inst / "sessions.sqlite3").read_bytes().lower()


def test_p0_3_locked_retry_hmac_scan_covers_router_toml_and_deadletter(tmp_path: Path):
    """BlueOrchidVault lingering in ROUTER.md, brain.toml, or .deadletter.jsonl fails locked paraphrased retry verification."""
    for fname in ("ROUTER.md", "brain.toml", ".deadletter.jsonl"):
        inst = tmp_path / f"scan_{fname.replace('.', '_')}"
        store.init_instance(inst, name="scan_vault", scope="personal", record_sessions=True)
        jl = _write_jsonl(
            tmp_path / f"s_{fname}.jsonl",
            [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "Secret is BlueOrchidVault"}]}],
        )
        import_sessions_jsonl(inst, jl)
        ledger.remember(inst, key="sec.label", value="BlueOrchidVault", space="personal", confirmed=True, source_location="import:s1#1")

        # Seed canary into the target text file
        target_file = inst / fname
        if fname == "brain.toml":
            target_file.write_text(target_file.read_text(encoding="utf-8") + "\n# BlueOrchidVault\n", encoding="utf-8")
        else:
            target_file.write_text(f"Note mentioning BlueOrchidVault\n", encoding="utf-8")

        # Lock sessions.sqlite3, forget, unlock, retry
        scon_lock = sqlite3.connect(str(inst / "sessions.sqlite3"))
        scon_lock.execute("BEGIN EXCLUSIVE")
        try:
            ledger.forget(inst, "sec.label", space="personal")
        finally:
            scon_lock.rollback()
            scon_lock.close()

        retry = ledger.forget(inst, "sec.label", space="personal")
        assert retry["erasure_proof"]["verified_zero_bytes"] is False, f"{fname} leak must fail verification"
        assert fname in retry["erasure_proof"]["residual_files"]


def test_p0_4_and_p0_5_identical_siblings_survive_locked_import_and_replaced_id(tmp_path: Path):
    """Identical 'Please continue' siblings survive locked forget + unrelated import AND replaced-ID forget."""
    # P0-4: Promote 'Please continue', append identical sibling, lock forget, unlock, import unrelated session, retry -> sibling #2 survives!
    inst = tmp_path / "sib_lock"
    store.init_instance(inst, name="sib_lock", scope="personal", record_sessions=True)
    jl1 = _write_jsonl(
        tmp_path / "sl1.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "Please continue"}]}],
    )
    import_sessions_jsonl(inst, jl1)
    ledger.remember(inst, key="cue.one", value="Continue cue", space="personal", confirmed=True, source_location="import:s1#1")

    jl2 = _write_jsonl(
        tmp_path / "sl2.jsonl",
        [
            {
                "session_id": "s1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "m1", "role": "user", "content": "Please continue"},
                    {"id": "m2", "role": "user", "content": "Please continue"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst, jl2)

    scon_lock = sqlite3.connect(str(inst / "sessions.sqlite3"))
    scon_lock.execute("BEGIN EXCLUSIVE")
    try:
        ledger.forget(inst, "cue.one", space="personal")
    finally:
        scon_lock.rollback()
        scon_lock.close()

    # Import unrelated session BEFORE retry
    jl_other = _write_jsonl(
        tmp_path / "other.jsonl",
        [{"session_id": "other", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "o1", "role": "user", "content": "Unrelated chat"}]}],
    )
    import_sessions_jsonl(inst, jl_other)
    ledger.forget(inst, "cue.one", space="personal")

    # Sibling #2 must survive!
    hits = search_sessions(inst, "Please continue")
    assert len(hits) == 1

    # P0-5: Promote ID 'a', replace with identical IDs 'b' and 'c', forget -> 'c' remains searchable AND survives next import!
    inst2 = tmp_path / "sib_rep"
    store.init_instance(inst2, name="sib_rep", scope="personal", record_sessions=True)
    ja = _write_jsonl(
        tmp_path / "ja.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a", "role": "user", "content": "Please continue"}]}],
    )
    import_sessions_jsonl(inst2, ja)
    ledger.remember(inst2, key="cue.a", value="Continue cue", space="personal", confirmed=True, source_location="import:s1#1")

    jbc = _write_jsonl(
        tmp_path / "jbc.jsonl",
        [
            {
                "session_id": "s1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "b", "role": "user", "content": "Please continue"},
                    {"id": "c", "role": "user", "content": "Please continue"},
                ],
            }
        ],
    )
    import_sessions_jsonl(inst2, jbc)
    ledger.forget(inst2, "cue.a", space="personal")
    assert len(search_sessions(inst2, "Please continue")) == 1
    import_sessions_jsonl(inst2, jl_other)
    assert len(search_sessions(inst2, "Please continue")) == 1


def test_p0_6_and_p0_7_and_p0_8_per_source_whole_links_and_per_session_digit_guards(tmp_path: Path):
    """Per-source provenance isolates updated multi-session facts, trivial whole-links, and batch digit echo guards."""
    # P0-6: Save garden.left from A (AmberKite77), update same key from B (CoralWren99); both sessions mention both -> deletes 2 turns, not 4!
    inst = tmp_path / "hist_prov"
    store.init_instance(inst, name="hist_prov", scope="personal", record_sessions=True)
    jl = _write_jsonl(
        tmp_path / "hp.jsonl",
        [
            {
                "session_id": "A",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "a1", "role": "user", "content": "First value AmberKite77"},
                    {"id": "a2", "role": "user", "content": "Unrelated note about CoralWren99"},
                ],
            },
            {
                "session_id": "B",
                "started_at": "2026-09-02T10:00:00Z",
                "messages": [
                    {"id": "b1", "role": "user", "content": "Updated value CoralWren99"},
                    {"id": "b2", "role": "user", "content": "Unrelated note about AmberKite77"},
                ],
            },
        ],
    )
    import_sessions_jsonl(inst, jl)
    ledger.remember(inst, key="garden.left", value="AmberKite77", space="personal", confirmed=True, source_location="import:A")
    ledger.remember(inst, key="garden.left", value="CoralWren99", space="personal", confirmed=True, source_location="import:B")
    fgt = ledger.forget_scoped(inst, topic="garden", space="personal", purge_sessions="linked")
    assert fgt["erasure_proof"]["turns_scrubbed"] == 2
    assert len(search_sessions(inst, "CoralWren99")) == 1  # a2 survives!
    assert len(search_sessions(inst, "AmberKite77")) == 1  # b2 survives!

    # P0-7: Link A to trivial 'true', B to 'CoralWren99'; lock topic forget & retry -> A's unrelated CoralWren99 survives!
    inst2 = tmp_path / "triv_whole"
    store.init_instance(inst2, name="triv_whole", scope="personal", record_sessions=True)
    jl2 = _write_jsonl(
        tmp_path / "tw.jsonl",
        [
            {
                "session_id": "A",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "a1", "role": "user", "content": "true"},
                    {"id": "a2", "role": "user", "content": "Unrelated CoralWren99 mention in A"},
                ],
            },
            {
                "session_id": "B",
                "started_at": "2026-09-02T10:00:00Z",
                "messages": [{"id": "b1", "role": "user", "content": "CoralWren99"}],
            },
        ],
    )
    import_sessions_jsonl(inst2, jl2)
    ledger.remember(inst2, key="garden.flag", value="true", space="personal", confirmed=True, source_location="import:A", source_text="true")
    ledger.remember(inst2, key="garden.name", value="CoralWren99", space="personal", confirmed=True, source_location="import:B")

    scon_lock = sqlite3.connect(str(inst2 / "sessions.sqlite3"))
    scon_lock.execute("BEGIN EXCLUSIVE")
    try:
        ledger.forget_scoped(inst2, topic="garden", space="personal", purge_sessions="linked")
    finally:
        scon_lock.rollback()
        scon_lock.close()
    ledger.forget_scoped(inst2, topic="garden", space="personal", purge_sessions="linked")
    assert len(search_sessions(inst2, "CoralWren99")) == 1  # A's a2 survives!

    # P0-8: Batch-forget A's AmberKite77 and B's CoralWren99 (direct, Markdown, and locked retry) -> opposite values can later be imported cleanly!
    for mode_name in ("direct", "markdown", "locked"):
        inst3 = tmp_path / f"digit_{mode_name}"
        store.init_instance(inst3, name=f"digit_{mode_name}", scope="personal", record_sessions=True)
        j3 = _write_jsonl(
            tmp_path / f"d3_{mode_name}.jsonl",
            [
                {"session_id": "A", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a1", "role": "user", "content": "Code AmberKite77"}]},
                {"session_id": "B", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "b1", "role": "user", "content": "Code CoralWren99"}]},
            ],
        )
        import_sessions_jsonl(inst3, j3)
        ledger.remember(inst3, key="garden.a", value="AmberKite77", space="personal", confirmed=True, source_location="import:A#1")
        ledger.remember(inst3, key="garden.b", value="CoralWren99", space="personal", confirmed=True, source_location="import:B#1")
        if mode_name == "direct":
            ledger.forget_scoped(inst3, topic="garden", space="personal", purge_sessions="linked")
        elif mode_name == "locked":
            sl = sqlite3.connect(str(inst3 / "sessions.sqlite3"))
            sl.execute("BEGIN EXCLUSIVE")
            try:
                ledger.forget_scoped(inst3, topic="garden", space="personal", purge_sessions="linked")
            finally:
                sl.rollback()
                sl.close()
            ledger.forget_scoped(inst3, topic="garden", space="personal", purge_sessions="linked")
        else:
            exp_file = tmp_path / f"md_{mode_name}.md"
            human_md.export_markdown(inst3, exp_file, space="personal")
            txt = exp_file.read_text(encoding="utf-8")
            txt = txt.replace('action = "keep"', 'action = "forget"')
            exp_file.write_text(txt, encoding="utf-8")
            human_md.commit_edit_apply(inst3, exp_file, actor="human")

        # Now import opposite legitimate values into A and B!
        j3_new = _write_jsonl(
            tmp_path / f"d3_new_{mode_name}.jsonl",
            [
                {"session_id": "A", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "a2", "role": "user", "content": "New legit CoralWren99 in A"}]},
                {"session_id": "B", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "b2", "role": "user", "content": "New legit AmberKite77 in B"}]},
            ],
        )
        import_sessions_jsonl(inst3, j3_new)
        assert len(search_sessions(inst3, "CoralWren99")) == 1, f"{mode_name}: CoralWren99 in A must not be suppressed"
        assert len(search_sessions(inst3, "AmberKite77")) == 1, f"{mode_name}: AmberKite77 in B must not be suppressed"


def test_p0_9_long_phrase_tombstone_never_splits_into_12_word_prefix(tmp_path: Path):
    """Forgetting a 17-word value with matching never deletes an unrelated report sharing only the first 12 words."""
    inst = tmp_path / "long17"
    store.init_instance(inst, name="long17", scope="personal", record_sessions=True)
    shared12 = "one two three four five six seven eight nine ten eleven twelve"
    val17 = f"{shared12} thirteen fourteen fifteen sixteen seventeen"
    other_rep = f"{shared12} quarterly budget summary"
    jl = _write_jsonl(
        tmp_path / "l17.jsonl",
        [
            {"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": val17}]},
            {"session_id": "s2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "m2", "role": "user", "content": other_rep}]},
        ],
    )
    import_sessions_jsonl(inst, jl)
    ledger.remember(inst, key="note.long", value=val17, space="personal", confirmed=True)
    ledger.forget(inst, "note.long", space="personal", purge_sessions="linked")
    ledger.forget(inst, "note.long", space="personal", purge_sessions="matching")

    # Import an unrelated session to trigger any archive-wide tombstone checks
    jl_u = _write_jsonl(
        tmp_path / "lu.jsonl",
        [{"session_id": "s3", "started_at": "2026-09-03T10:00:00Z", "messages": [{"id": "m3", "role": "user", "content": "Unrelated ping"}]}],
    )
    import_sessions_jsonl(inst, jl_u)
    assert search_sessions(inst, "seventeen") == []
    assert len(search_sessions(inst, "quarterly budget summary")) == 1


def test_p0_10_and_p0_11_antigravity_upgrade_preserves_verified_and_fails_closed_on_mixed_uris(tmp_path: Path):
    """Upgrading Antigravity adapter version preserves verified v6 archives; mixed string+dict URIs fail closed."""
    inst = tmp_path / "agy_guard"
    work_dir = tmp_path / "Work"
    pers_dir = tmp_path / "Personal"
    work_dir.mkdir()
    pers_dir.mkdir()
    store.init_instance(
        inst,
        name="agy_guard",
        scope="personal",
        record_sessions=True,
    )
    toml_p = inst / "brain.toml"
    toml_p.write_text(
        toml_p.read_text(encoding="utf-8") + f'\nexclude_cwd_prefixes = ["{work_dir}"]\n',
        encoding="utf-8",
    )
    agy_base = tmp_path / "ag"
    brain_root = agy_base / "brain"
    brain_root.mkdir(parents=True)

    def _write_agy_session(cid: str, text: str) -> None:
        logs = brain_root / cid / ".system_generated" / "logs"
        logs.mkdir(parents=True)
        (logs / "transcript_full.jsonl").write_text(
            json.dumps({
                "step_index": 0,
                "type": "USER_INPUT",
                "created_at": "2026-07-01T10:00:00Z",
                "content": f"<USER_REQUEST>{text}</USER_REQUEST>",
            }) + "\n",
            encoding="utf-8",
        )

    _write_agy_session("conv1", "hello personal conversation about Brisbane ferry schedule")
    db_path = agy_base / "conversation_summaries.db"
    dcon = sqlite3.connect(str(db_path))
    dcon.execute("CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, title TEXT, workspace_uris TEXT)")
    dcon.execute(
        "INSERT INTO conversation_summaries VALUES (?, ?, ?)",
        ("conv1", "Ferry chat", json.dumps([pers_dir.as_uri()])),
    )
    dcon.commit()
    dcon.close()

    roots = SessionRoots(
        claude_root=tmp_path / "n1",
        codex_root=tmp_path / "n2",
        grok_root=tmp_path / "n3",
        hermes_db=tmp_path / "n4.db",
        antigravity_root=brain_root,
    )

    # Sync once cleanly
    sync_sessions(inst, roots=roots, force=True)
    assert len(search_sessions(inst, "Brisbane ferry")) == 1

    # Downgrade stored adapter_version to 6 (simulating 9dcf068 archive) & temporarily remove summaries DB -> MUST preserve!
    scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
    scon.execute("UPDATE sessions SET adapter_version = 6 WHERE id = 'antigravity:conv1'")
    scon.commit()
    scon.close()
    db_path.unlink()
    sync_sessions(inst, roots=roots, force=True)
    assert len(search_sessions(inst, "Brisbane ferry")) == 1, "Verified v6 Antigravity archive must survive temporary summaries DB absence"

    # P0-11: Mixed workspace_uris containing an allowed string AND a dict with an excluded work URI -> MUST fail closed!
    _write_agy_session("conv2", "confidential work roadmap NebulaX99")
    dcon2 = sqlite3.connect(str(db_path))
    dcon2.execute("CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, title TEXT, workspace_uris TEXT)")
    dcon2.execute(
        "INSERT INTO conversation_summaries VALUES (?, ?, ?)",
        ("conv2", "Mixed chat", json.dumps([pers_dir.as_uri(), {"uri": f"{work_dir.as_uri()}/secret"}])),
    )
    dcon2.commit()
    dcon2.close()
    sync_sessions(inst, roots=roots, force=True)
    assert search_sessions(inst, "NebulaX99") == [], "Mixed string+object workspace_uris must fail closed"


def test_p1_1_forgotten_five_token_slot_and_long_suffix_blocked_in_fallback(tmp_path: Path):
    """Forgotten user.sales.sponsorship.account_manager stays blocked for first-person and long-suffix queries."""
    inst = tmp_path / "slot_fb"
    store.init_instance(inst, name="slot_fb", scope="personal", record_sessions=True)
    jl = _write_jsonl(
        tmp_path / "sfb.jsonl",
        [
            {
                "session_id": "s1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {
                        "id": "m1",
                        "role": "user",
                        "content": "Dana is the sales sponsorship account manager for the Brisbane regional partnership planning meeting agenda review.",
                    }
                ],
            }
        ],
    )
    import_sessions_jsonl(inst, jl)
    ledger.remember(inst, key="user.sales.sponsorship.account_manager", value="Dana", space="personal", confirmed=True)
    ledger.forget(inst, "user.sales.sponsorship.account_manager", space="personal", purge_sessions="linked")

    r1 = search.recall(inst, query="Who is the manager of my sales sponsorship account?", mode="explicit_recall")
    assert r1["items"] == []
    assert "Dana" not in json.dumps(r1)

    r2 = search.recall(
        inst,
        query="Who is the manager of my sales sponsorship account for the Brisbane regional partnership planning meeting agenda review next Tuesday afternoon?",
        mode="explicit_recall",
    )
    assert r2["items"] == []
    assert "Dana" not in json.dumps(r2)


def test_p1_2_legacy_plaintext_hints_migrated_and_scrubbed_on_upgrade(tmp_path: Path):
    """Pre-upgrade plaintext hint keys migrate cleanly to 'hk:' HMAC keys, scrub brain.sqlite3, and match by ID."""
    inst = tmp_path / "leg_hint"
    store.init_instance(inst, name="leg_hint", scope="personal", record_sessions=True)
    jl = _write_jsonl(
        tmp_path / "lh.jsonl",
        [{"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "Unlinked mention AmberKite77"}]}],
    )
    import_sessions_jsonl(inst, jl)
    ledger.remember(inst, key="k.amber", value="AmberKite77", space="personal", confirmed=True)
    ledger.forget_scoped(inst, topic="amberkite77", space="personal", purge_sessions="linked")

    # Simulate 9dcf068 legacy plaintext keys in maintenance_state
    con = store.connect_rw(inst)
    try:
        con.execute("BEGIN IMMEDIATE")
        hmacs = store.compute_canary_hmacs_in_tx(con, ["AmberKite77"])
        legacy_hints = {
            "personal:topic:amberkite77": hmacs,
            "personal:id:k.amber": hmacs,
        }
        con.execute(
            "INSERT OR REPLACE INTO maintenance_state (key, value, updated_at) VALUES ('unlinked_forget_hints', ?, ?)",
            (json.dumps(legacy_hints), store.utc_now()),
        )
        con.commit()
    finally:
        con.close()

    # Repeat matching by ID -> must migrate plaintext keys, vacuum brain.sqlite3, AND delete the archived turn!
    f2 = ledger.forget(inst, "k.amber", space="personal", purge_sessions="matching")
    assert search_sessions(inst, "AmberKite77") == []
    assert f2["erasure_proof"]["verified_zero_bytes"] is True
    assert b"amberkite77" not in (inst / "brain.sqlite3").read_bytes().lower()
    assert b"amberkite77" not in (inst / "sessions.sqlite3").read_bytes().lower()


def test_p1_3_and_p2_pending_hint_runs_with_new_matching_fact_and_clears_stale_unlinked(tmp_path: Path):
    """Locked garden forget + new garden fact + matching scrubs both copies and reports zero stale unlinked_session_matches."""
    inst = tmp_path / "pend_new"
    store.init_instance(inst, name="pend_new", scope="personal", record_sessions=True)
    jl = _write_jsonl(
        tmp_path / "pn.jsonl",
        [
            {"session_id": "s1", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "Linked AmberKite77"}]},
            {"session_id": "s2", "started_at": "2026-09-02T10:00:00Z", "messages": [{"id": "m2", "role": "user", "content": "Unlinked AmberKite77"}]},
        ],
    )
    import_sessions_jsonl(inst, jl)
    ledger.remember(inst, key="garden.old", value="AmberKite77", space="personal", confirmed=True, source_location="import:s1#1")

    # Lock sessions.sqlite3 and run linked topic forget
    sl = sqlite3.connect(str(inst / "sessions.sqlite3"))
    sl.execute("BEGIN EXCLUSIVE")
    try:
        ledger.forget_scoped(inst, topic="garden", space="personal", purge_sessions="linked")
    finally:
        sl.rollback()
        sl.close()

    # Add a NEW garden fact after unlock, then request matching
    ledger.remember(inst, key="garden.new", value="FreshLeaf42", space="personal", confirmed=True)
    f2 = ledger.forget_scoped(inst, topic="garden", space="personal", purge_sessions="matching")
    assert search_sessions(inst, "AmberKite77") == []
    assert f2["erasure_proof"]["verified_zero_bytes"] is True
    assert f2["erasure_proof"]["unlinked_session_matches"] == []


def test_p1_4_numeric_zero_message_id_survives_inplace_edit_in_grok_and_jsonl(tmp_path: Path):
    """Numeric message ID 0 is preserved (not treated as absent) across Grok sync and JSONL import."""
    # Grok numeric id=0
    inst = tmp_path / "grok_zero"
    store.init_instance(inst, name="grok_zero", scope="personal", record_sessions=True)
    base = tmp_path / "gz"
    gdir = base / "grok" / "g0"
    gdir.mkdir(parents=True)
    gf = gdir / "chat_history.jsonl"
    gf.write_text(json.dumps({"id": 0, "type": "user", "content": "Initial ZeroSecret99"}) + "\n", encoding="utf-8")
    sync_sessions(inst, roots=_grok_roots(base), force=True)
    ledger.remember(inst, key="zero.code", value="Paraphrased", space="personal", confirmed=True, source_location="grok:g0#1")

    # Edit id=0 turn in place & re-sync
    gf.write_text(json.dumps({"id": 0, "type": "user", "content": "Edited ZeroSecret99 text"}) + "\n", encoding="utf-8")
    sync_sessions(inst, roots=_grok_roots(base), force=True)
    fgt = ledger.forget(inst, "zero.code", space="personal")
    assert fgt["erasure_proof"]["turns_scrubbed"] == 1
    assert search_sessions(inst, "ZeroSecret99") == []

    # JSONL numeric id=0
    inst2 = tmp_path / "jsonl_zero"
    store.init_instance(inst2, name="jsonl_zero", scope="personal", record_sessions=True)
    j1 = _write_jsonl(
        tmp_path / "j0_1.jsonl",
        [{"session_id": "s0", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": 0, "role": "user", "content": "Initial JsonlZero88"}]}],
    )
    import_sessions_jsonl(inst2, j1)
    ledger.remember(inst2, key="jzero.code", value="Paraphrased", space="personal", confirmed=True, source_location="import:s0#1")
    j2 = _write_jsonl(
        tmp_path / "j0_2.jsonl",
        [{"session_id": "s0", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": 0, "role": "user", "content": "Edited JsonlZero88 text"}]}],
    )
    import_sessions_jsonl(inst2, j2)
    fgt2 = ledger.forget(inst2, "jzero.code", space="personal")
    assert fgt2["erasure_proof"]["turns_scrubbed"] == 1
    assert search_sessions(inst2, "JsonlZero88") == []
