"""Regression tests for v0.3.6 (50e7ef3) upgrades, numeric IDs, backup/restore, and custom titles (v1 Passes 20–28).

Consolidates all tests from former test_v1_pass{20,21,24,25,26,27,28}_hardening.py
preserving every test function name, Pass/finding ID, and assertion.
"""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import sqlite3
import tarfile

from _helpers import (
    StubDenseHook,
    assert_erased_bytes,
    harness_roots,
    import_session,
    make_vault,
    remove_sessions_archive,
    restore_sessions_db,
    seed_rev_vault,
    write_claude_turns,
    write_codex_turns,
    write_jsonl,
    write_native_turns,
)
from brill_brain import ledger, search, store
from brill_brain.sessions.store import (
    get_session,
    import_sessions_jsonl,
    search_sessions,
    sessions_query,
    sync_sessions,
)


def _extract_backup_vault(backup_dir: Path, dest: Path) -> Path:
    tars = list(backup_dir.rglob("*.tar.gz"))
    assert len(tars) == 1
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tars[0], "r:gz") as tf:
        tf.extractall(dest)
    matches = list(dest.rglob("brain.sqlite3"))
    assert len(matches) == 1
    return matches[0].parent


def _init_hermes_db(db_path: Path, rows: list[tuple[int, str, str, float]]) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(db_path))
    try:
        con.executescript(
            "CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, source TEXT, title TEXT, cwd TEXT, started_at REAL, ended_at REAL);"
            "CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY, session_id TEXT NOT NULL, role TEXT NOT NULL, content TEXT NOT NULL, timestamp REAL);"
            "DELETE FROM messages; DELETE FROM sessions;"
        )
        con.execute("INSERT INTO sessions VALUES ('h-num', 'cli', 'Hermes Numeric', '/tmp/h', 1756720800.0, 1756720900.0)")
        con.executemany("INSERT INTO messages VALUES (?, 'h-num', ?, ?, ?)", rows)
        con.commit()
    finally:
        con.close()


def _write_codex_idless(path: Path, sid: str, texts: list[str], timestamps: list[str] | None = None) -> Path:
    rows = [{"type": "session_meta", "timestamp": "2026-09-01T10:00:00Z", "payload": {"id": sid, "cwd": "/tmp/x", "timestamp": "2026-09-01T10:00:00Z"}}]
    for i, txt in enumerate(texts, start=1):
        ts = timestamps[i - 1] if timestamps else f"2026-09-01T10:0{i}:00Z"
        rows.append({"type": "response_item", "timestamp": ts, "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": txt}]}})
    return write_jsonl(path, rows)


def _rem_sess(key: str, value: str, loc: str) -> dict:
    return {"key": key, "value": value, "space": "personal", "confirmed": True, "source_kind": "session", "source_location": loc}


def _found_session(inst: Path, sid: str) -> dict:
    gs = get_session(inst, sid)
    assert gs["found"] is True, f"expected session {sid} to be found"
    return gs["item"]


def _found_msgs(inst: Path, sid: str) -> list[dict]:
    return _found_session(inst, sid)["messages"]


def test_p0_1_numeric_session_id_zero_blocks_replay_across_renamed_file(tmp_path: Path):
    """v1 Pass 20 P0-1: Numeric session_id 0 (flat & session-per-line) preserves '0' and stays blocked after rename."""
    inst = make_vault(tmp_path, "p20_sid0")
    f1 = write_jsonl(tmp_path / "original.jsonl", [{"session_id": 0, "role": "user", "content": "Flight reference Rainforest0982"}])
    assert import_sessions_jsonl(inst, f1)["sessions_imported"] == 1
    assert get_session(inst, "import:0")["found"] is True and get_session(inst, "import:original")["found"] is False

    assert ledger.forget(inst, "import:0", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst, "Rainforest0982") == []

    f2 = tmp_path / "renamed.jsonl"
    shutil.copy2(f1, f2)
    assert import_sessions_jsonl(inst, f2)["sessions_imported"] == 0
    assert search_sessions(inst, "Rainforest0982") == [] and get_session(inst, "import:0")["found"] is False and get_session(inst, "import:renamed")["found"] is False

    inst2 = make_vault(tmp_path, "p20_sid0_sess")
    s1 = write_jsonl(tmp_path / "sess_orig.jsonl", [{"id": 0, "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": 0, "role": "user", "content": "Locker code Glacier4411"}]}])
    import_sessions_jsonl(inst2, s1)
    assert get_session(inst2, "import:0")["found"] is True
    assert ledger.forget(inst2, "import:0", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    s2 = tmp_path / "sess_renamed.jsonl"
    shutil.copy2(s1, s2)
    import_sessions_jsonl(inst2, s2)
    assert search_sessions(inst2, "Glacier4411") == [] and get_session(inst2, "import:sess_renamed")["found"] is False


def test_p0_2_unbacked_custom_titles_rebuilt_for_modal_collision_and_cjk(tmp_path: Path):
    """v1 Pass 20 P0-2: Unbacked custom titles (May modal collision, Chinese, Japanese) rebuilt; surviving auto-title kept."""
    cases = [
        ("may_modal", "Contact name: May", "Primary contact is May", "Contact name list may be outdated", "May", "outdated"),
        ("zh_contact", "项目联系人：李明", "主要联系人是李明", "Weekly status 项目进度正常", "李明", "Weekly"),
        ("ja_contact", "担当者：田中", "担当者は田中です", "Schedule note 会議は明日です", "田中", "Schedule"),
    ]
    for slug, custom_title, t1, t2, forbidden, probe in cases:
        inst = make_vault(tmp_path, f"p20_title_{slug}")
        import_session(inst, tmp_path, [{"msg_key": "m1", "role": "user", "content": t1}, {"msg_key": "m2", "role": "user", "content": t2}], title=custom_title)
        snap = tmp_path / f"{slug}_pre.sqlite3"
        shutil.copy2(inst / "sessions.sqlite3", snap)

        ledger.remember(inst, **_rem_sess("contact.primary", "Primary liaison", "import:s1#1"))
        assert ledger.forget(inst, "contact.primary", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
        raw_b = (inst / "sessions.sqlite3").read_bytes()
        assert custom_title.encode("utf-8") not in raw_b and forbidden.encode("utf-8") not in raw_b

        gs = get_session(inst, "import:s1")
        assert gs["found"] is True and forbidden not in gs["item"]["title"] and gs["item"]["title"] != custom_title
        assert forbidden not in json.dumps(sessions_query(inst, "SELECT title FROM sessions WHERE id = 'import:s1'"), ensure_ascii=False)
        hits = search_sessions(inst, probe)
        assert hits and forbidden not in hits[0]["title"]
        assert forbidden not in json.dumps(search.recall(inst, f"What did we say about {probe}?", mode="explicit_recall", scope="personal"), ensure_ascii=False)

        shutil.copy2(snap, inst / "sessions.sqlite3")
        assert forbidden not in _found_session(inst, "import:s1")["title"]
        import_sessions_jsonl(inst, write_jsonl(tmp_path / f"{slug}_other.jsonl", [{"session_id": "s2", "role": "user", "content": "Unrelated grocery reminder"}]))
        raw_after = (inst / "sessions.sqlite3").read_bytes()
        assert custom_title.encode("utf-8") not in raw_after and forbidden.encode("utf-8") not in raw_after

    inst_ok = make_vault(tmp_path, "p20_title_survives")
    long_surv = "Detailed architectural walkthrough of the quarterly greenhouse irrigation expansion schedule covering pumps valves timers sensors and rainwater capture tanks"
    import_session(inst_ok, tmp_path, [{"msg_key": "k1", "role": "user", "content": long_surv}, {"msg_key": "k2", "role": "user", "content": "Temporary locker pin Cobalt9911"}], session_id="ok1")
    orig_title = get_session(inst_ok, "import:ok1")["item"]["title"]
    assert orig_title.endswith("...")
    ledger.remember(inst_ok, **_rem_sess("locker.pin", "Cobalt9911", "import:ok1#2"))
    assert ledger.forget(inst_ok, "locker.pin", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    assert get_session(inst_ok, "import:ok1")["item"]["title"] == orig_title


def test_p1_1_second_forget_after_v036_ledger_restore_adopts_archive_key(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 20 P1-1: Restoring v0.3.6 keyless ledger beside HEAD archive and running forget directly adopts archive key."""
    inst = tmp_path / "p20_restore_forget"
    seed_rev_vault(
        rev_50e7ef3_src, inst, name="p20_rf",
        remembers=[
            {"key": "trip.code", "value": "SapphireHarbor77", "space": "personal", "confirmed": True},
            {"key": "hotel.code", "value": "AmberMeadow88", "space": "personal", "confirmed": True},
        ],
    )
    old_ledger = tmp_path / "v036_brain.sqlite3"
    shutil.copy2(inst / "brain.sqlite3", old_ledger)

    import_session(inst, tmp_path, [
        {"msg_key": "m1", "role": "user", "content": "Our trip booking is SapphireHarbor77"},
        {"msg_key": "m2", "role": "user", "content": "Our hotel booking is AmberMeadow88"},
        {"msg_key": "m3", "role": "user", "content": "Pack warm jackets for Melbourne"},
    ])
    assert ledger.forget(inst, "trip.code", space="personal", purge_sessions="matching")["erasure_proof"]["verified_zero_bytes"] is True

    shutil.copy2(old_ledger, inst / "brain.sqlite3")
    for suf in ("-wal", "-shm"):
        p = inst / f"brain.sqlite3{suf}"
        if p.exists():
            p.unlink()

    assert ledger.forget(inst, "hotel.code", space="personal", purge_sessions="matching")["erasure_proof"]["verified_zero_bytes"] is True
    assert len(search_sessions(inst, "Melbourne")) == 1 and search_sessions(inst, "SapphireHarbor77") == [] and search_sessions(inst, "AmberMeadow88") == []
    gs = get_session(inst, "import:s1")
    assert gs["found"] is True and len(gs["item"]["messages"]) == 1 and "Melbourne" in gs["item"]["messages"][0]["content"]
    assert len(sessions_query(inst, "SELECT content FROM messages")["rows"]) == 1
    assert import_sessions_jsonl(inst, write_jsonl(tmp_path / "p20_rf_other.jsonl", [{"session_id": "s2", "role": "user", "content": "Buy coffee beans tomorrow"}]))["sessions_imported"] == 1
    assert sync_sessions(inst, roots=harness_roots(tmp_path))["ledger_sync_complete"] is True


def test_p1_2_legacy_v036_hyphenated_slot_abstains_in_explicit_recall(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 20 P1-2: Forgotten hyphenated slot 'north-star.launch.status' from v0.3.6 abstains before and after sync."""
    inst = tmp_path / "p20_hyph"
    croot = tmp_path / "claude"
    write_jsonl(croot / "-tmp-ns" / "ns-chat.jsonl", [{"type": "user", "uuid": "u1", "timestamp": "2026-09-01T10:00:00Z", "cwd": "/tmp/ns", "message": {"role": "user", "content": "The North-Star launch status is amber."}}])
    roots = harness_roots(tmp_path, claude=croot)
    seed_rev_vault(
        rev_50e7ef3_src, inst, name="p20_hyph", roots=roots,
        extra_code='res = ledger.remember(inst, "North-Star launch status is amber.", kind="note", title="North-Star launch status", subject="north-star.launch.status", space="personal", confirmed=True)\nledger.forget(inst, res["id"], space="personal")',
    )
    queries = ("What is the North-Star launch status?", "What is the North Star launch status?", "What is the status of the North-Star launch?")
    for step in ("before", "after"):
        if step == "after":
            sync_sessions(inst, roots=roots)
        for q in queries:
            r = search.recall(inst, q, mode="explicit_recall", scope="personal")
            assert r["items"] == [] and "amber" not in json.dumps(r).lower()


def test_p0_1_v036_forgotten_claude_and_codex_numeric_zero_sessions_stay_forgotten_on_upgrade(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 21 P0-1: Claude/Codex sessionId/id=0 forgotten by stem on v0.3.6 never reappear after upgrade."""
    inst = tmp_path / "p21_v036_z0"
    croot, xroot = tmp_path / "claude", tmp_path / "codex"
    write_claude_turns(croot / "-tmp-c0" / "zero-claude.jsonl", 0, [("c-u1", "Claude secret token Borealis4091")])
    write_codex_turns(xroot / "zero-codex.jsonl", 0, [("x-u1", "Codex secret token Solstice8172")])
    roots = harness_roots(tmp_path, claude=croot, codex=xroot)
    seed_rev_vault(rev_50e7ef3_src, inst, name="p21_v036_z0", roots=roots, forgets=[("claude:zero-claude", {"space": "personal"}), ("codex:zero-codex", {"space": "personal"})])

    sync_sessions(inst, roots=roots)
    assert search_sessions(inst, "Borealis4091") == [] and search_sessions(inst, "Solstice8172") == []
    for sid in ("claude:0", "codex:0", "claude:zero-claude", "codex:zero-codex"):
        assert get_session(inst, sid)["found"] is False
    for q, tok in (("What is the Claude secret token?", "Borealis4091"), ("What is the Codex secret token?", "Solstice8172")):
        r = search.recall(inst, q, mode="explicit_recall", scope="personal")
        assert r["items"] == [] and tok not in r["injected_text"]
        assert_erased_bytes(inst, tok, files=("sessions.sqlite3",))


def test_p0_2_case_folding_never_preserves_deleted_name_in_custom_title(tmp_path: Path):
    """v1 Pass 21 P0-2: 'Emergency contact: Will' rebuilt even when survivor starts with 'Emergency contact: will be confirmed tomorrow.'"""
    inst = make_vault(tmp_path, "p21_will_case")
    import_session(inst, tmp_path, [{"msg_key": "m1", "role": "user", "content": "The emergency contact is Will"}, {"msg_key": "m2", "role": "user", "content": "Emergency contact: will be confirmed tomorrow."}], title="Emergency contact: Will")
    ledger.remember(inst, **_rem_sess("emergency.contact", "Primary liaison", "import:s1#1"))
    assert ledger.forget(inst, "emergency.contact", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

    raw = (inst / "sessions.sqlite3").read_bytes()
    assert b"Emergency contact: Will" not in raw and b"Will" not in raw
    assert _found_session(inst, "import:s1")["title"] == "Emergency contact: will be confirmed tomorrow."
    assert "Will" not in json.dumps(sessions_query(inst, "SELECT title FROM sessions"))
    hits = search_sessions(inst, "confirmed tomorrow")
    assert hits and hits[0]["title"] == "Emergency contact: will be confirmed tomorrow."
    assert "Will" not in json.dumps(search.recall(inst, "When will the emergency contact be confirmed tomorrow?", mode="explicit_recall", scope="personal"))


def test_p0_3_removed_linked_turn_still_rebuilds_custom_title_on_forget(tmp_path: Path):
    """v1 Pass 21 P0-3: Removing promoted turn before forget still rebuilds unbacked custom title on forget and re-import."""
    inst = make_vault(tmp_path, "p21_removed_turn_title")
    import_session(inst, tmp_path, [{"msg_key": "m1", "role": "user", "content": "The emergency contact is Juniper8833"}, {"msg_key": "m2", "role": "user", "content": "Pick up dry cleaning on Thursday"}], title="Emergency contact: Juniper8833")
    ledger.remember(inst, **_rem_sess("emergency.contact", "Primary liaison", "import:s1#1"))
    j2 = write_jsonl(tmp_path / "step2.jsonl", [{"session_id": "s1", "title": "Emergency contact: Juniper8833", "started_at": "2026-09-01T10:00:00Z", "messages": [{"msg_key": "m2", "role": "user", "content": "Pick up dry cleaning on Thursday"}]}])
    import_sessions_jsonl(inst, j2)

    assert ledger.forget(inst, "emergency.contact", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    assert_erased_bytes(inst, "Juniper8833", files=("sessions.sqlite3",))
    assert _found_session(inst, "import:s1")["title"] == "Pick up dry cleaning on Thursday"
    assert search_sessions(inst, "Juniper8833") == [] and "Juniper8833" not in json.dumps(sessions_query(inst, "SELECT title FROM sessions"))
    assert "Juniper8833" not in json.dumps(search.recall(inst, "What did we say about dry cleaning Thursday?", mode="explicit_recall", scope="personal"))

    import_sessions_jsonl(inst, j2)
    assert_erased_bytes(inst, "Juniper8833", files=("sessions.sqlite3",))
    assert _found_session(inst, "import:s1")["title"] == "Pick up dry cleaning on Thursday"


def test_p0_4_upgrade_sync_preserves_seq_so_later_promoted_turn_deletes_right_message(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 24 P0-4: Upgrade sync preserves seq [2, 3] after forgetting #1 so forgetting #2 deletes Gwendoline and keeps Manor."""
    turns = [("u1", "Wi-Fi passphrase is WillowBrook91"), ("u2", "My emergency contact is Gwendoline"), ("u3", "We booked dinner at Gwendoline Manor")]
    for harness in ("claude", "codex"):
        inst = tmp_path / f"p24_seq_{harness}"
        croot, xroot = tmp_path / f"c_{harness}", tmp_path / f"x_{harness}"
        write_native_turns(harness, croot if harness == "claude" else xroot, "sess-gwen", turns, filename="chat-a.jsonl")
        sid = f"{harness}:sess-gwen"
        roots = harness_roots(tmp_path, claude=croot, codex=xroot)
        seed_rev_vault(rev_50e7ef3_src, inst, name="p24_seq", roots=roots, remembers=[_rem_sess("wifi.pass", "WillowBrook91", f"{sid}#1"), _rem_sess("emergency.contact", "Gwendoline", f"{sid}#2")])

        assert ledger.forget(inst, "wifi.pass", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
        sync_sessions(inst, roots=roots)
        assert [(m["seq"], m["content"]) for m in _found_msgs(inst, sid)] == [(2, turns[1][1]), (3, turns[2][1])]

        fg2 = ledger.forget(inst, "emergency.contact", space="personal")
        assert fg2["erasure_proof"]["turns_scrubbed"] == 1 and fg2["erasure_proof"]["scrubbed_turn_ids"] == [f"{sid}#2"]
        assert f"{sid}#3" in fg2["erasure_proof"]["unlinked_session_matches"]
        assert [m["content"] for m in _found_msgs(inst, sid)] == [turns[2][1]]
        assert_erased_bytes(inst, "My emergency contact is Gwendoline", files=("sessions.sqlite3",))
        assert len(search_sessions(inst, "Gwendoline Manor")) == 1


def test_p0_1_2_3_5_v036_numeric_zero_adapter_stability_across_backup_restore_and_forgets(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 24 P0-1, P0-2, P0-3, P1-5: Stable v0.3.6 numeric-0 IDs across backup restore cascade, intervening claude:0 import, and archive restore."""
    inst_b, croot_b, bk_dir = tmp_path / "p24_backup", tmp_path / "c_backup", tmp_path / "v036_backups"
    write_claude_turns(croot_b / "-tmp-c0" / "meeting.jsonl", 0, [("u1", "Secret vendor pin Osprey4410")])
    roots_b = harness_roots(tmp_path, claude=croot_b)
    seed_rev_vault(
        rev_50e7ef3_src, inst_b, name="p24_b", roots=roots_b,
        remembers=[_rem_sess("vendor.pin", "Primary vendor access", "claude:meeting#1")],
        extra_code=f"store.backup_instance(inst, Path({str(bk_dir)!r}))",
    )
    restored = _extract_backup_vault(bk_dir, tmp_path / "p24_backup_restored")
    sync_sessions(restored, roots=roots_b)
    assert ledger.forget(restored, "claude:meeting", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    assert search.fact_get(restored, "vendor.pin", space="personal")["facts"] == []
    assert_erased_bytes(restored, "Primary vendor access", files=("brain.sqlite3",))

    inst_i, croot_i = tmp_path / "p24_intervene", tmp_path / "c_intervene"
    write_claude_turns(croot_i / "-tmp-c0" / "original.jsonl", 0, [("u1", "Private latch code Heron7721")])
    roots_i = harness_roots(tmp_path, claude=croot_i)
    seed_rev_vault(rev_50e7ef3_src, inst_i, name="p24_i", roots=roots_i, remembers=[_rem_sess("latch.code", "Heron7721", "claude:original#1")])
    assert ledger.forget(inst_i, "latch.code", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    import_sessions_jsonl(inst_i, write_jsonl(tmp_path / "harmless0.jsonl", [{"harness": "claude", "session_id": 0, "role": "user", "content": "Harmless turn under claude:0"}]))
    sync_sessions(inst_i, roots=roots_i)
    assert search_sessions(inst_i, "Heron7721") == [] and get_session(inst_i, "claude:0")["found"] is True
    assert_erased_bytes(inst_i, "Heron7721", files=("sessions.sqlite3",))

    inst_r, croot_r = tmp_path / "p24_rest_before", tmp_path / "c_rest_before"
    write_claude_turns(croot_r / "-tmp-c0" / "meeting.jsonl", 0, [("u1", "Emergency contact is Gwendoline88")])
    roots_r = harness_roots(tmp_path, claude=croot_r)
    seed_rev_vault(rev_50e7ef3_src, inst_r, name="p24_r", roots=roots_r, remembers=[_rem_sess("emerg.contact", "Gwendoline88", "claude:meeting#1")])
    old_arch = tmp_path / "old_r.sqlite3"
    shutil.copy2(inst_r / "sessions.sqlite3", old_arch)
    sync_sessions(inst_r, roots=roots_r)
    restore_sessions_db(inst_r, old_arch)
    assert ledger.forget(inst_r, "emerg.contact", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    assert search_sessions(inst_r, "Gwendoline88") == [] and sessions_query(inst_r, "SELECT content FROM messages")["rows"] == []
    assert_erased_bytes(inst_r, "Gwendoline88", files=("sessions.sqlite3",))


def test_p0_1_v036_codex_line_number_key_collision_on_jsonl_import_keeps_forgotten_turn_erased(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 25 P0-1: ID-less v0.3.6 Codex msg_key='2' collision with JSONL id='1','2' drops JuniperCottage and keeps rosemary."""
    inst, xroot = tmp_path / "p25_codex_jsonl", tmp_path / "codex"
    sid_uuid = "11111111-2222-3333-4444-555555555555"
    _write_codex_idless(xroot / "rollout.jsonl", sid_uuid, ["Our cabin address is JuniperCottage", "Pick up fresh rosemary at the market"])
    seed_rev_vault(rev_50e7ef3_src, inst, name="p25_cj", roots=harness_roots(tmp_path, codex=xroot), remembers=[_rem_sess("cabin.address", "JuniperCottage", f"codex:{sid_uuid}#1")])

    assert ledger.forget(inst, "cabin.address", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    import_session(inst, tmp_path, [{"id": "1", "role": "user", "content": "Our cabin address is JuniperCottage"}, {"id": "2", "role": "user", "content": "Pick up fresh rosemary at the market"}], session_id=sid_uuid, harness="codex")
    assert search_sessions(inst, "JuniperCottage") == []
    assert_erased_bytes(inst, "JuniperCottage", files=("sessions.sqlite3",))
    dense = StubDenseHook(record_docs=True)
    search_sessions(inst, "cabin address", semantic_hook=dense)
    assert all("JuniperCottage" not in d for _, d in dense.seen_docs)
    assert "JuniperCottage" not in json.dumps(search.recall(inst, "What is our cabin address?", mode="explicit_recall", scope="personal"))
    assert [m["content"] for m in _found_msgs(inst, f"codex:{sid_uuid}")] == ["Pick up fresh rosemary at the market"] and len(search_sessions(inst, "rosemary")) == 1

    import_session(inst, tmp_path, [{"id": "1", "role": "user", "content": "Our cabin address is JuniperCottage"}, {"id": "2", "role": "user", "content": "Pick up fresh rosemary at the market"}, {"id": "3", "role": "user", "content": "Bake focaccia on Sunday"}], session_id=sid_uuid, harness="codex")
    assert search_sessions(inst, "JuniperCottage") == []
    assert_erased_bytes(inst, "JuniperCottage", files=("sessions.sqlite3",))
    assert [m["content"] for m in _found_msgs(inst, f"codex:{sid_uuid}")] == ["Pick up fresh rosemary at the market", "Bake focaccia on Sunday"]


def test_p0_2_backup_restore_preserves_stable_seqs_after_removed_turn_across_claude_codex_and_jsonl(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 25 P0-2: Forget #1, remove #1 externally, sync, backup & restore, sync/import -> survivors stay [2, 3]."""
    turns_full = [("u1", "Wi-Fi passphrase is WillowBrook91"), ("u2", "My emergency contact is Gwendoline"), ("u3", "We booked dinner at Gwendoline Manor")]
    turns_trim = turns_full[1:]
    for mode in ("claude", "codex", "jsonl"):
        inst, croot, xroot = tmp_path / f"p25_bk_{mode}", tmp_path / f"c_{mode}", tmp_path / f"x_{mode}"
        nat = "codex" if mode == "codex" else "claude"
        write_native_turns(nat, xroot if nat == "codex" else croot, "sess-gwen", turns_full, filename="gwen.jsonl")
        sid = f"{nat}:sess-gwen"
        roots = harness_roots(tmp_path, claude=croot, codex=xroot)
        seed_rev_vault(rev_50e7ef3_src, inst, name="p25_bk", roots=roots, remembers=[_rem_sess("wifi.pass", "WillowBrook91", f"{sid}#1"), _rem_sess("emergency.contact", "Gwendoline", f"{sid}#2")])

        assert ledger.forget(inst, "wifi.pass", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
        write_native_turns(nat, xroot if nat == "codex" else croot, "sess-gwen", turns_trim, filename="gwen.jsonl")
        sync_sessions(inst, roots=roots)
        assert [m["seq"] for m in get_session(inst, sid)["item"]["messages"]] == [2, 3]

        bk_dir = tmp_path / f"bk_{mode}"
        store.backup_instance(inst, bk_dir)
        restored = _extract_backup_vault(bk_dir, tmp_path / f"rest_{mode}")

        j_trim = write_jsonl(tmp_path / f"trim_{mode}.jsonl", [{"harness": "claude", "session_id": "sess-gwen", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": u, "role": "user", "content": t} for u, t in turns_trim]}])
        import_sessions_jsonl(restored, j_trim) if mode == "jsonl" else sync_sessions(restored, roots=roots)
        assert [(m["seq"], m["content"]) for m in _found_msgs(restored, sid)] == [(2, turns_full[1][1]), (3, turns_full[2][1])]

        fg2 = ledger.forget(restored, "emergency.contact", space="personal")
        assert fg2["erasure_proof"]["turns_scrubbed"] == 1 and fg2["erasure_proof"]["scrubbed_turn_ids"] == [f"{sid}#2"]
        assert [m["content"] for m in _found_msgs(restored, sid)] == [turns_full[2][1]]
        assert_erased_bytes(restored, "My emergency contact is Gwendoline", files=("sessions.sqlite3",))
        assert len(search_sessions(restored, "Gwendoline Manor")) == 1

        import_sessions_jsonl(restored, j_trim) if mode == "jsonl" else sync_sessions(restored, roots=roots)
        assert [m["content"] for m in _found_msgs(restored, sid)] == [turns_full[2][1]]


def test_p0_1_v036_codex_partial_jsonl_import_then_full_import_keeps_erased_turn_gone_and_survivor_intact(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 26 P0-1: Partial JSONL [2: rosemary] then full [1: JuniperCottage, 2: rosemary] then edited [1: JuniperCottage., 2]."""
    inst, xroot = tmp_path / "p26_codex_partial", tmp_path / "codex"
    sid_uuid = "11111111-2222-3333-4444-555555555555"
    _write_codex_idless(xroot / "rollout.jsonl", sid_uuid, ["Our cabin address is JuniperCottage", "Pick up fresh rosemary at the market"])
    seed_rev_vault(rev_50e7ef3_src, inst, name="p26_cj", roots=harness_roots(tmp_path, codex=xroot), remembers=[_rem_sess("cabin.address", "JuniperCottage", f"codex:{sid_uuid}#1")])
    assert ledger.forget(inst, "cabin.address", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

    import_session(inst, tmp_path, [{"id": "2", "role": "user", "content": "Pick up fresh rosemary at the market"}], session_id=sid_uuid, harness="codex")
    assert [m["content"] for m in _found_msgs(inst, f"codex:{sid_uuid}")] == ["Pick up fresh rosemary at the market"] and len(search_sessions(inst, "rosemary")) == 1

    import_session(inst, tmp_path, [{"id": "1", "role": "user", "content": "Our cabin address is JuniperCottage"}, {"id": "2", "role": "user", "content": "Pick up fresh rosemary at the market"}], session_id=sid_uuid, harness="codex")
    assert search_sessions(inst, "JuniperCottage") == []
    assert_erased_bytes(inst, "JuniperCottage", files=("sessions.sqlite3",))
    dense = StubDenseHook(record_docs=True)
    search_sessions(inst, "cabin address", semantic_hook=dense)
    assert all("JuniperCottage" not in d for _, d in dense.seen_docs)
    assert "JuniperCottage" not in json.dumps(search.recall(inst, "What is our cabin address?", mode="explicit_recall", scope="personal"))
    assert [m["content"] for m in _found_msgs(inst, f"codex:{sid_uuid}")] == ["Pick up fresh rosemary at the market"] and len(search_sessions(inst, "rosemary")) == 1

    import_session(inst, tmp_path, [{"id": "1", "role": "user", "content": "Our cabin address is JuniperCottage."}, {"id": "2", "role": "user", "content": "Pick up fresh rosemary at the market"}], session_id=sid_uuid, harness="codex")
    assert search_sessions(inst, "JuniperCottage") == []
    assert_erased_bytes(inst, "JuniperCottage", files=("sessions.sqlite3",))
    assert [m["content"] for m in _found_msgs(inst, f"codex:{sid_uuid}")] == ["Pick up fresh rosemary at the market"]


def test_p0_2_mixed_erased_turns_preserve_surviving_seqs_after_backup_restore_across_claude_codex_and_jsonl(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 26 P0-2: Forget #1 & #2, remove one externally, backup & restore -> survivors keep [3, 4] so forgetting #3 keeps Manor."""
    turns_full = [("u1", "Wi-Fi passphrase is WillowBrook91"), ("u2", "Gate entry pin is Alder4412"), ("u3", "My emergency contact is Gwendoline"), ("u4", "We booked dinner at Gwendoline Manor")]
    for mode in ("claude", "codex", "jsonl"):
        for variant, kept_idx in (("remove_t1_keep_t2", [1, 2, 3]), ("keep_t1_remove_t2", [0, 2, 3])):
            case = f"{mode}_{variant}"
            inst, croot, xroot = tmp_path / f"p26_bk_{case}", tmp_path / f"c_{case}", tmp_path / f"x_{case}"
            nat = "codex" if mode == "codex" else "claude"
            turns_part = [turns_full[i] for i in kept_idx]
            write_native_turns(nat, xroot if nat == "codex" else croot, "sess-gwen4", turns_full, filename="gwen4.jsonl")
            sid = f"{nat}:sess-gwen4"
            roots = harness_roots(tmp_path, claude=croot, codex=xroot)
            seed_rev_vault(
                rev_50e7ef3_src, inst, name="p26_bk", roots=roots,
                remembers=[_rem_sess("wifi.pass", "WillowBrook91", f"{sid}#1"), _rem_sess("gate.pin", "Alder4412", f"{sid}#2"), _rem_sess("emergency.contact", "Gwendoline", f"{sid}#3")],
            )
            assert ledger.forget(inst, "wifi.pass", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
            assert ledger.forget(inst, "gate.pin", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
            write_native_turns(nat, xroot if nat == "codex" else croot, "sess-gwen4", turns_part, filename="gwen4.jsonl")
            sync_sessions(inst, roots=roots)
            assert [m["seq"] for m in get_session(inst, sid)["item"]["messages"]] == [3, 4]

            bk_dir = tmp_path / f"bk_{case}"
            store.backup_instance(inst, bk_dir)
            restored = _extract_backup_vault(bk_dir, tmp_path / f"rest_{case}")
            if mode == "jsonl":
                import_session(restored, tmp_path, [{"id": u, "role": "user", "content": t} for u, t in turns_part], session_id="sess-gwen4", harness="claude")
            else:
                sync_sessions(restored, roots=roots)
            assert [(m["seq"], m["content"]) for m in _found_msgs(restored, sid)] == [(3, turns_full[2][1]), (4, turns_full[3][1])]

            fg3 = ledger.forget(restored, "emergency.contact", space="personal")
            assert fg3["erasure_proof"]["turns_scrubbed"] == 1 and fg3["erasure_proof"]["scrubbed_turn_ids"] == [f"{sid}#3"]
            assert [m["content"] for m in _found_msgs(restored, sid)] == [turns_full[3][1]]
            assert_erased_bytes(restored, "My emergency contact is Gwendoline", files=("sessions.sqlite3",))
            assert len(search_sessions(restored, "Gwendoline Manor")) == 1


def test_p0_3_fresh_v1_learning_alias_preserves_original_key_edit_protection(tmp_path: Path):
    """v1 Pass 26 P0-3: Learning alias 'b' after forgetting 'a' preserves edit suppression when 'a' returns with a period."""
    inst = make_vault(tmp_path, "p26_alias_edit")
    keep = {"id": "k", "role": "user", "content": "Pack extra blankets for the trip"}
    import_session(inst, tmp_path, [{"id": "a", "role": "user", "content": "Our cabin address is JuniperCottage"}, keep], session_id="cabin")
    ledger.remember(inst, **_rem_sess("cabin.address", "JuniperCottage", "import:cabin#1"))
    assert ledger.forget(inst, "cabin.address", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

    import_session(inst, tmp_path, [{"id": "b", "role": "user", "content": "Our cabin address is JuniperCottage"}, keep], session_id="cabin")
    assert search_sessions(inst, "JuniperCottage") == []
    assert_erased_bytes(inst, "JuniperCottage", files=("sessions.sqlite3",))

    import_session(inst, tmp_path, [{"id": "a", "role": "user", "content": "Our cabin address is JuniperCottage."}, keep], session_id="cabin")
    assert search_sessions(inst, "JuniperCottage") == []
    assert_erased_bytes(inst, "JuniperCottage", files=("sessions.sqlite3",))
    dense = StubDenseHook(record_docs=True)
    search_sessions(inst, "cabin address", semantic_hook=dense)
    assert all("JuniperCottage" not in d for _, d in dense.seen_docs)
    assert [m["content"] for m in _found_msgs(inst, "import:cabin")] == [keep["content"]]


def test_p0_1_v036_explicit_numeric_ids_preserve_edit_protection_on_upgrade_hermes_claude_and_codex(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 27 P0-1: Hermes/Claude/Codex explicit numeric IDs 401/402 retain in-place edit suppression after upgrade."""
    for harness in ("hermes", "claude", "codex"):
        inst = tmp_path / f"p27_num_{harness}"
        croot, xroot, hdb = tmp_path / f"c_{harness}", tmp_path / f"x_{harness}", tmp_path / f"h_{harness}.db"

        def _write_src(first_text: str) -> None:
            if harness == "hermes":
                _init_hermes_db(hdb, [(401, "user", first_text, 1756720810.0), (402, "user", "Pick up fresh basil on the way home", 1756720820.0)])
            else:
                write_native_turns(harness, croot if harness == "claude" else xroot, "cl-num" if harness == "claude" else "cx-num", [("401", first_text), ("402", "Pick up fresh basil on the way home")], filename="num.jsonl")

        _write_src("Locker combination is Birchwood401")
        sid = {"hermes": "hermes:h-num", "claude": "claude:cl-num", "codex": "codex:cx-num"}[harness]
        roots = harness_roots(tmp_path, claude=croot, codex=xroot, hermes_db=hdb)
        seed_rev_vault(rev_50e7ef3_src, inst, name="p27_n", roots=roots)

        ledger.remember(inst, **_rem_sess("locker.combo", "Birchwood401", f"{sid}#1"))
        assert ledger.forget(inst, "locker.combo", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        _write_src("Locker combination is Birchwood401.")
        sync_sessions(inst, roots=roots)
        assert search_sessions(inst, "Birchwood401") == []
        assert_erased_bytes(inst, "Birchwood401", files=("sessions.sqlite3",))
        assert [m["content"] for m in _found_msgs(inst, sid)] == ["Pick up fresh basil on the way home"]


def test_p0_2_v036_idless_codex_then_jsonl_forgetting_turn1_and_turn2_never_merges_tombstones(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 27 P0-2: Forgetting #1 then importing JSONL 1..4 then forgetting #2 keeps both erased on native sync & restore."""
    inst, xroot = tmp_path / "p27_codex_4", tmp_path / "codex4"
    sid_uuid = "22222222-3333-4444-5555-666666666666"
    sid = f"codex:{sid_uuid}"
    turns = ["Wi-Fi passphrase is WillowBrook91", "Gate entry pin is Alder4412", "My emergency contact is Gwendoline", "We booked dinner at Gwendoline Manor"]
    _write_codex_idless(xroot / "rollout.jsonl", sid_uuid, turns)
    roots = harness_roots(tmp_path, codex=xroot)
    seed_rev_vault(
        rev_50e7ef3_src, inst, name="p27_c4", roots=roots,
        remembers=[
            _rem_sess("wifi.pass", "WillowBrook91", f"{sid}#1"),
            _rem_sess("gate.pin", "Alder4412", f"{sid}#2"),
            _rem_sess("emergency.contact", "Gwendoline", f"{sid}#3"),
            _rem_sess("dinner.venue", "Gwendoline Manor", f"{sid}#4"),
        ],
    )
    assert ledger.forget(inst, "wifi.pass", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    import_session(inst, tmp_path, [{"id": str(i), "role": "user", "content": t} for i, t in enumerate(turns, start=1)], session_id=sid_uuid, harness="codex")
    assert [m["seq"] for m in get_session(inst, sid)["item"]["messages"]] == [2, 3, 4]
    assert ledger.forget(inst, "gate.pin", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

    bk_dir = tmp_path / "bk_p27_2"
    store.backup_instance(inst, bk_dir)

    sync_sessions(inst, roots=roots)
    assert search_sessions(inst, "WillowBrook91") == [] and search_sessions(inst, "Alder4412") == []
    assert_erased_bytes(inst, "WillowBrook91", files=("sessions.sqlite3",))
    assert_erased_bytes(inst, "Alder4412", files=("sessions.sqlite3",))
    assert [(m["seq"], m["content"]) for m in get_session(inst, sid)["item"]["messages"]] == [(3, turns[2]), (4, turns[3])]

    restored = _extract_backup_vault(bk_dir, tmp_path / "rest_p27_2")
    import_session(restored, tmp_path, [{"id": str(i), "role": "user", "content": turns[i - 1]} for i in (2, 3, 4)], session_id=sid_uuid, harness="codex")
    assert [(m["seq"], m["content"]) for m in get_session(restored, sid)["item"]["messages"]] == [(3, turns[2]), (4, turns[3])]
    fg3 = ledger.forget(restored, "emergency.contact", space="personal")
    assert fg3["erasure_proof"]["turns_scrubbed"] == 1 and fg3["erasure_proof"]["scrubbed_turn_ids"] == [f"{sid}#3"]
    assert_erased_bytes(restored, "My emergency contact is Gwendoline", files=("sessions.sqlite3",))
    assert [m["content"] for m in get_session(restored, sid)["item"]["messages"]] == [turns[3]]


def test_p0_3_edited_original_and_known_alias_together_are_both_physically_suppressed_jsonl_claude_codex(tmp_path: Path):
    """v1 Pass 27 P0-3: Both [b:X, a:X.] and [a:X., b:X] plus direct [c:X, a:X.] stay suppressed to 0 bytes across JSONL/Claude/Codex."""
    x_txt, k_txt = "Our cabin address is JuniperCottage", "Pack extra blankets for the trip"
    for mode in ("jsonl", "claude", "codex"):
        for order_name, pair_spec in (("alias_then_orig", [("b", x_txt), ("a", f"{x_txt}.")]), ("orig_then_alias", [("a", f"{x_txt}."), ("b", x_txt)])):
            case = f"{mode}_{order_name}"
            inst = make_vault(tmp_path, f"p27_ao_{case}")
            croot, xroot = tmp_path / f"c_{case}", tmp_path / f"x_{case}"
            roots = harness_roots(tmp_path, claude=croot, codex=xroot)
            sid = {"jsonl": "import:cabin", "claude": "claude:cabin", "codex": "codex:cabin"}[mode]

            def _ingest(entries: list[tuple[str, str]]) -> None:
                all_rows = [*entries, ("k", k_txt)]
                if mode == "jsonl":
                    import_session(inst, tmp_path, [{"id": m, "role": "user", "content": t} for m, t in all_rows], session_id="cabin")
                else:
                    write_native_turns(mode, croot if mode == "claude" else xroot, "cabin", all_rows, filename="cabin.jsonl")
                    sync_sessions(inst, roots=roots)

            _ingest([("a", x_txt)])
            ledger.remember(inst, **_rem_sess("cabin.address", "JuniperCottage", f"{sid}#1"))
            assert ledger.forget(inst, "cabin.address", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
            _ingest([("b", x_txt)])
            assert_erased_bytes(inst, "JuniperCottage", files=("sessions.sqlite3",))
            _ingest(pair_spec)
            assert_erased_bytes(inst, "JuniperCottage", files=("sessions.sqlite3",))
            assert search_sessions(inst, "JuniperCottage") == []
            dense = StubDenseHook(record_docs=True)
            search_sessions(inst, "cabin address", semantic_hook=dense)
            assert all("JuniperCottage" not in d for _, d in dense.seen_docs)
            assert [m["content"] for m in _found_msgs(inst, sid)] == [k_txt]
            assert len(search_sessions(inst, "blankets")) == 1
            assert len(sessions_query(inst, "SELECT content FROM messages ORDER BY seq")["rows"]) == 1

    inst_u = make_vault(tmp_path, "p27_unlearned_copy_and_edit")
    import_session(inst_u, tmp_path, [{"id": "a", "role": "user", "content": x_txt}, {"id": "k", "role": "user", "content": k_txt}], session_id="cabin")
    ledger.remember(inst_u, **_rem_sess("cabin.address", "JuniperCottage", "import:cabin#1"))
    assert ledger.forget(inst_u, "cabin.address", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    import_session(inst_u, tmp_path, [{"id": "c", "role": "user", "content": x_txt}, {"id": "a", "role": "user", "content": f"{x_txt}."}, {"id": "k", "role": "user", "content": k_txt}], session_id="cabin")
    assert_erased_bytes(inst_u, "JuniperCottage", files=("sessions.sqlite3",))
    assert search_sessions(inst_u, "JuniperCottage") == [] and [m["content"] for m in get_session(inst_u, "import:cabin")["item"]["messages"]] == [k_txt]


def test_p0_1_v036_numeric_zero_message_id_upgrade_suppresses_first_and_keeps_second(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 28 P0-1: Claude [0, 1] and Codex [0, 2] upgrade + forget #1 + sync (and in-place edit) keep #1 erased and #2 intact."""
    for harness, second_id, sid_raw in (("claude", 1, "cl-zero"), ("codex", 2, "cx-zero")):
        inst = tmp_path / f"p28_z_{harness}"
        croot, xroot = tmp_path / f"c_{harness}", tmp_path / f"x_{harness}"
        p = write_native_turns(harness, croot if harness == "claude" else xroot, sid_raw, [(0, "Secret gate code is CedarZero99"), (second_id, "Buy roasted almonds from the deli")], filename="zero.jsonl")
        sid = f"{harness}:{sid_raw}"
        roots = harness_roots(tmp_path, claude=croot, codex=xroot)
        seed_rev_vault(rev_50e7ef3_src, inst, name="p28_z", roots=roots, remembers=[_rem_sess("gate.code", "CedarZero99", f"{sid}#1")])

        assert ledger.forget(inst, "gate.code", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
        sync_sessions(inst, roots=roots)
        assert search_sessions(inst, "CedarZero99") == []
        assert_erased_bytes(inst, "CedarZero99", files=("sessions.sqlite3",))
        assert [m["content"] for m in _found_msgs(inst, sid)] == ["Buy roasted almonds from the deli"]

        p.write_text(p.read_text(encoding="utf-8").replace("CedarZero99", "CedarZero99."), encoding="utf-8")
        sync_sessions(inst, roots=roots)
        assert search_sessions(inst, "CedarZero99") == []
        assert_erased_bytes(inst, "CedarZero99", files=("sessions.sqlite3",))
        assert [m["content"] for m in _found_msgs(inst, sid)] == ["Buy roasted almonds from the deli"]


def test_p0_2_v036_renamed_transcript_before_forget_keeps_explicit_numeric_id_edit_protection(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 28 P0-2: Renaming Claude/Codex [1, 2] transcript before forgetting #1 preserves in-place edit suppression."""
    for harness, sid_raw in (("claude", "cl-ren"), ("codex", "cx-ren")):
        inst = tmp_path / f"p28_ren_{harness}"
        croot, xroot = tmp_path / f"c_{harness}", tmp_path / f"x_{harness}"
        root = croot if harness == "claude" else xroot
        orig = write_native_turns(harness, root, sid_raw, [("1", "Bike lock combination is MaplePin12"), ("2", "Bring lemon tart for dessert")], filename="orig.jsonl")
        renamed = orig.with_name("renamed.jsonl")
        sid = f"{harness}:{sid_raw}"
        roots = harness_roots(tmp_path, claude=croot, codex=xroot)
        seed_rev_vault(rev_50e7ef3_src, inst, name="p28_r", roots=roots, remembers=[_rem_sess("bike.combo", "MaplePin12", f"{sid}#1")])

        orig.rename(renamed)
        assert ledger.forget(inst, "bike.combo", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
        write_native_turns(harness, root, sid_raw, [("1", "Bike lock combination is MaplePin12."), ("2", "Bring lemon tart for dessert")], filename="renamed.jsonl")
        sync_sessions(inst, roots=roots)
        assert search_sessions(inst, "MaplePin12") == []
        assert_erased_bytes(inst, "MaplePin12", files=("sessions.sqlite3",))
        assert [m["content"] for m in _found_msgs(inst, sid)] == ["Bring lemon tart for dessert"]


def test_p0_3_restored_v036_archive_with_jsonl_alias_never_deletes_unrelated_turn_1(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 28 P0-3: Restored pre-forget v0.3.6 archive + JSONL alias '2' for #2 preserves unrelated #1 on import [1]."""
    inst, xroot = tmp_path / "p28_rest", tmp_path / "codex3"
    sid_uuid = "33333333-4444-5555-6666-777777777777"
    sid = f"codex:{sid_uuid}"
    _write_codex_idless(xroot / "rollout.jsonl", sid_uuid, ["Water the citrus trees on Sunday", "Safe combination is Obsidian77"])
    seed_rev_vault(rev_50e7ef3_src, inst, name="p28_r3", roots=harness_roots(tmp_path, codex=xroot), remembers=[_rem_sess("safe.combo", "Obsidian77", f"{sid}#2")])

    orig_arch = tmp_path / "orig_sessions.sqlite3"
    shutil.copy2(inst / "sessions.sqlite3", orig_arch)
    assert ledger.forget(inst, "safe.combo", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    import_session(inst, tmp_path, [{"id": "1", "role": "user", "content": "Water the citrus trees on Sunday"}, {"id": "2", "role": "user", "content": "Safe combination is Obsidian77"}], session_id=sid_uuid, harness="codex")

    bk_dir = tmp_path / "bk_p28_3"
    store.backup_instance(inst, bk_dir)
    restored = _extract_backup_vault(bk_dir, tmp_path / "rest_p28_3")
    shutil.copy2(orig_arch, restored / "sessions.sqlite3")

    import_session(restored, tmp_path, [{"id": "1", "role": "user", "content": "Water the citrus trees on Sunday"}], session_id=sid_uuid, harness="codex")
    assert search_sessions(restored, "Obsidian77") == []
    assert_erased_bytes(restored, "Obsidian77", files=("sessions.sqlite3",))
    assert [m["content"] for m in _found_msgs(restored, sid)] == ["Water the citrus trees on Sunday"]
    assert len(search_sessions(restored, "citrus trees")) == 1


def test_p0_4_duplicate_alias_suppression_preserves_legacy_seq_references_jsonl_claude_codex(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 28 P0-4: Forgetting #1 then ingesting [b:X, a:X., k, r] keeps seqs [2, 3] so forgetting #3 deletes r and preserves k."""
    orig = [("a", "Our cabin address is JuniperCottage"), ("k", "We visited Rosalind Gardens on Friday"), ("r", "The estate caretaker is Rosalind")]
    duped = [("b", "Our cabin address is JuniperCottage"), ("a", "Our cabin address is JuniperCottage."), orig[1], orig[2]]
    for mode in ("jsonl", "claude", "codex"):
        inst, croot, xroot = tmp_path / f"p28_seq_{mode}", tmp_path / f"c_{mode}", tmp_path / f"x_{mode}"
        nat = "codex" if mode == "codex" else "claude"
        write_native_turns(nat, xroot if nat == "codex" else croot, "ros", orig, filename="ros.jsonl")
        sid = f"{nat}:ros"
        roots = harness_roots(tmp_path, claude=croot, codex=xroot)
        seed_rev_vault(rev_50e7ef3_src, inst, name="p28_s", roots=roots, remembers=[_rem_sess("cabin.address", "JuniperCottage", f"{sid}#1"), _rem_sess("estate.caretaker", "Rosalind", f"{sid}#3")])
        assert ledger.forget(inst, "cabin.address", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        if mode == "jsonl":
            import_session(inst, tmp_path, [{"id": m, "role": "user", "content": t} for m, t in duped], session_id="ros", harness="claude")
        else:
            write_native_turns(nat, xroot if nat == "codex" else croot, "ros", duped, filename="ros.jsonl")
            sync_sessions(inst, roots=roots)

        assert_erased_bytes(inst, "JuniperCottage", files=("sessions.sqlite3",))
        assert [(m["seq"], m["content"]) for m in get_session(inst, sid)["item"]["messages"]] == [(2, orig[1][1]), (3, orig[2][1])]
        fg3 = ledger.forget(inst, "estate.caretaker", space="personal")
        assert fg3["erasure_proof"]["turns_scrubbed"] == 1 and fg3["erasure_proof"]["scrubbed_turn_ids"] == [f"{sid}#3"]
        assert_erased_bytes(inst, "The estate caretaker is Rosalind", files=("sessions.sqlite3",))
        assert [m["content"] for m in get_session(inst, sid)["item"]["messages"]] == [orig[1][1]]


def test_p1_5_v036_identical_idless_turns_preserve_exact_identity_on_forget_second_then_sync_then_forget_first(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 28 P1-5: Identical timestamp-distinct ID-less twins: forget #2, sync -> #1 survives; then forget #1 -> 0 bytes."""
    ts1, ts2, same = "2026-09-01T10:01:00Z", "2026-09-01T10:05:00Z", "Confirm courier pickup at Harbourside42"
    for harness, sid_raw in (("claude", "cl-dup"), ("codex", "cx-dup")):
        inst, croot, xroot = tmp_path / f"p28_dup_{harness}", tmp_path / f"c_{harness}", tmp_path / f"x_{harness}"
        if harness == "claude":
            write_jsonl(croot / "-tmp-c" / "dup.jsonl", [{"type": "user", "sessionId": sid_raw, "timestamp": t, "cwd": "/tmp/c", "message": {"role": "user", "content": same}} for t in (ts1, ts2)])
        else:
            _write_codex_idless(xroot / "dup.jsonl", sid_raw, [same, same], timestamps=[ts1, ts2])
        sid = f"{harness}:{sid_raw}"
        roots = harness_roots(tmp_path, claude=croot, codex=xroot)
        seed_rev_vault(rev_50e7ef3_src, inst, name="p28_d", roots=roots, remembers=[_rem_sess("pickup.first", "Harbourside42", f"{sid}#1"), _rem_sess("pickup.second", "Harbourside42", f"{sid}#2")])

        before = get_session(inst, sid)["item"]["messages"]
        assert len(before) == 2 and before[0]["timestamp"] < before[1]["timestamp"]
        first_ts = before[0]["timestamp"]

        fg2 = ledger.forget(inst, "pickup.second", space="personal")
        assert fg2["erasure_proof"]["turns_scrubbed"] == 1 and fg2["erasure_proof"]["scrubbed_turn_ids"] == [f"{sid}#2"]
        sync_sessions(inst, roots=roots)
        mid = get_session(inst, sid)["item"]["messages"]
        assert len(mid) == 1 and mid[0]["seq"] == 1 and mid[0]["timestamp"] == first_ts

        fg1 = ledger.forget(inst, "pickup.first", space="personal")
        assert fg1["erasure_proof"]["turns_scrubbed"] == 1 and fg1["erasure_proof"]["verified_zero_bytes"] is True
        assert search_sessions(inst, "Harbourside42") == []
        assert_erased_bytes(inst, "Harbourside42", files=("sessions.sqlite3",))
