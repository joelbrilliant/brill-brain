"""Regression tests for v0.3.6 offline/renamed/prepended/duplicate-ID upgrades and timestamped twins (v1 Passes 29–31).

Consolidates v0.3.6 upgrade & twin identity tests from former test_v1_pass{29,30,31}_hardening.py
preserving every test function name, Pass/finding ID, and assertion.
"""
from __future__ import annotations

from pathlib import Path
import shutil

from _helpers import (
    assert_erased_bytes,
    harness_roots,
    import_session,
    make_vault,
    seed_rev_vault,
    write_jsonl,
    write_native_turns,
)
from brill_brain import ledger
from brill_brain.sessions.store import (
    get_session,
    import_sessions_jsonl,
    search_sessions,
    sessions_query,
    sync_sessions,
)


def _rem_sess(key: str, value: str, loc: str) -> dict:
    return {"key": key, "value": value, "space": "personal", "confirmed": True, "source_kind": "session", "source_location": loc}


def _found_msgs(inst: Path, sid: str) -> list[dict]:
    gs = get_session(inst, sid)
    assert gs["found"] is True, f"expected session {sid} to be found"
    return gs["item"]["messages"]


def _write_claude_idless(path: Path, sid: str, items: list[tuple[object, str]]) -> Path:
    rows = [{"type": "user", "sessionId": sid, "timestamp": ts, "cwd": "/tmp/c", "message": {"role": "user", "content": txt}} for ts, txt in items]
    return write_jsonl(path, rows)


def _write_ag_turns(ag_root: Path, cid: str, rows: list[dict]) -> Path:
    return write_jsonl(ag_root / cid / ".system_generated" / "logs" / "transcript_full.jsonl", rows)


def test_p0_1_v036_numeric_zero_edited_before_forget_stays_suppressed_on_sync(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 29 P0-1: Editing Claude [0, 1] / Codex [0, 2] before forgetting #1 stays erased after sync."""
    for harness, second_id, sid_raw in (("claude", 1, "cl-zed"), ("codex", 2, "cx-zed")):
        inst, croot, xroot = tmp_path / f"p29_z_ed_{harness}", tmp_path / f"c_{harness}", tmp_path / f"x_{harness}"
        p = write_native_turns(harness, croot if harness == "claude" else xroot, sid_raw, [(0, "Our cabin address is JuniperCottage"), (second_id, "Pick up sourdough from the bakery")], filename="zero_ed.jsonl")
        sid = f"{harness}:{sid_raw}"
        roots = harness_roots(tmp_path, claude=croot, codex=xroot)
        seed_rev_vault(rev_50e7ef3_src, inst, name="p29_z", roots=roots, remembers=[_rem_sess("cabin.address", "JuniperCottage", f"{sid}#1")])

        p.write_text(p.read_text(encoding="utf-8").replace("JuniperCottage", "JuniperCottage."), encoding="utf-8")
        assert ledger.forget(inst, "cabin.address", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
        sync_sessions(inst, roots=roots)
        assert search_sessions(inst, "JuniperCottage") == []
        assert_erased_bytes(inst, "JuniperCottage", files=("sessions.sqlite3",))
        assert [m["content"] for m in _found_msgs(inst, sid)] == ["Pick up sourdough from the bakery"]


def test_p0_2_v036_renamed_codex_payload_session_id_with_explicit_2_3_keeps_edit_protection(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 29 P0-2: Codex session_meta.payload.session_id with explicit IDs [2, 3] renamed before forget stays erased after edit."""
    inst, xroot = tmp_path / "p29_cx_sid", tmp_path / "x_sid"
    orig, renamed = xroot / "orig.jsonl", xroot / "renamed.jsonl"

    def _write(dest: Path, first_text: str) -> None:
        write_jsonl(dest, [
            {"type": "session_meta", "timestamp": "2026-09-01T10:00:00Z", "payload": {"session_id": "cx-meta-sid", "cwd": "/tmp/x", "timestamp": "2026-09-01T10:00:00Z"}},
            {"type": "response_item", "timestamp": "2026-09-01T10:01:00Z", "payload": {"type": "message", "id": "2", "role": "user", "content": [{"type": "input_text", "text": first_text}]}},
            {"type": "response_item", "timestamp": "2026-09-01T10:02:00Z", "payload": {"type": "message", "id": "3", "role": "user", "content": [{"type": "input_text", "text": "Water the indoor ferns"}]}},
        ])

    _write(orig, "Storage locker code is TimberLock23")
    roots = harness_roots(tmp_path, codex=xroot)
    seed_rev_vault(rev_50e7ef3_src, inst, name="p29_cx", roots=roots, remembers=[_rem_sess("locker.code", "TimberLock23", "codex:cx-meta-sid#1")])

    orig.rename(renamed)
    assert ledger.forget(inst, "locker.code", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    _write(renamed, "Storage locker code is TimberLock23.")
    sync_sessions(inst, roots=roots)
    assert search_sessions(inst, "TimberLock23") == []
    assert_erased_bytes(inst, "TimberLock23", files=("sessions.sqlite3",))
    assert [m["content"] for m in get_session(inst, "codex:cx-meta-sid")["item"]["messages"]] == ["Water the indoor ferns"]


def test_p0_3_offline_v036_claude_archive_and_offline_zero_one_preserve_innocent_turns(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 29 P0-3: (a) Offline ID-less Claude archive with alias '1' for #2 preserves #1; (b) offline Claude [0, 1] preserves #2."""
    inst_a, croot_a = tmp_path / "p29_off_a", tmp_path / "ca"
    p_a = _write_claude_idless(croot_a / "-tmp-c" / "idless.jsonl", "cl-off-a", [("2026-09-01T10:01:00Z", "Plant lavender along the driveway"), ("2026-09-01T10:02:00Z", "Alarm code is Quartz881")])
    seed_rev_vault(rev_50e7ef3_src, inst_a, name="p29_oa", roots=harness_roots(tmp_path, claude=croot_a), remembers=[_rem_sess("alarm.code", "Quartz881", "claude:cl-off-a#2")])
    orig_arch = tmp_path / "orig_a_sessions.sqlite3"
    shutil.copy2(inst_a / "sessions.sqlite3", orig_arch)

    assert ledger.forget(inst_a, "alarm.code", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    import_session(inst_a, tmp_path, [{"id": "1", "role": "user", "content": "Alarm code is Quartz881"}, {"id": "9", "role": "user", "content": "Plant lavender along the driveway"}], session_id="cl-off-a", harness="claude")
    shutil.copy2(orig_arch, inst_a / "sessions.sqlite3")
    p_a.unlink()
    import_session(inst_a, tmp_path, [{"id": "o1", "role": "user", "content": "Unrelated grocery note"}], session_id="other", started_at="2026-09-02T10:00:00Z")
    assert search_sessions(inst_a, "Quartz881") == []
    assert_erased_bytes(inst_a, "Quartz881", files=("sessions.sqlite3",))
    assert [m["content"] for m in _found_msgs(inst_a, "claude:cl-off-a")] == ["Plant lavender along the driveway"]

    inst_b, croot_b = tmp_path / "p29_off_b", tmp_path / "cb"
    p_b = write_native_turns("claude", croot_b, "cl-off-b", [(0, "Vault cipher is CobaltZero0"), (1, "Reserve ferry tickets for Saturday")], filename="zero_off.jsonl")
    raw_b = p_b.read_text(encoding="utf-8")
    roots_b = harness_roots(tmp_path, claude=croot_b)
    seed_rev_vault(rev_50e7ef3_src, inst_b, name="p29_ob", roots=roots_b, remembers=[_rem_sess("vault.cipher", "CobaltZero0", "claude:cl-off-b#1")])
    p_b.unlink()
    assert ledger.forget(inst_b, "vault.cipher", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    p_b.write_text(raw_b, encoding="utf-8")
    sync_sessions(inst_b, roots=roots_b)
    assert search_sessions(inst_b, "CobaltZero0") == []
    assert_erased_bytes(inst_b, "CobaltZero0", files=("sessions.sqlite3",))
    assert [m["content"] for m in _found_msgs(inst_b, "claude:cl-off-b")] == ["Reserve ferry tickets for Saturday"]


def test_p0_4_prepended_duplicate_alias_preserves_earlier_legacy_seq_references(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 29 P0-4: Forget #3, ingest [b:X, k, r, a:X.], forget #2 -> deletes r and preserves k across JSONL/Claude/Codex."""
    orig = [("k", "We visited Rosalind Gardens on Friday"), ("r", "The estate caretaker is Rosalind"), ("a", "Our cabin address is JuniperCottage")]
    prep = [("b", "Our cabin address is JuniperCottage"), orig[0], orig[1], ("a", "Our cabin address is JuniperCottage.")]
    for mode in ("jsonl", "claude", "codex"):
        inst, croot, xroot = tmp_path / f"p29_prep_{mode}", tmp_path / f"c_{mode}", tmp_path / f"x_{mode}"
        nat = "codex" if mode == "codex" else "claude"
        write_native_turns(nat, xroot if nat == "codex" else croot, "ros2", orig, filename="ros2.jsonl")
        sid = f"{nat}:ros2"
        roots = harness_roots(tmp_path, claude=croot, codex=xroot)
        seed_rev_vault(rev_50e7ef3_src, inst, name="p29_p", roots=roots, remembers=[_rem_sess("estate.caretaker", "Rosalind", f"{sid}#2"), _rem_sess("cabin.address", "JuniperCottage", f"{sid}#3")])
        assert ledger.forget(inst, "cabin.address", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        if mode == "jsonl":
            import_session(inst, tmp_path, [{"id": m, "role": "user", "content": t} for m, t in prep], session_id="ros2", harness="claude")
        else:
            write_native_turns(nat, xroot if nat == "codex" else croot, "ros2", prep, filename="ros2.jsonl")
            sync_sessions(inst, roots=roots)

        assert_erased_bytes(inst, "JuniperCottage", files=("sessions.sqlite3",))
        assert [(m["seq"], m["content"]) for m in get_session(inst, sid)["item"]["messages"]] == [(1, orig[0][1]), (2, orig[1][1])]
        fg2 = ledger.forget(inst, "estate.caretaker", space="personal")
        assert fg2["erasure_proof"]["turns_scrubbed"] == 1 and fg2["erasure_proof"]["scrubbed_turn_ids"] == [f"{sid}#2"]
        assert_erased_bytes(inst, "The estate caretaker is Rosalind", files=("sessions.sqlite3",))
        assert [m["content"] for m in get_session(inst, sid)["item"]["messages"]] == [orig[0][1]]


def test_p0_5_v036_duplicate_explicit_ids_before_first_v1_sync_preserve_second_turn(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 29 P0-5: Promoting & forgetting #1 of [dup:X, dup:Y] before first v1 sync preserves #2."""
    inst, croot = tmp_path / "p29_dup_exp", tmp_path / "c_dup"
    write_native_turns("claude", croot, "cl-dup-exp", [("dup", "Private code is SilverPine7"), ("dup", "Buy espresso beans tomorrow")], filename="dup_exp.jsonl")
    roots = harness_roots(tmp_path, claude=croot)
    seed_rev_vault(rev_50e7ef3_src, inst, name="p29_de", roots=roots)

    ledger.remember(inst, **_rem_sess("private.code", "SilverPine7", "claude:cl-dup-exp#1"))
    fg = ledger.forget(inst, "private.code", space="personal")
    assert fg["erasure_proof"]["verified_zero_bytes"] is True and fg["erasure_proof"]["turns_scrubbed"] == 1
    assert_erased_bytes(inst, "SilverPine7", files=("sessions.sqlite3",))
    assert [m["content"] for m in get_session(inst, "claude:cl-dup-exp")["item"]["messages"]] == ["Buy espresso beans tomorrow"]

    sync_sessions(inst, roots=roots)
    assert_erased_bytes(inst, "SilverPine7", files=("sessions.sqlite3",))
    assert [m["content"] for m in get_session(inst, "claude:cl-dup-exp")["item"]["messages"]] == ["Buy espresso beans tomorrow"]


def test_p1_6_mixed_missing_and_zero_identical_turns_preserve_exact_timestamp_identity(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 29 P1-6: Identical timestamp-distinct turns [missing, 0]: forget #2 -> #1 survives."""
    inst, croot = tmp_path / "p29_mix_0", tmp_path / "c_mix"
    same = "Confirm courier drop at Bayside99"
    write_jsonl(croot / "-tmp-c" / "mix0.jsonl", [
        {"type": "user", "sessionId": "cl-mix0", "timestamp": "2026-09-01T10:01:00Z", "cwd": "/tmp/c", "message": {"role": "user", "content": same}},
        {"type": "user", "sessionId": "cl-mix0", "uuid": 0, "timestamp": "2026-09-01T10:05:00Z", "cwd": "/tmp/c", "message": {"role": "user", "content": same}},
    ])
    roots = harness_roots(tmp_path, claude=croot)
    seed_rev_vault(rev_50e7ef3_src, inst, name="p29_m0", roots=roots, remembers=[_rem_sess("drop.second", "Bayside99", "claude:cl-mix0#2")])
    before = get_session(inst, "claude:cl-mix0")["item"]["messages"]
    first_ts = before[0]["timestamp"]
    assert first_ts < before[1]["timestamp"]
    assert ledger.forget(inst, "drop.second", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
    sync_sessions(inst, roots=roots)
    after = get_session(inst, "claude:cl-mix0")["item"]["messages"]
    assert len(after) == 1 and after[0]["timestamp"] == first_ts


def test_p1_7_idless_timestamp_distinct_twins_preserve_identity_after_external_removal_fresh_and_upgraded(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 29 P1-7: Fresh & v0.3.6 ID-less timestamp-distinct twins keep exact identity after removing #1 externally."""
    ts1, ts2, same = "2026-09-01T10:01:00Z", "2026-09-01T10:05:00Z", "Confirm ferry berth at Docklands77"
    for kind in ("fresh_v1", "upgraded_v036"):
        for forget_which in ("forget_2", "forget_1"):
            case = f"{kind}_{forget_which}"
            inst, croot = tmp_path / f"p29_tw_{case}", tmp_path / f"c_{case}"
            p = croot / "-tmp-c" / "twins.jsonl"
            roots = harness_roots(tmp_path, claude=croot)
            _write_claude_idless(p, "cl-twins", [(ts1, same), (ts2, same)])
            target_seq = 2 if forget_which == "forget_2" else 1
            if kind == "fresh_v1":
                make_vault(tmp_path, f"p29_tw_{case}")
                sync_sessions(inst, roots=roots)
                ledger.remember(inst, **_rem_sess("ferry.berth", "Docklands77", f"claude:cl-twins#{target_seq}"))
            else:
                seed_rev_vault(rev_50e7ef3_src, inst, name="p29_tw", roots=roots, remembers=[_rem_sess("ferry.berth", "Docklands77", f"claude:cl-twins#{target_seq}")])

            second_ts = get_session(inst, "claude:cl-twins")["item"]["messages"][1]["timestamp"]
            assert ledger.forget(inst, "ferry.berth", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
            _write_claude_idless(p, "cl-twins", [(ts2, same)])
            sync_sessions(inst, roots=roots)
            if forget_which == "forget_2":
                assert search_sessions(inst, "Docklands77") == [] and get_session(inst, "claude:cl-twins")["found"] is False
                assert b"Docklands77" not in (inst / "sessions.sqlite3").read_bytes()
            else:
                msgs = _found_msgs(inst, "claude:cl-twins")
                assert len(msgs) == 1 and msgs[0]["timestamp"] == second_ts


def test_p0_1_prepended_new_turn_never_shifts_legacy_seq_forget_onto_wrong_turn(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 30 P0-1: Prepended edited turn preserves survivor seqs [1, 2] across Claude/Codex/JSONL and paraphrased linked/matching."""
    orig = [("k", "We visited Rosemary Gardens on Sunday"), ("r", "The estate caretaker is Rosemary"), ("a", "Gate code is Marigold780")]
    new_entries = [("b", "Gate code is Marigold780."), *orig]
    for mode in ("jsonl", "claude", "codex"):
        inst, croot, xroot = tmp_path / f"p30_p1_{mode}", tmp_path / f"c_{mode}", tmp_path / f"x_{mode}"
        nat = "codex" if mode == "codex" else "claude"
        write_native_turns(nat, xroot if nat == "codex" else croot, "rosemary", orig, filename="rosemary.jsonl")
        sid = f"{nat}:rosemary"
        roots = harness_roots(tmp_path, claude=croot, codex=xroot)
        seed_rev_vault(rev_50e7ef3_src, inst, name="p30_1", roots=roots, remembers=[_rem_sess("estate.caretaker", "Rosemary", f"{sid}#2"), _rem_sess("gate.code", "Marigold780", f"{sid}#3")])
        assert ledger.forget(inst, "gate.code", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        if mode == "jsonl":
            import_session(inst, tmp_path, [{"id": m, "role": "user", "content": t} for m, t in new_entries], session_id="rosemary", harness="claude")
        else:
            write_native_turns(nat, xroot if nat == "codex" else croot, "rosemary", new_entries, filename="rosemary.jsonl")
            sync_sessions(inst, roots=roots)

        assert [m["seq"] for m in get_session(inst, sid)["item"]["messages"]] == [1, 2]
        assert ledger.forget(inst, "estate.caretaker", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
        assert_erased_bytes(inst, "The estate caretaker is Rosemary", files=("sessions.sqlite3",))
        surv = [m["content"] for m in get_session(inst, sid)["item"]["messages"]]
        assert orig[0][1] in surv and orig[1][1] not in surv

    for purge_mode in ("linked", "matching"):
        inst_p, croot_p = tmp_path / f"p30_p1_para_{purge_mode}", tmp_path / f"c_para_{purge_mode}"
        write_native_turns("claude", croot_p, "rosemary", orig, filename="rosemary.jsonl")
        roots_p = harness_roots(tmp_path, claude=croot_p)
        seed_rev_vault(rev_50e7ef3_src, inst_p, name="p30_para", roots=roots_p, remembers=[_rem_sess("estate.caretaker", "Primary liaison", "claude:rosemary#2"), _rem_sess("gate.code", "Marigold780", "claude:rosemary#3")])
        assert ledger.forget(inst_p, "gate.code", space="personal", purge_sessions=purge_mode)["erasure_proof"]["verified_zero_bytes"] is True
        write_native_turns("claude", croot_p, "rosemary", new_entries, filename="rosemary.jsonl")
        sync_sessions(inst_p, roots=roots_p)
        assert [(m["seq"], m["content"]) for m in get_session(inst_p, "claude:rosemary")["item"]["messages"]] == [(1, orig[0][1]), (2, orig[1][1])]


def test_p0_2_restored_v036_numeric_id_archive_purges_pre_edit_original(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 30 P0-2: Restored pre-edit v0.3.6 archive [401, 402] purges original 401 on unrelated import."""
    inst, croot = tmp_path / "p30_num_rest", tmp_path / "c_nr"
    write_native_turns("claude", croot, "cl-401", [("401", "Security code is Cobalt401"), ("402", "Pack extra walking socks")], filename="num.jsonl")
    roots = harness_roots(tmp_path, claude=croot)
    seed_rev_vault(rev_50e7ef3_src, inst, name="p30_2", roots=roots)
    orig_arch = tmp_path / "orig_401.sqlite3"
    shutil.copy2(inst / "sessions.sqlite3", orig_arch)

    write_native_turns("claude", croot, "cl-401", [("401", "Security code is Cobalt401."), ("402", "Pack extra walking socks")], filename="num.jsonl")
    sync_sessions(inst, roots=roots)
    ledger.remember(inst, **_rem_sess("sec.code", "Cobalt401", "claude:cl-401#1"))
    assert ledger.forget(inst, "sec.code", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

    shutil.copy2(orig_arch, inst / "sessions.sqlite3")
    import_session(inst, tmp_path, [{"id": "o1", "role": "user", "content": "Unrelated dinner note"}], session_id="other", started_at="2026-09-02T10:00:00Z")
    assert search_sessions(inst, "Cobalt401") == []
    assert_erased_bytes(inst, "Cobalt401", files=("sessions.sqlite3",))
    assert [m["content"] for m in get_session(inst, "claude:cl-401")["item"]["messages"]] == ["Pack extra walking socks"]


def test_p0_3_offline_v036_zero_id_restored_with_period_stays_suppressed(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 30 P0-3: Offline Claude [0, 1] / Codex [0, 2] restored with period on #1 stays suppressed on sync."""
    for harness, second_id, sid_raw in (("claude", 1, "cl-zoff"), ("codex", 2, "cx-zoff")):
        inst, croot, xroot = tmp_path / f"p30_off0_{harness}", tmp_path / f"c_{harness}", tmp_path / f"x_{harness}"
        p = write_native_turns(harness, croot if harness == "claude" else xroot, sid_raw, [(0, "Our cabin address is JuniperCottage"), (second_id, "Bring fresh sourdough")], filename="z.jsonl")
        raw = p.read_text(encoding="utf-8")
        sid = f"{harness}:{sid_raw}"
        roots = harness_roots(tmp_path, claude=croot, codex=xroot)
        seed_rev_vault(rev_50e7ef3_src, inst, name="p30_3", roots=roots, remembers=[_rem_sess("cabin.address", "JuniperCottage", f"{sid}#1")])

        p.unlink()
        assert ledger.forget(inst, "cabin.address", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
        p.write_text(raw.replace("JuniperCottage", "JuniperCottage."), encoding="utf-8")
        sync_sessions(inst, roots=roots)
        assert search_sessions(inst, "JuniperCottage") == []
        assert_erased_bytes(inst, "JuniperCottage", files=("sessions.sqlite3",))
        assert [m["content"] for m in get_session(inst, sid)["item"]["messages"]] == ["Bring fresh sourdough"]


def test_p0_4_offline_idless_claude_forget_1_then_import_2_under_jsonl_id_1_preserves_2(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 30 P0-4: Offline ID-less Claude forget #1 then import innocent #2 under JSONL id='1' preserves #2."""
    inst, croot = tmp_path / "p30_off_cl", tmp_path / "c_off_cl"
    p = _write_claude_idless(croot / "-tmp-c" / "idless.jsonl", "cl-idless-off", [("2026-09-01T10:01:00Z", "Secret token is Emerald901"), ("2026-09-01T10:02:00Z", "Pick up mint leaves from the market")])
    seed_rev_vault(rev_50e7ef3_src, inst, name="p30_4", roots=harness_roots(tmp_path, claude=croot), remembers=[_rem_sess("sec.tok", "Emerald901", "claude:cl-idless-off#1")])
    p.unlink()
    assert ledger.forget(inst, "sec.tok", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    import_session(inst, tmp_path, [{"id": "1", "role": "user", "content": "Pick up mint leaves from the market"}], session_id="cl-idless-off", harness="claude")
    assert [m["content"] for m in _found_msgs(inst, "claude:cl-idless-off")] == ["Pick up mint leaves from the market"]


def test_p0_5_fresh_v1_missing_id_and_dup_id_period_edits_before_and_after_forget(tmp_path: Path):
    """v1 Pass 30 P0-5: Missing-ID and duplicate-ID period edits stay linked before forget and suppressed after forget."""
    for kind in ("missing_id", "dup_id"):
        for timing in ("before_forget", "after_forget"):
            inst = make_vault(tmp_path, f"p30_ed_{kind}_{timing}")

            def _msgs(first_txt: str) -> list[dict]:
                base = [{"role": "user", "content": first_txt, "timestamp": "2026-09-01T10:01:00Z"}, {"role": "user", "content": "Bring camping chairs", "timestamp": "2026-09-01T10:02:00Z"}]
                if kind == "dup_id":
                    for m in base:
                        m["id"] = "dup"
                return base

            import_session(inst, tmp_path, _msgs("Our cabin address is JuniperCottage"), session_id="s5")
            ledger.remember(inst, **_rem_sess("cabin.address", "JuniperCottage", "import:s5#1"))
            if timing == "before_forget":
                import_session(inst, tmp_path, _msgs("Our cabin address is JuniperCottage."), session_id="s5")
                fg = ledger.forget(inst, "cabin.address", space="personal")
                assert fg["erasure_proof"]["turns_scrubbed"] == 1 and fg["erasure_proof"]["verified_zero_bytes"] is True
            else:
                fg = ledger.forget(inst, "cabin.address", space="personal")
                assert fg["erasure_proof"]["turns_scrubbed"] == 1 and fg["erasure_proof"]["verified_zero_bytes"] is True
                import_session(inst, tmp_path, _msgs("Our cabin address is JuniperCottage."), session_id="s5")
            assert search_sessions(inst, "JuniperCottage") == []
            assert_erased_bytes(inst, "JuniperCottage", files=("sessions.sqlite3",))
            assert [m["content"] for m in get_session(inst, "import:s5")["item"]["messages"]] == ["Bring camping chairs"]


def test_p1_6_identical_zero_one_claude_twins_edit_first_before_forget_keeps_second(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 30 P1-6: Identical [0, 1] Claude twins edited on #1 before forget keep #2 intact and #1 erased."""
    inst, croot = tmp_path / "p30_tw01", tmp_path / "c_tw01"
    same = "Harbour pass is Sapphire66"
    ts = ["2026-09-01T10:01:00Z", "2026-09-01T10:05:00Z"]
    write_native_turns("claude", croot, "cl-tw01", [(0, same), (1, same)], filename="tw01.jsonl", timestamps=ts)
    roots = harness_roots(tmp_path, claude=croot)
    seed_rev_vault(rev_50e7ef3_src, inst, name="p30_6", roots=roots, remembers=[_rem_sess("pass.first", "Sapphire66", "claude:cl-tw01#1")])
    second_ts = get_session(inst, "claude:cl-tw01")["item"]["messages"][1]["timestamp"]

    write_native_turns("claude", croot, "cl-tw01", [(0, "Harbour pass is Sapphire66 updated"), (1, same)], filename="tw01.jsonl", timestamps=ts)
    assert ledger.forget(inst, "pass.first", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
    sync_sessions(inst, roots=roots)
    msgs = get_session(inst, "claude:cl-tw01")["item"]["messages"]
    assert len(msgs) == 1 and msgs[0]["content"] == same and msgs[0]["timestamp"] == second_ts
    assert_erased_bytes(inst, "Sapphire66 updated", files=("sessions.sqlite3",))


def test_p1_7_millisecond_and_antigravity_created_at_twins_preserve_first_on_forget_second(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 30 P1-7: Claude millisecond timestamps and Antigravity created_at twins preserve #1 when forgetting #2."""
    same = "Confirm dock arrival at Marina70"
    inst_ms, croot = tmp_path / "p30_ms", tmp_path / "c_ms"
    _write_claude_idless(croot / "-tmp-c" / "ms.jsonl", "cl-ms", [(1756720860000, same), (1756721100000, same)])
    roots_ms = harness_roots(tmp_path, claude=croot)
    seed_rev_vault(rev_50e7ef3_src, inst_ms, name="p30_ms", roots=roots_ms, remembers=[_rem_sess("dock.second", "Marina70", "claude:cl-ms#2")])
    assert ledger.forget(inst_ms, "dock.second", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
    sync_sessions(inst_ms, roots=roots_ms)
    after_ms = get_session(inst_ms, "claude:cl-ms")["item"]["messages"]
    assert len(after_ms) == 1 and after_ms[0]["timestamp"] == 1756720860.0

    inst_ag, ag_root = tmp_path / "p30_ag", tmp_path / "ag_root"
    _write_ag_turns(ag_root, "conv-ag7", [{"type": "USER_INPUT", "content": same, "created_at": "2026-09-01T10:01:00Z"}, {"type": "USER_INPUT", "content": same, "created_at": "2026-09-01T10:05:00Z"}])
    roots_ag = harness_roots(tmp_path, antigravity=ag_root)
    seed_rev_vault(rev_50e7ef3_src, inst_ag, name="p30_ag", roots=roots_ag, remembers=[_rem_sess("dock.second", "Marina70", "antigravity:conv-ag7#2")])
    first_ag_ts = get_session(inst_ag, "antigravity:conv-ag7")["item"]["messages"][0]["timestamp"]
    assert ledger.forget(inst_ag, "dock.second", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
    sync_sessions(inst_ag, roots=roots_ag)
    after_ag = get_session(inst_ag, "antigravity:conv-ag7")["item"]["messages"]
    assert len(after_ag) == 1 and after_ag[0]["timestamp"] == first_ag_ts


def test_p1_8_duplicate_explicit_id_identical_twins_preserve_survivor_after_external_removal(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 30 P1-8: Fresh JSONL & upgraded Claude identical 'dup' twins keep #2 when #1 is forgotten and removed."""
    same, ts = "Pickup voucher is Cypress88", ["2026-09-01T10:01:00Z", "2026-09-01T10:05:00Z"]
    inst_j = make_vault(tmp_path, "p30_dup_j")
    import_session(inst_j, tmp_path, [{"id": "dup", "role": "user", "content": same, "timestamp": t} for t in ts], session_id="dj")
    ledger.remember(inst_j, **_rem_sess("vouch.one", "Cypress88", "import:dj#1"))
    assert ledger.forget(inst_j, "vouch.one", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
    import_session(inst_j, tmp_path, [{"id": "dup", "role": "user", "content": same, "timestamp": ts[1]}], session_id="dj")
    assert [m["content"] for m in _found_msgs(inst_j, "import:dj")] == [same]

    inst_c, croot = tmp_path / "p30_dup_c", tmp_path / "c_dupc"
    write_native_turns("claude", croot, "cl-dupc", [("dup", same), ("dup", same)], filename="dupc.jsonl", timestamps=ts)
    roots_c = harness_roots(tmp_path, claude=croot)
    seed_rev_vault(rev_50e7ef3_src, inst_c, name="p30_dc", roots=roots_c, remembers=[_rem_sess("vouch.one", "Cypress88", "claude:cl-dupc#1")])
    assert ledger.forget(inst_c, "vouch.one", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
    write_native_turns("claude", croot, "cl-dupc", [("dup", same)], filename="dupc.jsonl", timestamps=[ts[1]])
    sync_sessions(inst_c, roots=roots_c)
    assert [m["content"] for m in _found_msgs(inst_c, "claude:cl-dupc")] == [same]


def test_p30_bonus_grok_explicit_id_upgrade_preserves_edit_protection(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 30 Bonus: v0.3.6 Grok explicit numeric id=0 keeps edit protection across sync."""
    inst, groot = tmp_path / "p30_grk", tmp_path / "grk_root"
    gf = groot / "g-exp" / "chat_history.jsonl"
    write_jsonl(gf, [{"id": 0, "type": "user", "content": "Secret lodge is CedarPoint77"}, {"id": 1, "type": "user", "content": "Pack waterproof matches"}])
    roots = harness_roots(tmp_path, grok=groot)
    seed_rev_vault(rev_50e7ef3_src, inst, name="p30_grk", roots=roots, remembers=[_rem_sess("lodge.name", "CedarPoint77", "grok:g-exp#1")])
    assert ledger.forget(inst, "lodge.name", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    write_jsonl(gf, [{"id": 0, "type": "user", "content": "Secret lodge is CedarPoint77 revised"}, {"id": 1, "type": "user", "content": "Pack waterproof matches"}])
    sync_sessions(inst, roots=roots)
    assert search_sessions(inst, "CedarPoint77") == [] and [m["content"] for m in get_session(inst, "grok:g-exp")["item"]["messages"]] == ["Pack waterproof matches"]


def test_p0_1_reimport_edited_original_before_exact_copy_suppresses_both(tmp_path: Path):
    """v1 Pass 31 P0-1: Reimporting [a:X., c:X, k] or [c:X, a:X., k] across JSONL/Claude/Codex suppresses both a and c."""
    x_txt, k_txt = "Our cabin address is JuniperCottage", "Pack extra wool socks"
    for mode in ("jsonl", "claude", "codex"):
        for order_name, entries in (("edited_first", [("a", f"{x_txt}."), ("c", x_txt), ("k", k_txt)]), ("copy_first", [("c", x_txt), ("a", f"{x_txt}."), ("k", k_txt)])):
            inst = make_vault(tmp_path, f"p31_p1_{mode}_{order_name}")
            croot, xroot = tmp_path / f"c_{mode}_{order_name}", tmp_path / f"x_{mode}_{order_name}"
            roots = harness_roots(tmp_path, claude=croot, codex=xroot)

            def _ingest(items: list[tuple[str, str]]) -> str:
                if mode == "jsonl":
                    import_session(inst, tmp_path, [{"id": m, "role": "user", "content": t, "timestamp": f"2026-09-01T10:0{i}:00Z"} for i, (m, t) in enumerate(items, start=1)])
                    return "import:s1"
                write_native_turns(mode, croot if mode == "claude" else xroot, "s1", items, filename="s1.jsonl")
                sync_sessions(inst, roots=roots)
                return f"{mode}:s1"

            sid = _ingest([("a", x_txt), ("k", k_txt)])
            ledger.remember(inst, **_rem_sess("cabin.addr", "JuniperCottage", f"{sid}#1"))
            assert ledger.forget(inst, "cabin.addr", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
            _ingest(entries)
            assert search_sessions(inst, "JuniperCottage") == []
            assert_erased_bytes(inst, "JuniperCottage", files=("sessions.sqlite3",))
            assert [r["content"] for r in sessions_query(inst, "SELECT content FROM messages ORDER BY seq")["rows"]] == [k_txt]
            assert [m["content"] for m in get_session(inst, sid)["item"]["messages"]] == [k_txt]


def test_p0_2_offline_upgrades_with_header_lines_preserve_unrelated_numeric_jsonl_ids(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 31 P0-2: Offline v0.3.6 Claude (file-history-snapshot), Codex (turn_context), and Antigravity preserve innocent Y."""
    x_txt, y_txt = "Secret locker pin is Emerald902", "Pick up fresh basil from the nursery"

    inst_cl, croot = tmp_path / "p31_off_cl", tmp_path / "c_off_cl"
    p_cl = write_jsonl(croot / "-tmp-c" / "snap.jsonl", [
        {"type": "file-history-snapshot", "sessionId": "cl-snap", "cwd": "/tmp/c"},
        {"type": "user", "sessionId": "cl-snap", "timestamp": "2026-09-01T10:01:00Z", "cwd": "/tmp/c", "message": {"role": "user", "content": x_txt}},
        {"type": "user", "sessionId": "cl-snap", "timestamp": "2026-09-01T10:02:00Z", "cwd": "/tmp/c", "message": {"role": "user", "content": y_txt}},
    ])
    seed_rev_vault(rev_50e7ef3_src, inst_cl, name="p31_cl", roots=harness_roots(tmp_path, claude=croot), remembers=[_rem_sess("locker.pin", "Emerald902", "claude:cl-snap#1")])
    p_cl.unlink()
    assert ledger.forget(inst_cl, "locker.pin", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    import_session(inst_cl, tmp_path, [{"id": "2", "role": "user", "content": y_txt, "timestamp": "2026-09-01T10:02:00Z"}], session_id="cl-snap", harness="claude")
    assert [m["content"] for m in get_session(inst_cl, "claude:cl-snap")["item"]["messages"]] == [y_txt]

    inst_cx, xroot = tmp_path / "p31_off_cx", tmp_path / "x_off_cx"
    p_cx = write_jsonl(xroot / "ctx.jsonl", [
        {"type": "session_meta", "timestamp": "2026-09-01T10:00:00Z", "payload": {"id": "cx-ctx", "cwd": "/tmp/x", "timestamp": "2026-09-01T10:00:00Z"}},
        {"type": "turn_context", "timestamp": "2026-09-01T10:00:30Z", "payload": {"cwd": "/tmp/x"}},
        {"type": "response_item", "timestamp": "2026-09-01T10:01:00Z", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": x_txt}]}},
        {"type": "response_item", "timestamp": "2026-09-01T10:02:00Z", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": y_txt}]}},
    ])
    seed_rev_vault(rev_50e7ef3_src, inst_cx, name="p31_cx", roots=harness_roots(tmp_path, codex=xroot), remembers=[_rem_sess("locker.pin", "Emerald902", "codex:cx-ctx#1")])
    p_cx.unlink()
    assert ledger.forget(inst_cx, "locker.pin", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    import_session(inst_cx, tmp_path, [{"id": "3", "role": "user", "content": y_txt, "timestamp": "2026-09-01T10:02:00Z"}], session_id="cx-ctx", harness="codex")
    assert [m["content"] for m in get_session(inst_cx, "codex:cx-ctx")["item"]["messages"]] == [y_txt]

    inst_ag, ag_root = tmp_path / "p31_off_ag", tmp_path / "ag_off"
    p_ag = _write_ag_turns(ag_root, "conv-off1", [{"type": "USER_INPUT", "content": x_txt, "created_at": "2026-09-01T10:01:00Z"}, {"type": "USER_INPUT", "content": y_txt, "created_at": "2026-09-01T10:02:00Z"}])
    seed_rev_vault(rev_50e7ef3_src, inst_ag, name="p31_ag", roots=harness_roots(tmp_path, antigravity=ag_root), remembers=[_rem_sess("locker.pin", "Emerald902", "antigravity:conv-off1#1")])
    p_ag.unlink()
    assert ledger.forget(inst_ag, "locker.pin", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    import_session(inst_ag, tmp_path, [{"id": "1", "role": "user", "content": y_txt, "timestamp": "2026-09-01T10:02:00Z"}], session_id="conv-off1", harness="antigravity")
    assert [m["content"] for m in get_session(inst_ag, "antigravity:conv-off1")["item"]["messages"]] == [y_txt]


def test_p1_4_duplicate_id_timestamp_twins_exact_identity_on_removal_and_reversal(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 31 P1-4: Identical 'dup' twins keep exact identity across remove_1, remove_2, reverse_both, and unique->dup->unique."""
    same, ts1, ts2 = "Pickup voucher is Cypress88", "2026-09-01T10:01:00Z", "2026-09-01T10:05:00Z"
    for mode in ("jsonl", "claude", "codex"):
        for scenario in ("remove_1", "remove_2", "reverse_both"):
            inst, croot, xroot = tmp_path / f"p31_tw_{mode}_{scenario}", tmp_path / f"c_{mode}_{scenario}", tmp_path / f"x_{mode}_{scenario}"
            roots = harness_roots(tmp_path, claude=croot, codex=xroot)
            sid = {"jsonl": "import:tw", "claude": "claude:tw", "codex": "codex:tw"}[mode]

            def _write_src(ts_list: list[str]) -> None:
                if mode == "jsonl":
                    import_session(inst, tmp_path, [{"id": "dup", "role": "user", "content": same, "timestamp": t} for t in ts_list], session_id="tw")
                else:
                    write_native_turns(mode, croot if mode == "claude" else xroot, "tw", [("dup", same)] * len(ts_list), filename="tw.jsonl", timestamps=ts_list)

            if mode == "jsonl":
                make_vault(tmp_path, f"p31_tw_{mode}_{scenario}")
                _write_src([ts1, ts2])
                ledger.remember(inst, **_rem_sess("vouch.one", "Cypress88", f"{sid}#1"))
            else:
                _write_src([ts1, ts2])
                seed_rev_vault(rev_50e7ef3_src, inst, name="p31_tw", roots=roots, remembers=[_rem_sess("vouch.one", "Cypress88", f"{sid}#1")])

            ts2_val = get_session(inst, sid)["item"]["messages"][1]["timestamp"]
            assert ledger.forget(inst, "vouch.one", space="personal")["erasure_proof"]["turns_scrubbed"] == 1

            after_ts = [ts2] if scenario == "remove_1" else ([ts1] if scenario == "remove_2" else [ts2, ts1])
            _write_src(after_ts)
            if mode != "jsonl":
                sync_sessions(inst, roots=roots)
            gs = get_session(inst, sid)
            if scenario == "remove_2":
                assert gs["found"] is False
                assert b"Cypress88" not in (inst / "sessions.sqlite3").read_bytes()
            else:
                assert gs["found"] is True and [(m["content"], m["timestamp"]) for m in gs["item"]["messages"]] == [(same, ts2_val)]

    for sub in ("keep_2", "keep_1"):
        inst_u = make_vault(tmp_path, f"p31_u2d_{sub}")
        import_session(inst_u, tmp_path, [{"id": "dup", "role": "user", "content": same, "timestamp": ts1}], session_id="u2d")
        ledger.remember(inst_u, **_rem_sess("vouch.u", "Cypress88", "import:u2d#1"))
        import_session(inst_u, tmp_path, [{"id": "dup", "role": "user", "content": same, "timestamp": t} for t in (ts1, ts2)], session_id="u2d")
        ts2_u = get_session(inst_u, "import:u2d")["item"]["messages"][1]["timestamp"]
        assert ledger.forget(inst_u, "vouch.u", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
        import_session(inst_u, tmp_path, [{"id": "dup", "role": "user", "content": same, "timestamp": ts2 if sub == "keep_2" else ts1}], session_id="u2d")
        gs_u = get_session(inst_u, "import:u2d")
        if sub == "keep_2":
            assert gs_u["found"] is True and [(m["content"], m["timestamp"]) for m in gs_u["item"]["messages"]] == [(same, ts2_u)]
        else:
            assert gs_u["found"] is False


def test_p1_5_offline_antigravity_created_at_twins_preserve_first_timestamp(tmp_path: Path, rev_50e7ef3_src: Path):
    """v1 Pass 31 P1-5: Offline v0.3.6 Antigravity created_at twins keep #1 after offline forget #2 and restore."""
    same, inst, ag_root = "Confirm dock arrival at Marina70", tmp_path / "p31_ag_off", tmp_path / "ag_root_5"
    tpath = _write_ag_turns(ag_root, "conv-ag-off", [{"type": "USER_INPUT", "content": same, "created_at": "2026-09-01T10:01:00Z"}, {"type": "USER_INPUT", "content": same, "created_at": "2026-09-01T10:05:00Z"}])
    roots = harness_roots(tmp_path, antigravity=ag_root)
    seed_rev_vault(rev_50e7ef3_src, inst, name="p31_ag5", roots=roots, remembers=[_rem_sess("dock.second", "Marina70", "antigravity:conv-ag-off#2")])
    first_ts = get_session(inst, "antigravity:conv-ag-off")["item"]["messages"][0]["timestamp"]

    backup = tmp_path / "ag_backup.jsonl"
    shutil.copy2(tpath, backup)
    tpath.unlink()
    assert ledger.forget(inst, "dock.second", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
    shutil.copy2(backup, tpath)
    sync_sessions(inst, roots=roots)
    after = get_session(inst, "antigravity:conv-ag-off")["item"]["messages"]
    assert len(after) == 1 and after[0]["timestamp"] == first_ts
