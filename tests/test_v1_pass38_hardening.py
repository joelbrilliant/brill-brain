from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from brill_brain import ledger, store
from brill_brain.sessions.store import (
    get_session,
    import_sessions_jsonl,
    search_sessions,
    sessions_query,
)


def test_p0_1_repeated_edited_replays_at_new_timestamps_stay_suppressed(tmp_path: Path):
    """P0-1: Forget X@t1, import [X@t1, X.@t2], then [X@t1, X.@t3] -> BOTH replays stay 0 bytes and unblocked."""
    x_txt = "Our depot road is Wattlebridge"
    t1 = "2026-09-01T10:01:00Z"
    t2 = "2026-09-01T10:02:00Z"
    t3 = "2026-09-01T10:03:00Z"

    for kind in ("dup_id", "idless"):
        inst = tmp_path / f"p38_p1_{kind}"
        store.init_instance(inst, name=f"p38_p1_{kind}", scope="personal", record_sessions=True)

        def _m(txt: str, ts: str) -> dict:
            d = {"role": "user", "content": txt, "timestamp": ts}
            if kind == "dup_id":
                d["id"] = "dup"
            return d

        j1 = tmp_path / f"p1_1_{kind}.jsonl"
        j1.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "rep",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(x_txt, t1)],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j1)
        ledger.remember(inst, key="depot.road", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:rep#1")
        assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        for step, ts_new in ((2, t2), (3, t3)):
            jn = tmp_path / f"p1_{step}_{kind}.jsonl"
            jn.write_text(
                json.dumps({
                    "harness": "import",
                    "session_id": "rep",
                    "started_at": "2026-09-01T10:00:00Z",
                    "messages": [_m(x_txt, t1), _m(f"{x_txt}.", ts_new)],
                }) + "\n",
                encoding="utf-8",
            )
            res = import_sessions_jsonl(inst, jn)
            assert res["physical_scrub_complete"] is True
            assert search_sessions(inst, "Wattlebridge") == [], f"{kind} step {step}: X. resurrected"
            assert b"Wattlebridge" not in (inst / "sessions.sqlite3").read_bytes()
            assert sessions_query(inst, "SELECT content FROM messages")["rows"] == []
            assert get_session(inst, "import:rep")["found"] is False


def test_p0_2_protected_same_ts_punctuated_sibling_survives_moving_to_new_timestamp(tmp_path: Path):
    """P0-2: [X@t1, X.@t1] -> forget #1 -> [X@t1, X.@t2] suppresses X@t1 while preserving X.@t2 across reads and reimports."""
    x_txt = "Our depot road is Wattlebridge"
    t1 = "2026-09-01T10:01:00Z"
    t2 = "2026-09-01T10:02:00Z"

    for kind in ("dup_id", "idless"):
        inst = tmp_path / f"p38_p2_{kind}"
        store.init_instance(inst, name=f"p38_p2_{kind}", scope="personal", record_sessions=True)

        def _m(txt: str, ts: str) -> dict:
            d = {"role": "user", "content": txt, "timestamp": ts}
            if kind == "dup_id":
                d["id"] = "dup"
            return d

        j1 = tmp_path / f"p2_1_{kind}.jsonl"
        j1.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "mv",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(x_txt, t1), _m(f"{x_txt}.", t1)],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j1)
        ledger.remember(inst, key="depot.road", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:mv#1")
        assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["turns_scrubbed"] == 1

        j2 = tmp_path / f"p2_2_{kind}.jsonl"
        j2.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "mv",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(x_txt, t1), _m(f"{x_txt}.", t2)],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j2)
        assert [m["content"] for m in get_session(inst, "import:mv")["item"]["messages"]] == [f"{x_txt}."]
        assert len(search_sessions(inst, "Wattlebridge")) == 1

        # Reimporting lone [X.@t2] must also keep it intact!
        j3 = tmp_path / f"p2_3_{kind}.jsonl"
        j3.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "mv",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(f"{x_txt}.", t2)],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j3)
        assert [m["content"] for m in get_session(inst, "import:mv")["item"]["messages"]] == [f"{x_txt}."]


def test_p0_3_unspaced_cjk_thai_numeric_matching_works_both_ways_and_locked_retry(tmp_path: Path):
    """P0-3: Matching '100' preserves 合計100円です, ราคา฿100, 温度は100°C (including alone!), 合計100度; matching '100円' erases 合計100円です (unlocked & locked retry); US$100 preserves -US$100; 100° preserves 100°C."""
    # First check lone surviving '温度は100°C' (where FTS5 unicode61 strips '°' -> token '温度は100')!
    inst_alone = tmp_path / "p38_deg_alone"
    store.init_instance(inst_alone, name="p38_deg_alone", scope="personal", record_sessions=True)
    ja = tmp_path / "deg_alone.jsonl"
    ja.write_text(
        "\n".join([
            json.dumps({"harness": "import", "session_id": "plain", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "q1", "role": "user", "content": "Count is 100 items"}]}),
            json.dumps({"harness": "import", "session_id": "deg", "started_at": "2026-09-01T10:01:00Z", "messages": [{"id": "d1", "role": "user", "content": "温度は100°C"}]}),
        ]) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst_alone, ja)
    ledger.remember(inst_alone, key="order.qty", value="100", space="personal", confirmed=True, source_kind="session", source_location="import:plain#1")
    fga = ledger.forget(inst_alone, "order.qty", space="personal", purge_sessions="matching")
    assert fga["erasure_proof"]["verified_zero_bytes"] is True
    assert fga["erasure_proof"]["residual_hits"] == 0
    assert [m["content"] for m in get_session(inst_alone, "import:deg")["item"]["messages"]] == ["温度は100°C"]

    # Full CJK/Thai/currency/unit matrix (unlocked + locked retry)
    for locked in (False, True):
        inst = tmp_path / f"p38_cjk_{locked}"
        store.init_instance(inst, name=f"p38_cjk_{locked}", scope="personal", record_sessions=True)
        j = tmp_path / f"cjk_{locked}.jsonl"
        j.write_text(
            "\n".join([
                json.dumps({"harness": "import", "session_id": "plain", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "q1", "role": "user", "content": "Count is 100 items"}]}),
                json.dumps({"harness": "import", "session_id": "jpy", "started_at": "2026-09-01T10:01:00Z", "messages": [{"id": "j1", "role": "user", "content": "合計100円です"}]}),
                json.dumps({"harness": "import", "session_id": "jpy_extra", "started_at": "2026-09-01T10:01:30Z", "messages": [{"id": "je1", "role": "user", "content": "合計100円50"}]}),
                json.dumps({"harness": "import", "session_id": "thb", "started_at": "2026-09-01T10:02:00Z", "messages": [{"id": "t1", "role": "user", "content": "ราคา฿100"}]}),
                json.dumps({"harness": "import", "session_id": "deg", "started_at": "2026-09-01T10:03:00Z", "messages": [{"id": "d1", "role": "user", "content": "温度は100°C"}]}),
                json.dumps({"harness": "import", "session_id": "deg_hit", "started_at": "2026-09-01T10:03:30Z", "messages": [{"id": "dh1", "role": "user", "content": "Rotate 100° left"}]}),
                json.dumps({"harness": "import", "session_id": "cjkdeg", "started_at": "2026-09-01T10:04:00Z", "messages": [{"id": "cd1", "role": "user", "content": "温度は100度です"}]}),
                json.dumps({"harness": "import", "session_id": "usdneg", "started_at": "2026-09-01T10:05:00Z", "messages": [{"id": "u1", "role": "user", "content": "Refund -US$100"}]}),
                json.dumps({"harness": "import", "session_id": "usdhit", "started_at": "2026-09-01T10:05:30Z", "messages": [{"id": "uh1", "role": "user", "content": "合計US$100です"}]}),
                json.dumps({"harness": "import", "session_id": "cafenoir", "started_at": "2026-09-01T10:06:00Z", "messages": [{"id": "cn1", "role": "user", "content": "Order CaféNoir roast"}]}),
                json.dumps({"harness": "import", "session_id": "cafehit", "started_at": "2026-09-01T10:06:30Z", "messages": [{"id": "ch1", "role": "user", "content": "Order Café latte"}]}),
            ]) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j)

        def _run_matching_forget(key: str, val: str, loc: str = "") -> dict:
            ledger.remember(inst, key=key, value=val, space="personal", confirmed=True, source_kind="session" if loc else None, source_location=loc)
            if not locked:
                return ledger.forget(inst, key, space="personal", purge_sessions="matching")
            lcon = sqlite3.connect(str(inst / "sessions.sqlite3"))
            try:
                lcon.execute("BEGIN EXCLUSIVE")
                r_lock = ledger.forget(inst, key, space="personal", purge_sessions="matching")
                assert r_lock["erasure_proof"]["verified_zero_bytes"] is False
            finally:
                lcon.rollback()
                lcon.close()
            return ledger.forget(inst, key, space="personal", purge_sessions="matching")

        fg1 = _run_matching_forget("order.qty", "100", "import:plain#1")
        assert fg1["erasure_proof"]["verified_zero_bytes"] is True
        assert get_session(inst, "import:plain")["found"] is False
        assert [m["content"] for m in get_session(inst, "import:jpy")["item"]["messages"]] == ["合計100円です"]
        assert [m["content"] for m in get_session(inst, "import:thb")["item"]["messages"]] == ["ราคา฿100"]
        assert [m["content"] for m in get_session(inst, "import:deg")["item"]["messages"]] == ["温度は100°C"]
        assert [m["content"] for m in get_session(inst, "import:cjkdeg")["item"]["messages"]] == ["温度は100度です"]

        fg2 = _run_matching_forget("bill.jpy", "100円")
        assert fg2["erasure_proof"]["verified_zero_bytes"] is True
        assert get_session(inst, "import:jpy")["found"] is False
        assert [m["content"] for m in get_session(inst, "import:jpy_extra")["item"]["messages"]] == ["合計100円50"]
        assert [m["content"] for m in get_session(inst, "import:thb")["item"]["messages"]] == ["ราคา฿100"]
        assert [m["content"] for m in get_session(inst, "import:deg")["item"]["messages"]] == ["温度は100°C"]

        fg3 = _run_matching_forget("temp.mark", "100°")
        assert fg3["erasure_proof"]["verified_zero_bytes"] is True
        assert get_session(inst, "import:deg_hit")["found"] is False
        assert [m["content"] for m in get_session(inst, "import:deg")["item"]["messages"]] == ["温度は100°C"]

        fg4 = _run_matching_forget("invoice.usd", "US$100")
        assert fg4["erasure_proof"]["verified_zero_bytes"] is True
        assert get_session(inst, "import:usdhit")["found"] is False
        assert [m["content"] for m in get_session(inst, "import:usdneg")["item"]["messages"]] == ["Refund -US$100"]

        fg5 = _run_matching_forget("drink.base", "Café")
        assert fg5["erasure_proof"]["verified_zero_bytes"] is True
        assert get_session(inst, "import:cafehit")["found"] is False
        assert [m["content"] for m in get_session(inst, "import:cafenoir")["item"]["messages"]] == ["Order CaféNoir roast"]


def test_p1_4_surviving_action_next_step_fts_verifies_cleanly_and_injected_fts_orphans_fail_honestly(tmp_path: Path):
    """P1-4: Surviving action next_step='Book service at 100,000km' verifies 0 residual hits, while injected messages_fts & search_fts orphans fail honestly (unlocked AND locked retry)!"""
    inst = tmp_path / "p38_fts"
    store.init_instance(inst, name="p38_fts", scope="personal", record_sessions=True)
    j = tmp_path / "fts.jsonl"
    j.write_text(
        "\n".join([
            json.dumps({"harness": "import", "session_id": "qty", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "q1", "role": "user", "content": "Count is 100 items"}]}),
            json.dumps({"harness": "import", "session_id": "car", "started_at": "2026-09-01T10:01:00Z", "messages": [{"id": "c1", "role": "user", "content": "Next car service at 100,000km"}]}),
        ]) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, j)
    ledger.remember(
        inst,
        "Schedule dealership appointment",
        kind="action",
        title="Car maintenance",
        next_step="Book service at 100,000km",
        space="personal",
        confirmed=True,
    )
    ledger.remember(inst, key="order.qty", value="100", space="personal", confirmed=True, source_kind="session", source_location="import:qty#1")
    fg = ledger.forget(inst, "order.qty", space="personal", purge_sessions="matching")
    assert fg["erasure_proof"]["verified_zero_bytes"] is True
    assert fg["erasure_proof"]["residual_hits"] == 0
    assert fg["erasure_proof"]["decoded_residual_hits"] == 0

    # Injected orphan control 1: orphan row in messages_fts with '100' (even packed directly after 'user' in SQLite bytes!)
    # MUST fail both direct scan AND forget() honestly!
    con_s = sqlite3.connect(str(inst / "sessions.sqlite3"))
    try:
        con_s.execute(
            "INSERT INTO messages_fts (session_fk, seq, role, content) VALUES ('import:orphan', 1, 'user', '100')"
        )
        con_s.commit()
    finally:
        con_s.close()
    scan_s = ledger._scan_live_vault_files(inst, ["100"])
    assert scan_s["decoded_residual_hits"] >= 1
    assert scan_s["residual_hits"] >= 1
    assert "sessions.sqlite3" in scan_s["residual_files"]

    # Also prove forget() itself returns verified_zero_bytes=False when an orphan exists in messages_fts!
    ledger.remember(inst, key="order.qty2", value="100", space="personal", confirmed=True, allow_tombstoned_recreate=True)
    fg_orph_s = ledger.forget(inst, "order.qty2", space="personal", purge_sessions="matching")
    assert fg_orph_s["erasure_proof"]["verified_zero_bytes"] is False
    assert fg_orph_s["erasure_proof"]["decoded_residual_hits"] >= 1
    assert "sessions.sqlite3" in fg_orph_s["erasure_proof"]["residual_files"]

    # Clean messages_fts orphan, then inject an orphan into brain.sqlite3 search_fts and verify it fails honestly too!
    con_s2 = sqlite3.connect(str(inst / "sessions.sqlite3"))
    try:
        con_s2.execute("DELETE FROM messages_fts WHERE session_fk = 'import:orphan'")
        con_s2.execute("INSERT INTO messages_fts(messages_fts) VALUES('rebuild')")
        con_s2.commit()
    finally:
        con_s2.close()

    con_l = sqlite3.connect(str(inst / "brain.sqlite3"))
    try:
        con_l.execute(
            "INSERT INTO search_fts (entity, ref_id, space, project_id, kind, title, body) VALUES ('note', 'orphan', 'personal', 'general', 'note', '', '100')"
        )
        con_l.commit()
    finally:
        con_l.close()
    scan_l = ledger._scan_live_vault_files(inst, ["100"])
    assert scan_l["decoded_residual_hits"] >= 1
    assert scan_l["residual_hits"] >= 1
    assert "brain.sqlite3" in scan_l["residual_files"]


def test_twin_slot_protected_preserves_surviving_twins_in_step2_and_step3(tmp_path: Path):
    """v1.2 regression: twin_slot_protected is a set[int]; Steps 2 & 3 must use membership (`idx in ...`), not `== idx`."""
    import shutil
    from brill_brain.sessions import store as sstore

    x_txt = "Our depot road is Wattlebridge"
    t1 = "2026-09-01T10:01:00Z"

    for kind in ("idless", "dup_id"):
        def _m(txt: str) -> dict:
            d = {"role": "user", "content": txt, "timestamp": t1}
            if kind == "dup_id":
                d["id"] = "dup"
            return d

        inst_bak = tmp_path / f"twin_bak_{kind}"
        store.init_instance(inst_bak, name=f"twin_bak_{kind}", scope="personal", record_sessions=True)
        jbak = tmp_path / f"jbak_{kind}.jsonl"
        jbak.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "tw",
                "started_at": t1,
                "messages": [_m(f"{x_txt}."), _m(x_txt), _m(x_txt)],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst_bak, jbak)

        inst = tmp_path / f"twin_live_{kind}"
        store.init_instance(inst, name=f"twin_live_{kind}", scope="personal", record_sessions=True)
        j1 = tmp_path / f"j1_{kind}.jsonl"
        j1.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "tw",
                "started_at": t1,
                "messages": [_m(x_txt), _m(x_txt), _m(x_txt)],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j1)
        ledger.remember(
            inst,
            key="depot.road",
            value="Wattlebridge",
            space="personal",
            confirmed=True,
            source_kind="session",
            source_location="import:tw#1",
        )
        assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["turns_scrubbed"] == 1

        # Restore an offline sessions.sqlite3 snapshot where #1 was edited to `X.` and twins shifted into primary slot.
        for suf in ("-wal", "-shm"):
            p = inst / f"sessions.sqlite3{suf}"
            if p.exists():
                p.unlink()
        shutil.copy2(inst_bak / "sessions.sqlite3", inst / "sessions.sqlite3")

        got = get_session(inst, "import:tw")
        assert got["found"] is True
        msgs = [m["content"] for m in got["item"]["messages"]]
        assert msgs == [x_txt, x_txt], f"{kind}: expected 2 surviving exact twins, got {msgs}"
        hits = search_sessions(inst, "Wattlebridge")
        assert len(hits) == 1
        assert [ex["n"] for ex in hits[0]["excerpts"]] == [2, 3]
        # Offline snapshot still physically holds edited `X.` so raw SQL fails closed until sync purges it.
        import pytest as _pytest

        with _pytest.raises(RuntimeError, match="forgotten turn purge is pending"):
            sstore.sessions_query(inst, "SELECT content FROM messages")
        # Sync purges edited `X.` while preserving BOTH surviving exact twins via twin_slot_protected!
        empty = tmp_path / f"empty_{kind}"
        sstore.sync_sessions(inst, roots=sstore.SessionRoots(empty, empty, empty, empty))
        assert b"Wattlebridge." not in (inst / "sessions.sqlite3").read_bytes()
        assert sstore.sessions_query(inst, "SELECT content FROM messages ORDER BY seq")["rows"] == [
            {"content": x_txt},
            {"content": x_txt},
        ]

        # Second restore of the original [X, X, X] snapshot MUST still suppress forgotten #1 and return ONLY [2, 3]!
        inst_orig = tmp_path / f"twin_orig_{kind}"
        store.init_instance(inst_orig, name=f"twin_orig_{kind}", scope="personal", record_sessions=True)
        import_sessions_jsonl(inst_orig, j1)
        for suf in ("-wal", "-shm"):
            p = inst / f"sessions.sqlite3{suf}"
            if p.exists():
                p.unlink()
        shutil.copy2(inst_orig / "sessions.sqlite3", inst / "sessions.sqlite3")
        got2 = get_session(inst, "import:tw")
        assert got2["found"] is True
        assert [m["seq"] for m in got2["item"]["messages"]] == [2, 3]
        hits2 = search_sessions(inst, "Wattlebridge")
        assert len(hits2) == 1 and [ex["n"] for ex in hits2[0]["excerpts"]] == [2, 3]
        sstore.sync_sessions(inst, roots=sstore.SessionRoots(empty, empty, empty, empty))
        assert [r["seq"] for r in sstore.sessions_query(inst, "SELECT seq FROM messages ORDER BY seq")["rows"]] == [2, 3]


def test_both_forgotten_twins_and_interrupted_excluded_sync_erasure(tmp_path: Path, monkeypatch):
    """v1.2 regression: forgetting all twins suppresses edited restores; interrupted sync persists pending scrub; deferred scrub survives exclusion."""
    import shutil
    from brill_brain.sessions import ingest as singest, store as sstore

    x_txt = "Our depot road is Wattlebridge"
    t1 = "2026-09-01T10:01:00Z"
    empty = tmp_path / "empty_roots"

    # 1) Forget BOTH twins of [X, X] -> restore [X., X] -> 0 turns in get, search, post-sync SQL, and raw bytes!
    for kind in ("idless", "dup_id"):
        def _m(txt: str) -> dict:
            d = {"role": "user", "content": txt, "timestamp": t1}
            if kind == "dup_id":
                d["id"] = "dup"
            return d

        inst_bak = tmp_path / f"both_bak_{kind}"
        store.init_instance(inst_bak, name=f"both_bak_{kind}", scope="personal", record_sessions=True)
        jbak = tmp_path / f"both_jbak_{kind}.jsonl"
        jbak.write_text(
            json.dumps({"harness": "import", "session_id": "tw", "started_at": t1, "messages": [_m(f"{x_txt}."), _m(x_txt)]}) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst_bak, jbak)

        inst = tmp_path / f"both_live_{kind}"
        store.init_instance(inst, name=f"both_live_{kind}", scope="personal", record_sessions=True)
        j1 = tmp_path / f"both_j1_{kind}.jsonl"
        j1.write_text(
            json.dumps({"harness": "import", "session_id": "tw", "started_at": t1, "messages": [_m(x_txt), _m(x_txt)]}) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j1)
        ledger.remember(inst, key="depot.r1", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:tw#1")
        ledger.remember(inst, key="depot.r2", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:tw#2")
        ledger.forget(inst, "depot.r1", space="personal")
        ledger.forget(inst, "depot.r2", space="personal")

        for suf in ("-wal", "-shm"):
            p = inst / f"sessions.sqlite3{suf}"
            if p.exists():
                p.unlink()
        shutil.copy2(inst_bak / "sessions.sqlite3", inst / "sessions.sqlite3")
        got = get_session(inst, "import:tw")
        assert (not got["found"]) or (got["item"]["messages"] == [] and "Wattlebridge" not in got["item"]["title"])
        assert search_sessions(inst, "Wattlebridge") == []
        sstore.sync_sessions(inst, roots=sstore.SessionRoots(empty, empty, empty, empty))
        assert sessions_query(inst, "SELECT content FROM messages")["rows"] == []
        assert b"Wattlebridge" not in (inst / "sessions.sqlite3").read_bytes()

    # 2) Interrupted sync during excluded-session scan persists pending_physical_scrub and heals to 0 bytes on retry.
    inst3 = tmp_path / "interrupt_sync"
    store.init_instance(inst3, name="interrupt_sync", scope="personal", record_sessions=True)
    j3 = tmp_path / "j3.jsonl"
    j3.write_text(
        json.dumps({"harness": "import", "session_id": "sec", "started_at": t1, "cwd": "/tmp/allowed",
                    "messages": [{"role": "user", "content": "UnicornCobaltToken9911"}]}) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst3, j3)
    bak3 = tmp_path / "bak3.sqlite3"
    shutil.copy2(inst3 / "sessions.sqlite3", bak3)
    ledger.forget(inst3, "import:sec", space="personal")
    for suf in ("-wal", "-shm"):
        p = inst3 / f"sessions.sqlite3{suf}"
        if p.exists():
            p.unlink()
    shutil.copy2(bak3, inst3 / "sessions.sqlite3")
    (inst3 / "brain.toml").write_text((inst3 / "brain.toml").read_text() + '\nexclude_cwd_prefixes = ["/tmp/forbidden"]\n', encoding="utf-8")

    def _boom_excl(*_a, **_kw):
        raise sqlite3.OperationalError("simulated interrupt during excluded scan")

    with monkeypatch.context() as mp:
        mp.setattr(singest, "_purge_excluded_sessions_in_archive", _boom_excl)
        import pytest as _pytest

        with _pytest.raises(sqlite3.OperationalError):
            sstore.sync_sessions(inst3, roots=sstore.SessionRoots(empty, empty, empty, empty))
    con_chk = sstore._connect_ro(inst3)
    try:
        assert store.has_pending_physical_scrub(con_chk) is not None
    finally:
        con_chk.close()
    res3 = sstore.sync_sessions(inst3, roots=sstore.SessionRoots(empty, empty, empty, empty))
    assert res3["physical_scrub_complete"] is True
    assert b"UnicornCobaltToken9911" not in (inst3 / "sessions.sqlite3").read_bytes()

    # 3) Deferred matching forget target is preserved across workspace exclusion until retry forget collects its canaries.
    inst4 = tmp_path / "defer_excl"
    store.init_instance(inst4, name="defer_excl", scope="personal", record_sessions=True)
    j4 = tmp_path / "j4.jsonl"
    j4.write_text(
        json.dumps({"harness": "import", "session_id": "t_excl", "started_at": t1, "cwd": "/tmp/forbidden",
                    "messages": [{"role": "user", "content": "SecretCanaryAmberFox77"}]}) + "\n"
        + json.dumps({"harness": "import", "session_id": "c_ok", "started_at": t1, "cwd": "/tmp/allowed",
                      "messages": [{"role": "user", "content": "Copy mentions SecretCanaryAmberFox77"}]}) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst4, j4)
    with monkeypatch.context() as mp:
        def _fail_collect(*_a, **_kw):
            raise sqlite3.OperationalError("locked during canary collection")

        mp.setattr(sstore, "collect_session_canaries", _fail_collect)
        res_f4 = ledger.forget(inst4, "import:t_excl", space="personal", purge_sessions="matching")
        assert res_f4["erasure_proof"]["verified_zero_bytes"] is False
    (inst4 / "brain.toml").write_text((inst4 / "brain.toml").read_text() + '\nexclude_cwd_prefixes = ["/tmp/forbidden"]\n', encoding="utf-8")
    sstore.sync_sessions(inst4, roots=sstore.SessionRoots(empty, empty, empty, empty))
    assert search_sessions(inst4, "SecretCanaryAmberFox77") == []
    res_retry4 = ledger.forget(inst4, "import:t_excl", space="personal", purge_sessions="matching")
    assert res_retry4["erasure_proof"]["verified_zero_bytes"] is True
    assert b"SecretCanaryAmberFox77" not in (inst4 / "sessions.sqlite3").read_bytes()


def test_twin_complete_erasure_direct_scrub_and_partial_identity(tmp_path: Path, rev_50e7ef3_src: Path, run_in_rev):
    """v1.2 regression: forget both [X,X] blocks [X]/[X.] while preserving [Y]; 50e7ef3 sequential forgets; direct scrub after edit; 3/4-twin identity stability."""
    import shutil
    from brill_brain.sessions import store as sstore

    x_txt = "Our depot road is Wattlebridge"
    t1 = "2026-09-01T10:01:00Z"
    empty = tmp_path / "empty_roots"

    # 1) Forget BOTH [X, X] -> import/restore [X] & [X.] suppressed; unrelated [Y] at t1 preserved.
    for kind in ("idless", "dup_id"):
        def _m(txt: str) -> dict:
            d = {"role": "user", "content": txt, "timestamp": t1}
            if kind == "dup_id":
                d["id"] = "dup"
            return d

        for rep_txt in (x_txt, f"{x_txt}."):
            inst = tmp_path / f"solo_{kind}_{'dot' if rep_txt.endswith('.') else 'ex'}"
            store.init_instance(inst, name="solo", scope="personal", record_sessions=True)
            j1 = tmp_path / f"solo_j1_{kind}_{'dot' if rep_txt.endswith('.') else 'ex'}.jsonl"
            j1.write_text(json.dumps({"harness": "import", "session_id": "tw", "started_at": t1, "messages": [_m(x_txt), _m(x_txt)]}) + "\n", encoding="utf-8")
            import_sessions_jsonl(inst, j1)
            ledger.remember(inst, key="depot.r1", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:tw#1")
            ledger.remember(inst, key="depot.r2", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:tw#2")
            ledger.forget(inst, "depot.r1", space="personal")
            assert ledger.forget(inst, "depot.r2", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
            jrep = tmp_path / f"solo_rep_{kind}_{'dot' if rep_txt.endswith('.') else 'ex'}.jsonl"
            jrep.write_text(json.dumps({"harness": "import", "session_id": "tw", "started_at": t1, "messages": [_m(rep_txt)]}) + "\n", encoding="utf-8")
            import_sessions_jsonl(inst, jrep)
            assert search_sessions(inst, "Wattlebridge") == []
            assert sessions_query(inst, "SELECT content FROM messages")["rows"] == []
            assert b"Wattlebridge" not in (inst / "sessions.sqlite3").read_bytes()
            jy = tmp_path / f"solo_y_{kind}_{'dot' if rep_txt.endswith('.') else 'ex'}.jsonl"
            jy.write_text(json.dumps({"harness": "import", "session_id": "tw", "started_at": t1, "messages": [_m("Unrelated picnic note")]}) + "\n", encoding="utf-8")
            import_sessions_jsonl(inst, jy)
            assert [r["content"] for r in sessions_query(inst, "SELECT content FROM messages")["rows"]] == ["Unrelated picnic note"]

        # 2) Promote #1 from [X, X], reimport [X., X], then forget #1 -> survivor stays visible across get/search/SQL/sync!
        inst_d = tmp_path / f"dir_{kind}"
        store.init_instance(inst_d, name="dir", scope="personal", record_sessions=True)
        jd1 = tmp_path / f"dir_1_{kind}.jsonl"
        jd1.write_text(json.dumps({"harness": "import", "session_id": "tw", "started_at": t1, "messages": [_m(x_txt), _m(x_txt)]}) + "\n", encoding="utf-8")
        jd2 = tmp_path / f"dir_2_{kind}.jsonl"
        jd2.write_text(json.dumps({"harness": "import", "session_id": "tw", "started_at": t1, "messages": [_m(f"{x_txt}."), _m(x_txt)]}) + "\n", encoding="utf-8")
        import_sessions_jsonl(inst_d, jd1)
        ledger.remember(inst_d, key="depot.r1", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:tw#1")
        import_sessions_jsonl(inst_d, jd2)
        assert ledger.forget(inst_d, "depot.r1", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
        assert [m["content"] for m in get_session(inst_d, "import:tw")["item"]["messages"]] == [x_txt]
        assert len(search_sessions(inst_d, "Wattlebridge")) == 1
        assert [r["content"] for r in sessions_query(inst_d, "SELECT content FROM messages")["rows"]] == [x_txt]
        sstore.sync_sessions(inst_d, roots=sstore.SessionRoots(empty, empty, empty, empty))
        assert [r["content"] for r in sessions_query(inst_d, "SELECT content FROM messages")["rows"]] == [x_txt]

        # 3) Partial erasure turn identity: 3-twin [1,2] -> seq=3 (~3), 4-twin [1,2] -> repeated reimports stay [3, 4]!
        inst3 = tmp_path / f"t3_{kind}"
        store.init_instance(inst3, name="t3", scope="personal", record_sessions=True)
        j3o = tmp_path / f"t3o_{kind}.jsonl"
        j3o.write_text(json.dumps({"harness": "import", "session_id": "tw", "started_at": t1, "messages": [_m(x_txt)] * 3}) + "\n", encoding="utf-8")
        j3e = tmp_path / f"t3e_{kind}.jsonl"
        j3e.write_text(json.dumps({"harness": "import", "session_id": "tw", "started_at": t1, "messages": [_m(f"{x_txt}."), _m(x_txt), _m(x_txt)]}) + "\n", encoding="utf-8")
        ib3 = tmp_path / f"t3b_{kind}"
        store.init_instance(ib3, name="t3b", scope="personal", record_sessions=True)
        import_sessions_jsonl(ib3, j3e)
        import_sessions_jsonl(inst3, j3o)
        ledger.remember(inst3, key="depot.r1", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:tw#1")
        ledger.remember(inst3, key="depot.r2", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:tw#2")
        ledger.forget(inst3, "depot.r1", space="personal")
        ledger.forget(inst3, "depot.r2", space="personal")
        for suf in ("-wal", "-shm"):
            p = inst3 / f"sessions.sqlite3{suf}"
            if p.exists():
                p.unlink()
        shutil.copy2(ib3 / "sessions.sqlite3", inst3 / "sessions.sqlite3")
        sstore.sync_sessions(inst3, roots=sstore.SessionRoots(empty, empty, empty, empty))
        rows3 = sessions_query(inst3, "SELECT seq, msg_key FROM messages ORDER BY seq")["rows"]
        assert len(rows3) == 1 and rows3[0]["seq"] == 3 and rows3[0]["msg_key"].endswith("~3")

        inst4 = tmp_path / f"t4_{kind}"
        store.init_instance(inst4, name="t4", scope="personal", record_sessions=True)
        j4o = tmp_path / f"t4o_{kind}.jsonl"
        j4o.write_text(json.dumps({"harness": "import", "session_id": "tw", "started_at": t1, "messages": [_m(x_txt)] * 4}) + "\n", encoding="utf-8")
        import_sessions_jsonl(inst4, j4o)
        ledger.remember(inst4, key="depot.r1", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:tw#1")
        ledger.remember(inst4, key="depot.r2", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:tw#2")
        ledger.forget(inst4, "depot.r1", space="personal")
        ledger.forget(inst4, "depot.r2", space="personal")
        for rep_i in range(3):
            j4r = tmp_path / f"t4r_{kind}_{rep_i}.jsonl"
            msgs4 = [_m(f"{x_txt}."), _m(x_txt), _m(x_txt), _m(x_txt)]
            if rep_i > 0:
                msgs4.append({"role": "user", "content": f"extra {rep_i}", "timestamp": f"2026-09-01T10:0{rep_i+2}:00Z"})
            j4r.write_text(json.dumps({"harness": "import", "session_id": "tw", "started_at": t1, "messages": msgs4}) + "\n", encoding="utf-8")
            import_sessions_jsonl(inst4, j4r)
            got4 = [r["seq"] for r in sessions_query(inst4, "SELECT seq, content FROM messages ORDER BY seq")["rows"] if r["content"] == x_txt]
            assert got4 == [3, 4], f"{kind} rep {rep_i}: {got4}"

    # 4) Genuine 50e7ef3 Claude archive sequential twin forgets scrub BOTH twins to 0 bytes.
    inst_v = tmp_path / "v036_claude_twins"
    croot = tmp_path / "v036_croot"
    (croot / "proj").mkdir(parents=True)
    (croot / "proj" / "sess1.jsonl").write_text(
        json.dumps({"type": "user", "timestamp": t1, "message": {"role": "user", "content": x_txt}}) + "\n"
        + json.dumps({"type": "user", "timestamp": t1, "message": {"role": "user", "content": x_txt}}) + "\n",
        encoding="utf-8",
    )
    run_in_rev(
        rev_50e7ef3_src,
        f"""
from pathlib import Path
from brill_brain import store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions
inst = Path({str(inst_v)!r})
store.init_instance(inst, name="v036_ct", scope="personal", record_sessions=True)
empty = Path({str(empty)!r})
sync_sessions(inst, roots=SessionRoots(Path({str(croot)!r}), empty, empty, empty))
""",
    )
    ledger.remember(inst_v, key="depot.r1", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="claude:sess1#1")
    ledger.remember(inst_v, key="depot.r2", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="claude:sess1#2")
    assert ledger.forget(inst_v, "depot.r1", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
    f2_v = ledger.forget(inst_v, "depot.r2", space="personal")
    assert f2_v["erasure_proof"]["turns_scrubbed"] == 1
    assert f2_v["erasure_proof"]["verified_zero_bytes"] is True
    assert sessions_query(inst_v, "SELECT content FROM messages")["rows"] == []
    assert b"Wattlebridge" not in (inst_v / "sessions.sqlite3").read_bytes()



