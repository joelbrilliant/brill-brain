from __future__ import annotations

import json
import sqlite3
import unicodedata
from pathlib import Path

from brill_brain import ledger, store, truth
from brill_brain.sessions.store import (
    get_session,
    import_sessions_jsonl,
    search_sessions,
    sessions_query,
)


def test_p0_1_all_unicode_sc_currencies_cjk_units_degrees_and_repeated_signs_preserved(tmp_path: Path):
    """P0-1: All 63 Unicode Sc currencies (including ฿), 100円, 100°C, ฿+100, and ++100 stay untouched across unlocked and locked retry."""
    all_sc = [chr(cp) for cp in range(0x110000) if unicodedata.category(chr(cp)) == "Sc"]
    assert len(truth._CURRENCY_CHARS) == len(all_sc), f"expected {len(all_sc)} Sc currencies, got {len(truth._CURRENCY_CHARS)}"

    for mode in ("unlocked", "locked"):
        inst = tmp_path / f"p37_p1_{mode}"
        store.init_instance(inst, name=f"p37_p1_{mode}", scope="personal", record_sessions=True)
        j = tmp_path / f"p1_{mode}.jsonl"
        j.write_text(
            "\n".join([
                json.dumps({"harness": "import", "session_id": "qty", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "q1", "role": "user", "content": "Count is 100 items"}]}),
                json.dumps({"harness": "import", "session_id": "thb", "started_at": "2026-09-01T10:01:00Z", "messages": [{"id": "t1", "role": "user", "content": "Noodles cost \u0e3f100 today"}]}),
                json.dumps({"harness": "import", "session_id": "jpy", "started_at": "2026-09-01T10:02:00Z", "messages": [{"id": "j1", "role": "user", "content": "Ticket costs 100\u5186 today"}]}),
                json.dumps({"harness": "import", "session_id": "deg", "started_at": "2026-09-01T10:03:00Z", "messages": [{"id": "d1", "role": "user", "content": "Water boils at 100\u00b0C today"}]}),
                json.dumps({"harness": "import", "session_id": "p_plain", "started_at": "2026-09-01T10:04:00Z", "messages": [{"id": "p1", "role": "user", "content": "Delta is +100 today"}]}),
                json.dumps({"harness": "import", "session_id": "p_thb", "started_at": "2026-09-01T10:05:00Z", "messages": [{"id": "p2", "role": "user", "content": "Baht delta is \u0e3f+100 today"}]}),
                json.dumps({"harness": "import", "session_id": "p_dbl", "started_at": "2026-09-01T10:06:00Z", "messages": [{"id": "p3", "role": "user", "content": "Counter expression ++100 today"}]}),
            ]) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j)

        ledger.remember(inst, key="order.qty", value="100", space="personal", confirmed=True, source_kind="session", source_location="import:qty#1")
        if mode == "locked":
            lk = sqlite3.connect(str(inst / "sessions.sqlite3"), timeout=0.1)
            try:
                lk.execute("BEGIN EXCLUSIVE")
                ledger.forget(inst, "order.qty", space="personal", purge_sessions="matching")
            finally:
                lk.rollback()
                lk.close()
        fg1 = ledger.forget(inst, "order.qty", space="personal", purge_sessions="matching")
        assert fg1["erasure_proof"]["verified_zero_bytes"] is True
        assert get_session(inst, "import:qty")["found"] is False
        assert [m["content"] for m in get_session(inst, "import:thb")["item"]["messages"]] == ["Noodles cost \u0e3f100 today"]
        assert [m["content"] for m in get_session(inst, "import:jpy")["item"]["messages"]] == ["Ticket costs 100\u5186 today"]
        assert [m["content"] for m in get_session(inst, "import:deg")["item"]["messages"]] == ["Water boils at 100\u00b0C today"]

        ledger.remember(inst, key="delta.val", value="+100", space="personal", confirmed=True, source_kind="session", source_location="import:p_plain#1")
        if mode == "locked":
            lk2 = sqlite3.connect(str(inst / "sessions.sqlite3"), timeout=0.1)
            try:
                lk2.execute("BEGIN EXCLUSIVE")
                ledger.forget(inst, "delta.val", space="personal", purge_sessions="matching")
            finally:
                lk2.rollback()
                lk2.close()
        fg2 = ledger.forget(inst, "delta.val", space="personal", purge_sessions="matching")
        assert fg2["erasure_proof"]["verified_zero_bytes"] is True
        assert get_session(inst, "import:p_plain")["found"] is False
        assert [m["content"] for m in get_session(inst, "import:p_thb")["item"]["messages"]] == ["Baht delta is \u0e3f+100 today"]
        assert [m["content"] for m in get_session(inst, "import:p_dbl")["item"]["messages"]] == ["Counter expression ++100 today"]


def test_p0_2_protected_same_ts_punctuated_and_exact_twins_survive_when_erased_turn_moves_timestamp(tmp_path: Path):
    """P0-2: [X@t1, X.@t1] and exact [X@t1, X@t1] -> forget #1 -> [survivor@t1, X@t2] suppresses X@t2 while preserving the sibling at t1."""
    x_txt = "Our depot road is Wattlebridge"
    t1 = "2026-09-01T10:01:00Z"
    t2 = "2026-09-01T10:02:00Z"

    for sib_txt in (f"{x_txt}.", x_txt):
        for kind in ("dup_id", "idless"):
            tag = "punct" if sib_txt != x_txt else "exact"
            inst = tmp_path / f"p37_p2_{tag}_{kind}"
            store.init_instance(inst, name=f"p37_p2_{tag}_{kind}", scope="personal", record_sessions=True)

            def _m(txt: str, ts: str) -> dict:
                d = {"role": "user", "content": txt, "timestamp": ts}
                if kind == "dup_id":
                    d["id"] = "dup"
                return d

            j1 = tmp_path / f"p2_1_{tag}_{kind}.jsonl"
            j1.write_text(
                json.dumps({
                    "harness": "import",
                    "session_id": "tw",
                    "started_at": "2026-09-01T10:00:00Z",
                    "messages": [_m(x_txt, t1), _m(sib_txt, t1)],
                }) + "\n",
                encoding="utf-8",
            )
            import_sessions_jsonl(inst, j1)
            ledger.remember(inst, key="depot.road", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:tw#1")
            assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["turns_scrubbed"] == 1

            j2 = tmp_path / f"p2_2_{tag}_{kind}.jsonl"
            j2.write_text(
                json.dumps({
                    "harness": "import",
                    "session_id": "tw",
                    "started_at": "2026-09-01T10:00:00Z",
                    "messages": [_m(sib_txt, t1), _m(x_txt, t2)],
                }) + "\n",
                encoding="utf-8",
            )
            import_sessions_jsonl(inst, j2)
            gs = get_session(inst, "import:tw")
            assert gs["found"] is True, f"{tag}/{kind}: protected sibling at t1 disappeared!"
            assert [m["content"] for m in gs["item"]["messages"]] == [sib_txt]


def test_p0_3_single_turn_forget_clears_reimported_original_and_new_ts_edited_copy_on_first_import(tmp_path: Path):
    """P0-3: [X@t1] -> forget #1 -> [X@t1, X.@t2] clears BOTH turns on first import with 0 bytes and unblocked sessions_query."""
    x_txt = "Our depot road is Wattlebridge"
    t1 = "2026-09-01T10:01:00Z"
    t2 = "2026-09-01T10:02:00Z"

    for kind in ("dup_id", "idless"):
        inst = tmp_path / f"p37_p3_{kind}"
        store.init_instance(inst, name=f"p37_p3_{kind}", scope="personal", record_sessions=True)

        def _m(txt: str, ts: str) -> dict:
            d = {"role": "user", "content": txt, "timestamp": ts}
            if kind == "dup_id":
                d["id"] = "dup"
            return d

        j1 = tmp_path / f"p3_1_{kind}.jsonl"
        j1.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "s3",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(x_txt, t1)],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j1)
        ledger.remember(inst, key="depot.road", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:s3#1")
        assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        j2 = tmp_path / f"p3_2_{kind}.jsonl"
        j2.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "s3",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(x_txt, t1), _m(f"{x_txt}.", t2)],
            }) + "\n",
            encoding="utf-8",
        )
        res = import_sessions_jsonl(inst, j2)
        assert res["physical_scrub_complete"] is True
        assert search_sessions(inst, "Wattlebridge") == []
        assert b"Wattlebridge" not in (inst / "sessions.sqlite3").read_bytes()
        assert sessions_query(inst, "SELECT content FROM messages")["rows"] == []
        assert get_session(inst, "import:s3")["found"] is False


def test_p1_4_matching_integer_with_surviving_grouped_unit_reports_zero_residual_hits(tmp_path: Path):
    """P1-4: Matching '100' with an isolated surviving '100,000km' session verifies cleanly with 0 residual hits both unlocked and locked."""
    for mode in ("unlocked", "locked"):
        inst = tmp_path / f"p37_p4_{mode}"
        store.init_instance(inst, name=f"p37_p4_{mode}", scope="personal", record_sessions=True)
        j = tmp_path / f"p4_{mode}.jsonl"
        j.write_text(
            "\n".join([
                json.dumps({"harness": "import", "session_id": "qty", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "q1", "role": "user", "content": "Count is 100 items"}]}),
                json.dumps({"harness": "import", "session_id": "km", "started_at": "2026-09-01T10:01:00Z", "messages": [{"id": "k1", "role": "user", "content": "Odometer reads 100,000km today"}]}),
            ]) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j)
        ledger.remember(inst, key="order.qty", value="100", space="personal", confirmed=True, source_kind="session", source_location="import:qty#1")
        if mode == "locked":
            lk = sqlite3.connect(str(inst / "sessions.sqlite3"), timeout=0.1)
            try:
                lk.execute("BEGIN EXCLUSIVE")
                ledger.forget(inst, "order.qty", space="personal", purge_sessions="matching")
            finally:
                lk.rollback()
                lk.close()
        fg = ledger.forget(inst, "order.qty", space="personal", purge_sessions="matching")
        assert fg["erasure_proof"]["verified_zero_bytes"] is True
        assert fg["erasure_proof"]["residual_hits"] == 0
        assert fg["erasure_proof"]["decoded_residual_hits"] == 0
        assert [m["content"] for m in get_session(inst, "import:km")["item"]["messages"]] == ["Odometer reads 100,000km today"]
