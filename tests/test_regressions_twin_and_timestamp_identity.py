"""Consolidated twin, duplicate-ID, timestamp-swap, and identity regression tests (Passes 32-38)."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from _helpers import (
    harness_roots,
    hold_db_lock,
    import_session,
    make_vault,
    restore_sessions_db,
    run_in_rev,
    seed_rev_vault,
    write_jsonl,
)
from brill_brain import ledger, store
from brill_brain.sessions import ingest as singest, store as sstore
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import (
    get_session,
    import_sessions_jsonl,
    search_sessions,
    sessions_query,
    sync_sessions,
)


def _msg(kind: str, content: str, ts: str | None = None, *, role: str = "user") -> dict[str, Any]:
    d: dict[str, Any] = {"role": role, "content": content}
    if ts is not None:
        d["timestamp"] = ts
    if kind == "dup_id":
        d["id"] = "dup"
    return d


def _msgs_content(inst: Path, sid: str) -> list[str]:
    return [m["content"] for m in get_session(inst, sid)["item"]["messages"]]


def _sql_contents(inst: Path) -> list[str]:
    return [r["content"] for r in sessions_query(inst, "SELECT content FROM messages ORDER BY seq")["rows"]]


def _write_v036_harness(
    harness: str,
    base: Path,
    sid_suffix: str,
    turns: list[tuple[object | None, str, str | None]],
    *,
    filename: str = "sess.jsonl",
) -> tuple[SessionRoots, Path, str, str]:
    """Write a native Claude/Codex/Antigravity transcript matching v0.3.6 producer formats."""
    croot, xroot, groot, hdb, ag_root = base / "c", base / "x", base / "g", base / "h.db", base / "ag"
    roots = SessionRoots(croot, xroot, groot, hdb, antigravity_root=ag_root)
    any_ts = any(ts is not None for _, _, ts in turns)

    if harness == "claude":
        p = croot / "-tmp-c" / filename
        sid = f"claude:cl-{sid_suffix}"
        rows = [
            {
                "type": "user",
                "sessionId": f"cl-{sid_suffix}",
                "cwd": "/tmp/c",
                "message": {"role": "user", "content": content},
                **({"uuid": str(mid)} if mid is not None else {}),
                **({"timestamp": ts} if ts is not None else {}),
            }
            for mid, content, ts in turns
        ]
    elif harness == "codex":
        p = xroot / filename
        sid = f"codex:cx-{sid_suffix}"
        meta_ts = {"timestamp": "2026-09-01T10:00:00Z"} if any_ts else {}
        rows = [
            {"type": "session_meta", **meta_ts, "payload": {"id": f"cx-{sid_suffix}", "cwd": "/tmp/x", **meta_ts}},
            *[
                {
                    "type": "response_item",
                    **({"timestamp": ts} if ts is not None else {}),
                    "payload": {
                        "type": "message",
                        **({"id": str(mid)} if mid is not None else {}),
                        "role": "user",
                        "content": [{"type": "input_text", "text": content}],
                    },
                }
                for mid, content, ts in turns
            ],
        ]
    else:
        p = ag_root / f"conv-{sid_suffix}" / ".system_generated" / "logs" / "transcript_full.jsonl"
        sid = f"antigravity:conv-{sid_suffix}"
        rows = [
            {
                "type": "USER_INPUT",
                **({"step_index": int(mid)} if mid is not None else {}),
                **({"created_at": ts} if ts is not None else {}),
                "content": content,
            }
            for mid, content, ts in turns
        ]

    raw = "\n".join(json.dumps(r) for r in rows) + "\n"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(raw, encoding="utf-8")
    return roots, p, sid, raw


# ---------------------------------------------------------------------------
# Pass 32 regressions (P0-2, P0-3, P0-4, P0-5, P1-6)
# ---------------------------------------------------------------------------


def test_p0_2_dup_timestamp_swap_after_forget_keeps_survivor_visible_and_durable(tmp_path: Path):
    """P0-2 (Pass 32): Both dup-ID and ID-less timestamp swaps ([X@t1, Y@t2] -> [Y@t1, X@t2]) keep Y visible and durable, while catching swapped-back X or X.."""
    x_txt = "Secret cabin code JuniperCottage"
    y_txt = "Pack spare wool socks Riverloop"
    t1, t2 = "2026-09-01T10:01:00Z", "2026-09-01T10:02:00Z"

    for kind in ("dup_id", "idless"):
        inst = make_vault(tmp_path, f"p32_p2_swap_{kind}")
        import_session(inst, tmp_path, [_msg(kind, x_txt, t1), _msg(kind, y_txt, t2)], session_id="sw")
        ledger.remember(inst, key="cabin.code", value="JuniperCottage", space="personal", confirmed=True, source_kind="session", source_location="import:sw#1")
        assert ledger.forget(inst, "cabin.code", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        j2 = write_jsonl(
            tmp_path / f"s2_{kind}.jsonl",
            [{"harness": "import", "session_id": "sw", "started_at": "2026-09-01T10:00:00Z", "messages": [_msg(kind, y_txt, t1), _msg(kind, x_txt, t2)]}],
        )
        import_sessions_jsonl(inst, j2)
        assert search_sessions(inst, "JuniperCottage") == []
        assert len(search_sessions(inst, "Riverloop")) == 1, f"{kind}: Y must be immediately visible after swap import"
        assert _msgs_content(inst, "import:sw") == [y_txt]

        # Repeat import AND lone Y@t1 import AND ledger-only restore must keep Y alive and X erased!
        import_sessions_jsonl(inst, j2)
        assert len(search_sessions(inst, "Riverloop")) == 1
        assert _msgs_content(inst, "import:sw") == [y_txt]
        assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes()

        import_session(inst, tmp_path, [_msg(kind, y_txt, t1)], session_id="sw")
        assert _msgs_content(inst, "import:sw") == [y_txt]

        # Swapping back with edited X.@t1 must still suppress X. while preserving Y@t2!
        import_session(inst, tmp_path, [_msg(kind, f"{x_txt}.", t1), _msg(kind, y_txt, t2)], session_id="sw")
        assert search_sessions(inst, "JuniperCottage") == []
        assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes()
        assert _msgs_content(inst, "import:sw") == [y_txt]


def test_p0_3_dup_edited_original_and_extra_copy_both_erased_before_and_after_forget(tmp_path: Path):
    """P0-3 (Pass 32): [dup:X@t1, dup:Y@t2] -> [dup:X.@t1, dup:Y@t2, dup:X@t3] suppresses BOTH X. and X (before and after forget) while preserving Y."""
    x_txt = "Our cabin address is JuniperCottage"
    y_txt = "Bring extra firewood"
    t1, t2, t3 = "2026-09-01T10:01:00Z", "2026-09-01T10:02:00Z", "2026-09-01T10:03:00Z"

    for kind in ("dup_id", "idless"):
        for timing in ("after_forget", "before_forget"):
            inst = make_vault(tmp_path, f"p32_p3_{kind}_{timing}")
            import_session(inst, tmp_path, [_msg(kind, x_txt, t1), _msg(kind, y_txt, t2)], session_id="s3")
            ledger.remember(inst, key="cabin.addr", value="JuniperCottage", space="personal", confirmed=True, source_kind="session", source_location="import:s3#1")

            j2_msgs = [_msg(kind, f"{x_txt}.", t1), _msg(kind, y_txt, t2), _msg(kind, x_txt, t3)]
            if timing == "after_forget":
                assert ledger.forget(inst, "cabin.addr", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
                import_session(inst, tmp_path, j2_msgs, session_id="s3")
            else:
                import_session(inst, tmp_path, j2_msgs, session_id="s3")
                fg = ledger.forget(inst, "cabin.addr", space="personal")
                assert fg["erasure_proof"]["verified_zero_bytes"] is True
                assert fg["erasure_proof"]["turns_scrubbed"] == 2

            assert search_sessions(inst, "JuniperCottage") == []
            assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes()
            assert _sql_contents(inst) == [y_txt]
            assert _msgs_content(inst, "import:s3") == [y_txt]


def test_p0_4_timestamp_collision_suppresses_edited_turn_and_preserves_colliding_turn(tmp_path: Path):
    """P0-4 (Pass 32): Forget X from [X@t1, Y@t2] (both dup-ID and ID-less), then import [X.@t1, Y@t2, K@t1] -> X. stays erased while Y and K survive."""
    x_txt = "Our cabin address is JuniperCottage"
    y_txt, k_txt = "Bring hiking boots", "Check ferry departure time"
    t1, t2 = "2026-09-01T10:01:00Z", "2026-09-01T10:02:00Z"

    for kind in ("dup_id", "idless"):
        inst = make_vault(tmp_path, f"p32_p4_{kind}")
        import_session(inst, tmp_path, [_msg(kind, x_txt, t1), _msg(kind, y_txt, t2)], session_id="s4")
        ledger.remember(inst, key="cabin.addr", value="JuniperCottage", space="personal", confirmed=True, source_kind="session", source_location="import:s4#1")
        assert ledger.forget(inst, "cabin.addr", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        import_session(inst, tmp_path, [_msg(kind, f"{x_txt}.", t1), _msg(kind, y_txt, t2), _msg(kind, k_txt, t1)], session_id="s4")
        assert search_sessions(inst, "JuniperCottage") == [], f"{kind}: edited X. leaked to FTS"
        assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes(), f"{kind}: edited X. leaked on disk"
        assert _msgs_content(inst, "import:s4") == [y_txt, k_txt]


def test_p0_5_offline_v036_undated_numeric_id_keeps_period_edit_protection(tmp_path: Path, rev_50e7ef3_src: Path):
    """P0-5 (Pass 32): On v0.3.6 (Claude, Codex, Antigravity), promote undated 401:X, remove transcript before forget, restore 401:X. and sync -> X. stays erased!"""
    x_txt, y_txt = "Vault passkey is Obsidian401", "Pack rain jacket"

    for harness in ("claude", "codex", "antigravity"):
        inst = tmp_path / f"p32_p5_{harness}"
        roots, p, sid, raw = _write_v036_harness(
            harness, tmp_path / f"r32_5_{harness}", "u401", [("401", x_txt, None), ("402", y_txt, None)], filename="u401.jsonl"
        )
        seed_rev_vault(
            rev_50e7ef3_src,
            inst,
            roots=roots,
            name="p32_p5",
            remembers=[{"key": "vault.pass", "value": "Obsidian401", "space": "personal", "confirmed": True, "source_kind": "session", "source_location": f"{sid}#1"}],
        )
        p.unlink()
        assert ledger.forget(inst, "vault.pass", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        p.write_text(raw.replace(x_txt, f"{x_txt}."), encoding="utf-8")
        sync_sessions(inst, roots=roots)
        assert search_sessions(inst, "Obsidian401") == [], f"{harness}: edited 401:X. resurrected!"
        assert b"Obsidian401" not in (inst / "sessions.sqlite3").read_bytes()
        assert _msgs_content(inst, sid) == [y_txt]


def test_p1_6_offline_v036_numeric_twins_preserve_other_twin_on_restore(tmp_path: Path, rev_50e7ef3_src: Path):
    """P1-6 (Pass 32): On v0.3.6 (Claude, Codex, Antigravity), forget either of [401:X@t1, 402:X@t2] offline, restore unchanged & sync -> the other twin survives!"""
    x_txt = "Harbour berth code is Garnet402"
    t1, t2 = "2026-09-01T10:01:00Z", "2026-09-01T10:05:00Z"

    for harness in ("claude", "codex", "antigravity"):
        for forget_idx in (1, 2):
            inst = tmp_path / f"p32_p6_{harness}_{forget_idx}"
            roots, p, sid, raw = _write_v036_harness(
                harness, tmp_path / f"r32_6_{harness}_{forget_idx}", "ntw", [("401", x_txt, t1), ("402", x_txt, t2)], filename="ntw.jsonl"
            )
            seed_rev_vault(
                rev_50e7ef3_src,
                inst,
                roots=roots,
                name="p32_p6",
                remembers=[{"key": "berth.code", "value": "Garnet402", "space": "personal", "confirmed": True, "source_kind": "session", "source_location": f"{sid}#{forget_idx}"}],
            )
            init_msgs = get_session(inst, sid)["item"]["messages"]
            want_ts = init_msgs[1]["timestamp"] if forget_idx == 1 else init_msgs[0]["timestamp"]

            p.unlink()
            assert ledger.forget(inst, "berth.code", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
            p.write_text(raw, encoding="utf-8")
            sync_sessions(inst, roots=roots)
            gs = get_session(inst, sid)
            assert gs["found"] is True, f"{harness}/forget#{forget_idx}: surviving numeric twin disappeared!"
            after = gs["item"]["messages"]
            assert len(after) == 1
            assert after[0]["content"] == x_txt
            assert after[0]["timestamp"] == want_ts


# ---------------------------------------------------------------------------
# Pass 33 regressions (P0-2, P0-3, P1-4, P1-5 & P1-6)
# ---------------------------------------------------------------------------


def test_p0_2_edited_timestamp_swap_suppresses_edited_secret_and_preserves_survivor(tmp_path: Path):
    """P0-2 (Pass 33): Forget X from [X@t1, Y@t2], then import [Y@t1, X.@t2] (both dup-ID and ID-less) -> X. stays erased and Y survives across repeats/swaps."""
    x_txt = "Our secret cottage code is JuniperCottage"
    y_txt = "Pack spare wool socks Riverloop"
    t1, t2 = "2026-09-01T10:01:00Z", "2026-09-01T10:02:00Z"

    for kind in ("dup_id", "idless"):
        for timing in ("after_forget", "before_forget"):
            inst = make_vault(tmp_path, f"p33_p2_{kind}_{timing}")
            import_session(inst, tmp_path, [_msg(kind, x_txt, t1), _msg(kind, y_txt, t2)], session_id="sw")
            ledger.remember(inst, key="cabin.code", value="JuniperCottage", space="personal", confirmed=True, source_kind="session", source_location="import:sw#1")

            j2 = write_jsonl(
                tmp_path / f"p33_p2_2_{kind}_{timing}.jsonl",
                [{"harness": "import", "session_id": "sw", "started_at": "2026-09-01T10:00:00Z", "messages": [_msg(kind, y_txt, t1), _msg(kind, f"{x_txt}.", t2)]}],
            )
            if timing == "after_forget":
                assert ledger.forget(inst, "cabin.code", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
                import_sessions_jsonl(inst, j2)
            else:
                import_sessions_jsonl(inst, j2)
                fg = ledger.forget(inst, "cabin.code", space="personal")
                assert fg["erasure_proof"]["verified_zero_bytes"] is True
                assert fg["erasure_proof"]["turns_scrubbed"] == 1

            assert search_sessions(inst, "JuniperCottage") == []
            assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes()
            assert _msgs_content(inst, "import:sw") == [y_txt]
            assert len(search_sessions(inst, "Riverloop")) == 1

            # Repeat import & lone Y@t1 & swapped-back [X.@t1, Y@t2] must keep Y alive and X erased
            import_sessions_jsonl(inst, j2)
            assert _msgs_content(inst, "import:sw") == [y_txt]

            import_session(inst, tmp_path, [_msg(kind, y_txt, t1)], session_id="sw")
            assert _msgs_content(inst, "import:sw") == [y_txt]

            import_session(inst, tmp_path, [_msg(kind, f"{x_txt}.", t1), _msg(kind, y_txt, t2)], session_id="sw")
            assert search_sessions(inst, "JuniperCottage") == []
            assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes()
            assert _msgs_content(inst, "import:sw") == [y_txt]


def test_p0_3_same_timestamp_edited_and_exact_copies_cleared_on_first_import(tmp_path: Path):
    """P0-3 (Pass 33): After forgetting X from [X@t1, Y@t2], importing [X.@t1, Y@t2, X@t1] clears BOTH copies on the first import (0 bytes, sessions_query unblocked)."""
    x_txt, y_txt = "Our cabin address is JuniperCottage", "Bring extra firewood"
    t1, t2 = "2026-09-01T10:01:00Z", "2026-09-01T10:02:00Z"

    for kind in ("dup_id", "idless"):
        inst = make_vault(tmp_path, f"p33_p3_{kind}")
        import_session(inst, tmp_path, [_msg(kind, x_txt, t1), _msg(kind, y_txt, t2)], session_id="s3")
        ledger.remember(inst, key="cabin.addr", value="JuniperCottage", space="personal", confirmed=True, source_kind="session", source_location="import:s3#1")
        assert ledger.forget(inst, "cabin.addr", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        import_session(inst, tmp_path, [_msg(kind, f"{x_txt}.", t1), _msg(kind, y_txt, t2), _msg(kind, x_txt, t1)], session_id="s3")
        assert search_sessions(inst, "JuniperCottage") == []
        assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes()
        assert _sql_contents(inst) == [y_txt]
        assert _msgs_content(inst, "import:s3") == [y_txt]


def test_p1_4_same_timestamp_collision_survivor_persists_after_erased_turn_removed(tmp_path: Path):
    """P1-4 (Pass 33): After forgetting X from [X@t1, Y@t2], importing [X.@t1, Y@t2, K@t1] then [Y@t2, K@t1] (or [K@t1]) keeps K alive while blocking returning X/X./X!."""
    x_txt, y_txt, k_txt = "Our cabin address is JuniperCottage", "Bring hiking boots", "Check ferry departure time"
    t1, t2 = "2026-09-01T10:01:00Z", "2026-09-01T10:02:00Z"

    for kind in ("dup_id", "idless"):
        inst = make_vault(tmp_path, f"p33_p4_{kind}")
        import_session(inst, tmp_path, [_msg(kind, x_txt, t1), _msg(kind, y_txt, t2)], session_id="s4")
        ledger.remember(inst, key="cabin.addr", value="JuniperCottage", space="personal", confirmed=True, source_kind="session", source_location="import:s4#1")
        assert ledger.forget(inst, "cabin.addr", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        import_session(inst, tmp_path, [_msg(kind, f"{x_txt}.", t1), _msg(kind, y_txt, t2), _msg(kind, k_txt, t1)], session_id="s4")
        assert _msgs_content(inst, "import:s4") == [y_txt, k_txt]

        import_session(inst, tmp_path, [_msg(kind, y_txt, t2), _msg(kind, k_txt, t1)], session_id="s4")
        assert _msgs_content(inst, "import:s4") == [y_txt, k_txt]

        # Lone K@t1 must also survive!
        import_session(inst, tmp_path, [_msg(kind, k_txt, t1)], session_id="s4")
        assert _msgs_content(inst, "import:s4") == [k_txt]

        # Returning X@t1 or X!@t1 must still be blocked!
        import_session(inst, tmp_path, [_msg(kind, f"{x_txt}!", t1), _msg(kind, y_txt, t2)], session_id="s4")
        assert search_sessions(inst, "JuniperCottage") == []
        assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes()
        assert _msgs_content(inst, "import:s4") == [y_txt]


def test_p1_5_and_p1_6_offline_v036_same_ts_and_undated_numeric_twins_preserve_exact_survivor(tmp_path: Path, rev_50e7ef3_src: Path):
    """P1-5 & P1-6 (Pass 33): Offline v0.3.6 [401:X@t1, 402:X@t1] and undated [401:X, 402:X] erase the forgotten twin and preserve the survivor across Claude, Codex, and Antigravity."""
    x_txt, t1 = "Harbour berth code is MeadowCreek", "2026-09-01T10:01:00Z"

    for ts_mode in ("same_ts", "undated"):
        ts_val = t1 if ts_mode == "same_ts" else None
        for harness in ("claude", "codex", "antigravity"):
            for forget_idx in (1, 2):
                inst = tmp_path / f"p33_{ts_mode}_{harness}_{forget_idx}"
                roots, p, sid, raw = _write_v036_harness(
                    harness,
                    tmp_path / f"r33_{ts_mode}_{harness}_{forget_idx}",
                    "tw",
                    [("401", x_txt, ts_val), ("402", x_txt, ts_val)],
                    filename="tw.jsonl",
                )
                seed_rev_vault(
                    rev_50e7ef3_src,
                    inst,
                    roots=roots,
                    name="p33",
                    remembers=[{"key": "berth.code", "value": "MeadowCreek", "space": "personal", "confirmed": True, "source_kind": "session", "source_location": f"{sid}#{forget_idx}"}],
                )
                p.unlink()
                assert ledger.forget(inst, "berth.code", space="personal")["erasure_proof"]["turns_scrubbed"] == 1

                p.write_text(raw, encoding="utf-8")
                sync_sessions(inst, roots=roots)
                gs = get_session(inst, sid)
                assert gs["found"] is True, f"{ts_mode}/{harness}/{forget_idx}: surviving twin disappeared"
                msgs = gs["item"]["messages"]
                assert len(msgs) == 1, f"{ts_mode}/{harness}/{forget_idx}: expected exactly 1 surviving twin, got {len(msgs)}"
                assert msgs[0]["content"] == x_txt
                expected_seq = 2 if forget_idx == 1 else 1
                assert msgs[0]["seq"] == expected_seq, f"{ts_mode}/{harness}/{forget_idx}: expected survivor seq {expected_seq}, got {msgs[0]['seq']}"


# ---------------------------------------------------------------------------
# Pass 34 regressions (P0-1, P0-2, P0-3)
# ---------------------------------------------------------------------------


def test_p0_1_same_timestamp_pair_edited_reimport_stays_suppressed_fresh_and_v036(tmp_path: Path, rev_50e7ef3_src: Path):
    """P0-1 (Pass 34): [X@t1, Y@t1] -> forget X -> [X.@t1, Y@t1] (and lone [Y@t1] / [X.@t1]) keeps X erased and Y alive on fresh v1 and v0.3.6 upgrades across all harnesses."""
    x_txt, y_txt = "Our depot road is Wattlebridge", "Pack spare kettle Riverbend"
    t1 = "2026-09-01T10:01:00Z"

    # (a) Fresh v1.0: both duplicate IDs and missing IDs
    for kind in ("dup_id", "idless"):
        inst = make_vault(tmp_path, f"p34_p1_fresh_{kind}")
        import_session(inst, tmp_path, [_msg(kind, x_txt, t1), _msg(kind, y_txt, t1)], session_id="st")
        ledger.remember(inst, key="depot.road", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:st#1")
        assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        import_session(inst, tmp_path, [_msg(kind, f"{x_txt}.", t1), _msg(kind, y_txt, t1)], session_id="st")
        assert search_sessions(inst, "Wattlebridge") == []
        assert b"Wattlebridge" not in (inst / "sessions.sqlite3").read_bytes()
        assert _sql_contents(inst) == [y_txt]

        # Lone Y@t1 must survive; lone X!@t1 must stay suppressed
        import_session(inst, tmp_path, [_msg(kind, y_txt, t1)], session_id="st")
        assert _msgs_content(inst, "import:st") == [y_txt]

        import_session(inst, tmp_path, [_msg(kind, f"{x_txt}!", t1)], session_id="st")
        assert search_sessions(inst, "Wattlebridge") == []
        assert b"Wattlebridge" not in (inst / "sessions.sqlite3").read_bytes()

    # (b) Direct v0.3.6 upgrades across Claude, Codex, and Antigravity (ID-less)
    for harness in ("claude", "codex", "antigravity"):
        inst = tmp_path / f"p34_p1_upg_{harness}"
        roots, p, sid, raw = _write_v036_harness(
            harness, tmp_path / f"r34_1_{harness}", "st", [(None, x_txt, t1), (None, y_txt, t1)], filename="st.jsonl"
        )
        seed_rev_vault(
            rev_50e7ef3_src,
            inst,
            roots=roots,
            name="p34",
            remembers=[{"key": "depot.road", "value": "Wattlebridge", "space": "personal", "confirmed": True, "source_kind": "session", "source_location": f"{sid}#1"}],
        )
        assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
        p.write_text(raw.replace(x_txt, f"{x_txt}."), encoding="utf-8")
        sync_sessions(inst, roots=roots)
        assert search_sessions(inst, "Wattlebridge") == [], f"{harness}: edited X.@t1 resurrected"
        assert b"Wattlebridge" not in (inst / "sessions.sqlite3").read_bytes()
        assert _msgs_content(inst, sid) == [y_txt]


def test_p0_2_swapped_timestamp_with_edited_and_exact_copies_clears_on_first_import(tmp_path: Path):
    """P0-2 (Pass 34): [X@t1, Y@t2] -> forget X -> [Y@t1, X.@t2, X@t2] clears BOTH X. and X on first import while preserving Y."""
    x_txt, y_txt = "Our depot road is Wattlebridge", "Pack spare kettle Riverbend"
    t1, t2 = "2026-09-01T10:01:00Z", "2026-09-01T10:02:00Z"

    for kind in ("dup_id", "idless"):
        inst = make_vault(tmp_path, f"p34_p2_{kind}")
        import_session(inst, tmp_path, [_msg(kind, x_txt, t1), _msg(kind, y_txt, t2)], session_id="sw2")
        ledger.remember(inst, key="depot.road", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:sw2#1")
        assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        import_session(inst, tmp_path, [_msg(kind, y_txt, t1), _msg(kind, f"{x_txt}.", t2), _msg(kind, x_txt, t2)], session_id="sw2")
        assert search_sessions(inst, "Wattlebridge") == []
        assert b"Wattlebridge" not in (inst / "sessions.sqlite3").read_bytes()
        assert _sql_contents(inst) == [y_txt]
        assert _msgs_content(inst, "import:sw2") == [y_txt]


def test_p0_3_preexisting_unlinked_punctuated_turn_survives_linked_forget_and_sync(tmp_path: Path):
    """P0-3 (Pass 34): [user:X@t1, assistant:X.@t2] -> forget #1 keeps #2 visible on reads and intact across subsequent sync."""
    x_txt = "Our depot road is Wattlebridge"
    t1, t2 = "2026-09-01T10:01:00Z", "2026-09-01T10:02:00Z"

    for kind in ("dup_id", "idless"):
        inst = make_vault(tmp_path, f"p34_p3_{kind}")
        j1 = write_jsonl(
            tmp_path / f"p34_p3_1_{kind}.jsonl",
            [{"harness": "import", "session_id": "ua", "started_at": "2026-09-01T10:00:00Z", "messages": [_msg(kind, x_txt, t1, role="user"), _msg(kind, f"{x_txt}.", t2, role="assistant")]}],
        )
        import_sessions_jsonl(inst, j1)
        ledger.remember(inst, key="depot.road", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:ua#1")
        fg = ledger.forget(inst, "depot.road", space="personal")
        assert fg["erasure_proof"]["turns_scrubbed"] == 1
        assert fg["erasure_proof"]["unlinked_session_matches"]

        # Reads MUST NOT hide #2, and reimporting MUST NOT delete #2!
        assert _msgs_content(inst, "import:ua") == [f"{x_txt}."]
        assert len(search_sessions(inst, "Wattlebridge")) == 1

        import_sessions_jsonl(inst, j1)
        assert _msgs_content(inst, "import:ua") == [f"{x_txt}."]
        assert len(search_sessions(inst, "Wattlebridge")) == 1


# ---------------------------------------------------------------------------
# Pass 35 regressions (P0-1, P0-2)
# ---------------------------------------------------------------------------


def test_p0_1_same_ts_pair_reimported_with_extra_edited_copy_clears_on_first_import(tmp_path: Path):
    """P0-1 (Pass 35): [X@t1, Y@t1] -> forget X -> [X@t1, Y@t1, X.@t1] clears BOTH X and X. on the first import across dup-ID and ID-less."""
    x_txt, y_txt = "Our depot road is Wattlebridge", "Pack spare kettle Riverbend"
    t1 = "2026-09-01T10:01:00Z"

    for kind in ("dup_id", "idless"):
        inst = make_vault(tmp_path, f"p35_p1_{kind}")
        import_session(inst, tmp_path, [_msg(kind, x_txt, t1), _msg(kind, y_txt, t1)], session_id="st1")
        ledger.remember(inst, key="depot.road", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:st1#1")
        assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        import_session(inst, tmp_path, [_msg(kind, x_txt, t1), _msg(kind, y_txt, t1), _msg(kind, f"{x_txt}.", t1)], session_id="st1")
        assert search_sessions(inst, "Wattlebridge") == []
        assert b"Wattlebridge" not in (inst / "sessions.sqlite3").read_bytes()
        assert _sql_contents(inst) == [y_txt]


def test_p0_2_same_role_same_ts_punctuated_sibling_survives_forget_and_lone_reimport(tmp_path: Path, rev_50e7ef3_src: Path):
    """P0-2 (Pass 35): Same-role [X@t1, X.@t1] -> forget #1 keeps #2 visible immediately (fresh & v0.3.6 upgrade) and survives lone [X.@t1] import."""
    x_txt, t1 = "Our depot road is Wattlebridge", "2026-09-01T10:01:00Z"

    # (a) Fresh v1.0: dup-ID and ID-less
    for kind in ("dup_id", "idless"):
        inst = make_vault(tmp_path, f"p35_p2_fresh_{kind}")
        j1 = write_jsonl(
            tmp_path / f"p35_p2_1_{kind}.jsonl",
            [{"harness": "import", "session_id": "sp", "started_at": "2026-09-01T10:00:00Z", "messages": [_msg(kind, x_txt, t1), _msg(kind, f"{x_txt}.", t1)]}],
        )
        import_sessions_jsonl(inst, j1)
        ledger.remember(inst, key="depot.road", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:sp#1")
        assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
        assert _msgs_content(inst, "import:sp") == [f"{x_txt}."]
        assert len(search_sessions(inst, "Wattlebridge")) == 1

        # Lone [X.@t1] must survive!
        import_session(inst, tmp_path, [_msg(kind, f"{x_txt}.", t1)], session_id="sp")
        assert _msgs_content(inst, "import:sp") == [f"{x_txt}."]
        assert len(search_sessions(inst, "Wattlebridge")) == 1

        # Reimporting both [X@t1, X.@t1] must suppress #1 and preserve #2!
        import_sessions_jsonl(inst, j1)
        assert _msgs_content(inst, "import:sp") == [f"{x_txt}."]

    # (b) Direct v0.3.6 upgrades across Claude, Codex, Antigravity
    for harness in ("claude", "codex", "antigravity"):
        inst = tmp_path / f"p35_p2_upg_{harness}"
        base = tmp_path / f"r35_2_{harness}"
        roots, _p, sid, _raw = _write_v036_harness(
            harness, base, "sp", [(None, x_txt, t1), (None, f"{x_txt}.", t1)], filename="sp.jsonl"
        )
        seed_rev_vault(
            rev_50e7ef3_src,
            inst,
            roots=roots,
            name="p35",
            remembers=[{"key": "depot.road", "value": "Wattlebridge", "space": "personal", "confirmed": True, "source_kind": "session", "source_location": f"{sid}#1"}],
        )
        assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
        assert _msgs_content(inst, sid) == [f"{x_txt}."], f"{harness}: #2 hidden immediately after forget"
        assert len(search_sessions(inst, "Wattlebridge")) == 1

        _write_v036_harness(harness, base, "sp", [(None, f"{x_txt}.", t1)], filename="sp.jsonl")
        sync_sessions(inst, roots=roots)
        assert _msgs_content(inst, sid) == [f"{x_txt}."], f"{harness}: lone #2 deleted on sync"


# ---------------------------------------------------------------------------
# Pass 36 regressions (P0-1, P0-2)
# ---------------------------------------------------------------------------


def test_p0_1_same_ts_punctuated_sibling_pair_still_blocks_exact_erased_return(tmp_path: Path, rev_50e7ef3_src: Path):
    """P0-1 (Pass 36): [X@t1, X.@t1] -> forget #1 -> lone [X@t1] stays erased (while lone [X.@t1] survives!) across fresh vaults and v0.3.6 upgrades."""
    x_txt, t1 = "Our depot road is Wattlebridge", "2026-09-01T10:01:00Z"

    # (a) Fresh v1.0: dup-ID and ID-less
    for kind in ("dup_id", "idless"):
        inst = make_vault(tmp_path, f"p36_p1_fresh_{kind}")
        import_session(inst, tmp_path, [_msg(kind, x_txt, t1), _msg(kind, f"{x_txt}.", t1)], session_id="sp1")
        ledger.remember(inst, key="depot.road", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:sp1#1")
        assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["turns_scrubbed"] == 1

        # Lone exact [X@t1] MUST stay suppressed!
        import_session(inst, tmp_path, [_msg(kind, x_txt, t1)], session_id="sp1")
        assert search_sessions(inst, "Wattlebridge") == []
        assert b"Wattlebridge" not in (inst / "sessions.sqlite3").read_bytes()
        assert get_session(inst, "import:sp1")["found"] is False

        # Lone punctuated sibling [X.@t1] MUST still survive!
        import_session(inst, tmp_path, [_msg(kind, f"{x_txt}.", t1)], session_id="sp1")
        assert _msgs_content(inst, "import:sp1") == [f"{x_txt}."]

    # (b) Direct v0.3.6 upgrades across Claude, Codex, Antigravity
    for harness in ("claude", "codex", "antigravity"):
        inst = tmp_path / f"p36_p1_upg_{harness}"
        base = tmp_path / f"r36_1_{harness}"
        roots, _p, sid, _raw = _write_v036_harness(
            harness, base, "sp1", [(None, x_txt, t1), (None, f"{x_txt}.", t1)], filename="sp1.jsonl"
        )
        seed_rev_vault(
            rev_50e7ef3_src,
            inst,
            roots=roots,
            name="p36",
            remembers=[{"key": "depot.road", "value": "Wattlebridge", "space": "personal", "confirmed": True, "source_kind": "session", "source_location": f"{sid}#1"}],
        )
        assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
        _write_v036_harness(harness, base, "sp1", [(None, x_txt, t1)], filename="sp1.jsonl")
        sync_sessions(inst, roots=roots)
        assert search_sessions(inst, "Wattlebridge") == [], f"{harness}: exact X resurrected!"
        assert b"Wattlebridge" not in (inst / "sessions.sqlite3").read_bytes()
        assert get_session(inst, sid)["found"] is False


def test_p0_2_multiple_same_timestamp_edited_copies_all_clear_on_first_import(tmp_path: Path):
    """P0-2 (Pass 36): [X@t1, Y@t1] -> forget X -> [X@t1, Y@t1, X.@t1, X!@t1] clears X, X., and X! on the first import."""
    x_txt, y_txt = "Our depot road is Wattlebridge", "Pack spare kettle Riverbend"
    t1 = "2026-09-01T10:01:00Z"

    for kind in ("dup_id", "idless"):
        inst = make_vault(tmp_path, f"p36_p2_{kind}")
        import_session(inst, tmp_path, [_msg(kind, x_txt, t1), _msg(kind, y_txt, t1)], session_id="m2")
        ledger.remember(inst, key="depot.road", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:m2#1")
        assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        import_session(inst, tmp_path, [_msg(kind, x_txt, t1), _msg(kind, y_txt, t1), _msg(kind, f"{x_txt}.", t1), _msg(kind, f"{x_txt}!", t1)], session_id="m2")
        assert search_sessions(inst, "Wattlebridge") == []
        assert b"Wattlebridge" not in (inst / "sessions.sqlite3").read_bytes()
        assert _sql_contents(inst) == [y_txt]


# ---------------------------------------------------------------------------
# Pass 37 regressions (P0-2, P0-3)
# ---------------------------------------------------------------------------


def test_p0_2_protected_same_ts_punctuated_and_exact_twins_survive_when_erased_turn_moves_timestamp(tmp_path: Path):
    """P0-2 (Pass 37): [X@t1, X.@t1] and exact [X@t1, X@t1] -> forget #1 -> [survivor@t1, X@t2] suppresses X@t2 while preserving the sibling at t1."""
    x_txt = "Our depot road is Wattlebridge"
    t1, t2 = "2026-09-01T10:01:00Z", "2026-09-01T10:02:00Z"

    for sib_txt in (f"{x_txt}.", x_txt):
        tag = "punct" if sib_txt != x_txt else "exact"
        for kind in ("dup_id", "idless"):
            inst = make_vault(tmp_path, f"p37_p2_{tag}_{kind}")
            import_session(inst, tmp_path, [_msg(kind, x_txt, t1), _msg(kind, sib_txt, t1)], session_id="tw")
            ledger.remember(inst, key="depot.road", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:tw#1")
            assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["turns_scrubbed"] == 1

            import_session(inst, tmp_path, [_msg(kind, sib_txt, t1), _msg(kind, x_txt, t2)], session_id="tw")
            gs = get_session(inst, "import:tw")
            assert gs["found"] is True, f"{tag}/{kind}: protected sibling at t1 disappeared!"
            assert [m["content"] for m in gs["item"]["messages"]] == [sib_txt]


def test_p0_3_single_turn_forget_clears_reimported_original_and_new_ts_edited_copy_on_first_import(tmp_path: Path):
    """P0-3 (Pass 37): [X@t1] -> forget #1 -> [X@t1, X.@t2] clears BOTH turns on first import with 0 bytes and unblocked sessions_query."""
    x_txt = "Our depot road is Wattlebridge"
    t1, t2 = "2026-09-01T10:01:00Z", "2026-09-01T10:02:00Z"

    for kind in ("dup_id", "idless"):
        inst = make_vault(tmp_path, f"p37_p3_{kind}")
        import_session(inst, tmp_path, [_msg(kind, x_txt, t1)], session_id="s3")
        ledger.remember(inst, key="depot.road", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:s3#1")
        assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        res = import_session(inst, tmp_path, [_msg(kind, x_txt, t1), _msg(kind, f"{x_txt}.", t2)], session_id="s3")
        assert res["physical_scrub_complete"] is True
        assert search_sessions(inst, "Wattlebridge") == []
        assert b"Wattlebridge" not in (inst / "sessions.sqlite3").read_bytes()
        assert sessions_query(inst, "SELECT content FROM messages")["rows"] == []
        assert get_session(inst, "import:s3")["found"] is False


# ---------------------------------------------------------------------------
# Pass 38 & v1.2 twin/erasure regressions
# ---------------------------------------------------------------------------


def test_p0_1_repeated_edited_replays_at_new_timestamps_stay_suppressed(tmp_path: Path):
    """P0-1 (Pass 38): Forget X@t1, import [X@t1, X.@t2], then [X@t1, X.@t3] -> BOTH replays stay 0 bytes and unblocked."""
    x_txt = "Our depot road is Wattlebridge"
    t1, t2, t3 = "2026-09-01T10:01:00Z", "2026-09-01T10:02:00Z", "2026-09-01T10:03:00Z"

    for kind in ("dup_id", "idless"):
        inst = make_vault(tmp_path, f"p38_p1_{kind}")
        import_session(inst, tmp_path, [_msg(kind, x_txt, t1)], session_id="rep")
        ledger.remember(inst, key="depot.road", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:rep#1")
        assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        for step, ts_new in ((2, t2), (3, t3)):
            res = import_session(inst, tmp_path, [_msg(kind, x_txt, t1), _msg(kind, f"{x_txt}.", ts_new)], session_id="rep")
            assert res["physical_scrub_complete"] is True
            assert search_sessions(inst, "Wattlebridge") == [], f"{kind} step {step}: X. resurrected"
            assert b"Wattlebridge" not in (inst / "sessions.sqlite3").read_bytes()
            assert sessions_query(inst, "SELECT content FROM messages")["rows"] == []
            assert get_session(inst, "import:rep")["found"] is False


def test_p0_2_protected_same_ts_punctuated_sibling_survives_moving_to_new_timestamp(tmp_path: Path):
    """P0-2 (Pass 38): [X@t1, X.@t1] -> forget #1 -> [X@t1, X.@t2] suppresses X@t1 while preserving X.@t2 across reads and reimports."""
    x_txt = "Our depot road is Wattlebridge"
    t1, t2 = "2026-09-01T10:01:00Z", "2026-09-01T10:02:00Z"

    for kind in ("dup_id", "idless"):
        inst = make_vault(tmp_path, f"p38_p2_{kind}")
        import_session(inst, tmp_path, [_msg(kind, x_txt, t1), _msg(kind, f"{x_txt}.", t1)], session_id="mv")
        ledger.remember(inst, key="depot.road", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:mv#1")
        assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["turns_scrubbed"] == 1

        import_session(inst, tmp_path, [_msg(kind, x_txt, t1), _msg(kind, f"{x_txt}.", t2)], session_id="mv")
        assert _msgs_content(inst, "import:mv") == [f"{x_txt}."]
        assert len(search_sessions(inst, "Wattlebridge")) == 1

        # Reimporting lone [X.@t2] must also keep it intact!
        import_session(inst, tmp_path, [_msg(kind, f"{x_txt}.", t2)], session_id="mv")
        assert _msgs_content(inst, "import:mv") == [f"{x_txt}."]


def test_twin_slot_protected_preserves_surviving_twins_in_step2_and_step3(tmp_path: Path):
    """v1.2 regression: twin_slot_protected is a set[int]; Steps 2 & 3 must use membership (`idx in ...`), not `== idx`."""
    x_txt, t1 = "Our depot road is Wattlebridge", "2026-09-01T10:01:00Z"

    for kind in ("idless", "dup_id"):
        inst_bak = make_vault(tmp_path, f"twin_bak_{kind}")
        import_session(inst_bak, tmp_path, [_msg(kind, f"{x_txt}.", t1), _msg(kind, x_txt, t1), _msg(kind, x_txt, t1)], session_id="tw", started_at=t1)

        inst = make_vault(tmp_path, f"twin_live_{kind}")
        j1 = write_jsonl(
            tmp_path / f"twin_j1_{kind}.jsonl",
            [{"harness": "import", "session_id": "tw", "started_at": t1, "messages": [_msg(kind, x_txt, t1)] * 3}],
        )
        import_sessions_jsonl(inst, j1)
        ledger.remember(inst, key="depot.road", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:tw#1")
        assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["turns_scrubbed"] == 1

        # Restore an offline sessions.sqlite3 snapshot where #1 was edited to `X.` and twins shifted into primary slot.
        restore_sessions_db(inst, inst_bak)

        got = get_session(inst, "import:tw")
        assert got["found"] is True
        msgs = [m["content"] for m in got["item"]["messages"]]
        assert msgs == [x_txt, x_txt], f"{kind}: expected 2 surviving exact twins, got {msgs}"
        hits = search_sessions(inst, "Wattlebridge")
        assert len(hits) == 1
        assert [ex["n"] for ex in hits[0]["excerpts"]] == [2, 3]
        # Offline snapshot still physically holds edited `X.` so raw SQL fails closed until sync purges it.
        with pytest.raises(RuntimeError, match="forgotten turn purge is pending"):
            sstore.sessions_query(inst, "SELECT content FROM messages")
        # Sync purges edited `X.` while preserving BOTH surviving exact twins via twin_slot_protected!
        empty_roots = harness_roots(tmp_path / f"empty_{kind}")
        sstore.sync_sessions(inst, roots=empty_roots)
        assert b"Wattlebridge." not in (inst / "sessions.sqlite3").read_bytes()
        assert sstore.sessions_query(inst, "SELECT content FROM messages ORDER BY seq")["rows"] == [
            {"content": x_txt},
            {"content": x_txt},
        ]

        # Second restore of the original [X, X, X] snapshot MUST still suppress forgotten #1 and return ONLY [2, 3]!
        inst_orig = make_vault(tmp_path, f"twin_orig_{kind}")
        import_sessions_jsonl(inst_orig, j1)
        restore_sessions_db(inst, inst_orig)
        got2 = get_session(inst, "import:tw")
        assert got2["found"] is True
        assert [m["seq"] for m in got2["item"]["messages"]] == [2, 3]
        hits2 = search_sessions(inst, "Wattlebridge")
        assert len(hits2) == 1 and [ex["n"] for ex in hits2[0]["excerpts"]] == [2, 3]
        sstore.sync_sessions(inst, roots=empty_roots)
        assert [r["seq"] for r in sstore.sessions_query(inst, "SELECT seq FROM messages ORDER BY seq")["rows"]] == [2, 3]


def test_both_forgotten_twins_and_interrupted_excluded_sync_erasure(tmp_path: Path, monkeypatch):
    """v1.2 regression: forgetting all twins suppresses edited restores; interrupted sync persists pending scrub; deferred scrub survives exclusion."""
    x_txt, t1 = "Our depot road is Wattlebridge", "2026-09-01T10:01:00Z"
    empty_roots = harness_roots(tmp_path / "empty_roots")

    # 1) Forget BOTH twins of [X, X] -> restore [X., X] -> 0 turns in get, search, post-sync SQL, and raw bytes!
    for kind in ("idless", "dup_id"):
        inst_bak = make_vault(tmp_path, f"both_bak_{kind}")
        import_session(inst_bak, tmp_path, [_msg(kind, f"{x_txt}.", t1), _msg(kind, x_txt, t1)], session_id="tw", started_at=t1)

        inst = make_vault(tmp_path, f"both_live_{kind}")
        import_session(inst, tmp_path, [_msg(kind, x_txt, t1), _msg(kind, x_txt, t1)], session_id="tw", started_at=t1)
        ledger.remember(inst, key="depot.r1", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:tw#1")
        ledger.remember(inst, key="depot.r2", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:tw#2")
        ledger.forget(inst, "depot.r1", space="personal")
        ledger.forget(inst, "depot.r2", space="personal")

        restore_sessions_db(inst, inst_bak)
        got = get_session(inst, "import:tw")
        assert (not got["found"]) or (got["item"]["messages"] == [] and "Wattlebridge" not in got["item"]["title"])
        assert search_sessions(inst, "Wattlebridge") == []
        sstore.sync_sessions(inst, roots=empty_roots)
        assert sessions_query(inst, "SELECT content FROM messages")["rows"] == []
        assert b"Wattlebridge" not in (inst / "sessions.sqlite3").read_bytes()

    # 2) Interrupted sync during excluded-session scan persists pending_physical_scrub and heals to 0 bytes on retry.
    inst3 = make_vault(tmp_path, "interrupt_sync")
    import_session(inst3, tmp_path, [{"role": "user", "content": "UnicornCobaltToken9911"}], session_id="sec", started_at=t1, cwd="/tmp/allowed")
    bak3 = tmp_path / "bak3.sqlite3"
    bak3.write_bytes((inst3 / "sessions.sqlite3").read_bytes())
    ledger.forget(inst3, "import:sec", space="personal")
    restore_sessions_db(inst3, bak3)
    (inst3 / "brain.toml").write_text((inst3 / "brain.toml").read_text() + '\nexclude_cwd_prefixes = ["/tmp/forbidden"]\n', encoding="utf-8")

    def _boom_excl(*_a, **_kw):
        raise sqlite3.OperationalError("simulated interrupt during excluded scan")

    with monkeypatch.context() as mp:
        mp.setattr(singest, "_purge_excluded_sessions_in_archive", _boom_excl)
        with pytest.raises(sqlite3.OperationalError):
            sstore.sync_sessions(inst3, roots=empty_roots)
    con_chk = sstore._connect_ro(inst3)
    try:
        assert store.has_pending_physical_scrub(con_chk) is not None
    finally:
        con_chk.close()
    res3 = sstore.sync_sessions(inst3, roots=empty_roots)
    assert res3["physical_scrub_complete"] is True
    assert b"UnicornCobaltToken9911" not in (inst3 / "sessions.sqlite3").read_bytes()

    # 3) Deferred matching forget target is preserved across workspace exclusion until retry forget collects its canaries.
    inst4 = make_vault(tmp_path, "defer_excl")
    j4 = write_jsonl(
        tmp_path / "j4.jsonl",
        [
            {"harness": "import", "session_id": "t_excl", "started_at": t1, "cwd": "/tmp/forbidden", "messages": [{"role": "user", "content": "SecretCanaryAmberFox77"}]},
            {"harness": "import", "session_id": "c_ok", "started_at": t1, "cwd": "/tmp/allowed", "messages": [{"role": "user", "content": "Copy mentions SecretCanaryAmberFox77"}]},
        ],
    )
    import_sessions_jsonl(inst4, j4)
    with monkeypatch.context() as mp:
        def _fail_collect(*_a, **_kw):
            raise sqlite3.OperationalError("locked during canary collection")

        mp.setattr(sstore, "collect_session_canaries", _fail_collect)
        res_f4 = ledger.forget(inst4, "import:t_excl", space="personal", purge_sessions="matching")
        assert res_f4["erasure_proof"]["verified_zero_bytes"] is False
    (inst4 / "brain.toml").write_text((inst4 / "brain.toml").read_text() + '\nexclude_cwd_prefixes = ["/tmp/forbidden"]\n', encoding="utf-8")
    sstore.sync_sessions(inst4, roots=empty_roots)
    assert search_sessions(inst4, "SecretCanaryAmberFox77") == []
    res_retry4 = ledger.forget(inst4, "import:t_excl", space="personal", purge_sessions="matching")
    assert res_retry4["erasure_proof"]["verified_zero_bytes"] is True
    assert b"SecretCanaryAmberFox77" not in (inst4 / "sessions.sqlite3").read_bytes()


def test_twin_complete_erasure_direct_scrub_and_partial_identity(tmp_path: Path, rev_50e7ef3_src: Path, run_in_rev):
    """v1.2 regression: forget both [X,X] blocks [X]/[X.] while preserving [Y]; 50e7ef3 sequential forgets; direct scrub after edit; 3/4-twin identity stability."""
    x_txt, t1 = "Our depot road is Wattlebridge", "2026-09-01T10:01:00Z"
    empty_roots = harness_roots(tmp_path / "empty_roots")

    # 1) Forget BOTH [X, X] -> import/restore [X] & [X.] suppressed; unrelated [Y] at t1 preserved.
    for kind in ("idless", "dup_id"):
        for rep_txt in (x_txt, f"{x_txt}."):
            tag = "dot" if rep_txt.endswith(".") else "ex"
            inst = make_vault(tmp_path, f"solo_{kind}_{tag}")
            import_session(inst, tmp_path, [_msg(kind, x_txt, t1), _msg(kind, x_txt, t1)], session_id="tw", started_at=t1)
            ledger.remember(inst, key="depot.r1", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:tw#1")
            ledger.remember(inst, key="depot.r2", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:tw#2")
            ledger.forget(inst, "depot.r1", space="personal")
            assert ledger.forget(inst, "depot.r2", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
            import_session(inst, tmp_path, [_msg(kind, rep_txt, t1)], session_id="tw", started_at=t1)
            assert search_sessions(inst, "Wattlebridge") == []
            assert sessions_query(inst, "SELECT content FROM messages")["rows"] == []
            assert b"Wattlebridge" not in (inst / "sessions.sqlite3").read_bytes()
            import_session(inst, tmp_path, [_msg(kind, "Unrelated picnic note", t1)], session_id="tw", started_at=t1)
            assert _sql_contents(inst) == ["Unrelated picnic note"]

        # 2) Promote #1 from [X, X], reimport [X., X], then forget #1 -> survivor stays visible across get/search/SQL/sync!
        inst_d = make_vault(tmp_path, f"dir_{kind}")
        import_session(inst_d, tmp_path, [_msg(kind, x_txt, t1), _msg(kind, x_txt, t1)], session_id="tw", started_at=t1)
        ledger.remember(inst_d, key="depot.r1", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:tw#1")
        import_session(inst_d, tmp_path, [_msg(kind, f"{x_txt}.", t1), _msg(kind, x_txt, t1)], session_id="tw", started_at=t1)
        assert ledger.forget(inst_d, "depot.r1", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
        assert _msgs_content(inst_d, "import:tw") == [x_txt]
        assert len(search_sessions(inst_d, "Wattlebridge")) == 1
        assert _sql_contents(inst_d) == [x_txt]
        sstore.sync_sessions(inst_d, roots=empty_roots)
        assert _sql_contents(inst_d) == [x_txt]

        # 3) Partial erasure turn identity: 3-twin [1,2] -> seq=3 (~3), 4-twin [1,2] -> repeated reimports stay [3, 4]!
        ib3 = make_vault(tmp_path, f"t3b_{kind}")
        import_session(ib3, tmp_path, [_msg(kind, f"{x_txt}.", t1), _msg(kind, x_txt, t1), _msg(kind, x_txt, t1)], session_id="tw", started_at=t1)
        inst3 = make_vault(tmp_path, f"t3_{kind}")
        import_session(inst3, tmp_path, [_msg(kind, x_txt, t1)] * 3, session_id="tw", started_at=t1)
        ledger.remember(inst3, key="depot.r1", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:tw#1")
        ledger.remember(inst3, key="depot.r2", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:tw#2")
        ledger.forget(inst3, "depot.r1", space="personal")
        ledger.forget(inst3, "depot.r2", space="personal")
        restore_sessions_db(inst3, ib3)
        sstore.sync_sessions(inst3, roots=empty_roots)
        rows3 = sessions_query(inst3, "SELECT seq, msg_key FROM messages ORDER BY seq")["rows"]
        assert len(rows3) == 1 and rows3[0]["seq"] == 3 and rows3[0]["msg_key"].endswith("~3")

        inst4 = make_vault(tmp_path, f"t4_{kind}")
        import_session(inst4, tmp_path, [_msg(kind, x_txt, t1)] * 4, session_id="tw", started_at=t1)
        ledger.remember(inst4, key="depot.r1", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:tw#1")
        ledger.remember(inst4, key="depot.r2", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:tw#2")
        ledger.forget(inst4, "depot.r1", space="personal")
        ledger.forget(inst4, "depot.r2", space="personal")
        for rep_i in range(3):
            msgs4 = [_msg(kind, f"{x_txt}.", t1), _msg(kind, x_txt, t1), _msg(kind, x_txt, t1), _msg(kind, x_txt, t1)]
            if rep_i > 0:
                msgs4.append({"role": "user", "content": f"extra {rep_i}", "timestamp": f"2026-09-01T10:0{rep_i+2}:00Z"})
            import_session(inst4, tmp_path, msgs4, session_id="tw", started_at=t1)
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
    empty_dir = tmp_path / "empty_roots"
    run_in_rev(
        rev_50e7ef3_src,
        f"""
from pathlib import Path
from brill_brain import store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions
inst = Path({str(inst_v)!r})
store.init_instance(inst, name="v036_ct", scope="personal", record_sessions=True)
empty = Path({str(empty_dir)!r})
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
