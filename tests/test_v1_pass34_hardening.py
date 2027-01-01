from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path

from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import (
    get_session,
    import_sessions_jsonl,
    search_sessions,
    sessions_query,
    sync_sessions,
)


def _export_git_revision(repo_root: Path, rev: str, dest: Path) -> Path:
    dest.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "archive", rev],
        check=True,
        stdout=subprocess.PIPE,
    )
    with tarfile.open(fileobj=io.BytesIO(proc.stdout), mode="r:") as tf:
        tf.extractall(dest)
    return dest / "src"


def _run_in_rev(rev_src: Path, script: str) -> str:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(rev_src)
    out = subprocess.run(
        [sys.executable, "-c", script],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert out.returncode == 0, f"legacy script failed:\nSTDOUT:\n{out.stdout}\nSTDERR:\n{out.stderr}"
    return out.stdout


def test_p0_1_same_timestamp_pair_edited_reimport_stays_suppressed_fresh_and_v036(tmp_path: Path):
    """P0-1: [X@t1, Y@t1] -> forget X -> [X.@t1, Y@t1] (and lone [Y@t1] / [X.@t1]) keeps X erased and Y alive on fresh v1 and v0.3.6 upgrades across all harnesses."""
    x_txt = "Our depot road is Wattlebridge"
    y_txt = "Pack spare kettle Riverbend"
    t1 = "2026-09-01T10:01:00Z"

    # (a) Fresh v1.0: both duplicate IDs and missing IDs
    for kind in ("dup_id", "idless"):
        inst = tmp_path / f"p34_p1_fresh_{kind}"
        store.init_instance(inst, name=f"p34_p1_{kind}", scope="personal", record_sessions=True)

        def _m(txt: str) -> dict:
            d = {"role": "user", "content": txt, "timestamp": t1}
            if kind == "dup_id":
                d["id"] = "dup"
            return d

        j1 = tmp_path / f"p1_1_{kind}.jsonl"
        j1.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "st",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(x_txt), _m(y_txt)],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j1)
        ledger.remember(inst, key="depot.road", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:st#1")
        assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        j2 = tmp_path / f"p1_2_{kind}.jsonl"
        j2.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "st",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(f"{x_txt}."), _m(y_txt)],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j2)
        assert search_sessions(inst, "Wattlebridge") == []
        assert b"Wattlebridge" not in (inst / "sessions.sqlite3").read_bytes()
        qrows = sessions_query(inst, "SELECT content FROM messages ORDER BY seq")["rows"]
        assert [r["content"] for r in qrows] == [y_txt]

        # Lone Y@t1 must survive; lone X.@t1 must stay suppressed
        j3 = tmp_path / f"p1_3_{kind}.jsonl"
        j3.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "st",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(y_txt)],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j3)
        assert [m["content"] for m in get_session(inst, "import:st")["item"]["messages"]] == [y_txt]

        j4 = tmp_path / f"p1_4_{kind}.jsonl"
        j4.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "st",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(f"{x_txt}!")],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j4)
        assert search_sessions(inst, "Wattlebridge") == []
        assert b"Wattlebridge" not in (inst / "sessions.sqlite3").read_bytes()

    # (b) Direct v0.3.6 upgrades across Claude, Codex, and Antigravity (ID-less and dup-ID)
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p34")
    for harness in ("claude", "codex", "antigravity"):
        inst = tmp_path / f"p34_p1_upg_{harness}"
        croot = tmp_path / f"c_{harness}"
        xroot = tmp_path / f"x_{harness}"
        groot = tmp_path / f"g_{harness}"
        hdb = tmp_path / f"h_{harness}.db"
        ag_root = tmp_path / f"ag_{harness}"

        if harness == "claude":
            p = croot / "-tmp-c" / "st.jsonl"
            p.parent.mkdir(parents=True, exist_ok=True)
            raw = "\n".join([
                json.dumps({"type": "user", "sessionId": "cl-st", "timestamp": t1, "cwd": "/tmp/c", "message": {"role": "user", "content": x_txt}}),
                json.dumps({"type": "user", "sessionId": "cl-st", "timestamp": t1, "cwd": "/tmp/c", "message": {"role": "user", "content": y_txt}}),
            ]) + "\n"
            sid = "claude:cl-st"
        elif harness == "codex":
            p = xroot / "st.jsonl"
            p.parent.mkdir(parents=True, exist_ok=True)
            raw = "\n".join([
                json.dumps({"type": "session_meta", "timestamp": "2026-09-01T10:00:00Z", "payload": {"id": "cx-st", "cwd": "/tmp/x", "timestamp": "2026-09-01T10:00:00Z"}}),
                json.dumps({"type": "response_item", "timestamp": t1, "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": x_txt}]}}),
                json.dumps({"type": "response_item", "timestamp": t1, "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": y_txt}]}}),
            ]) + "\n"
            sid = "codex:cx-st"
        else:
            p = ag_root / "conv-st" / ".system_generated" / "logs" / "transcript_full.jsonl"
            p.parent.mkdir(parents=True, exist_ok=True)
            raw = "\n".join([
                json.dumps({"type": "USER_INPUT", "created_at": t1, "content": x_txt}),
                json.dumps({"type": "USER_INPUT", "created_at": t1, "content": y_txt}),
            ]) + "\n"
            sid = "antigravity:conv-st"

        p.write_text(raw, encoding="utf-8")
        _run_in_rev(
            rev_src,
            f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p34", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(xroot)!r}), Path({str(groot)!r}), Path({str(hdb)!r}), antigravity_root=Path({str(ag_root)!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="depot.road", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="{sid}#1")
""",
        )
        assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
        p.write_text(raw.replace(x_txt, f"{x_txt}."), encoding="utf-8")
        sync_sessions(inst, roots=SessionRoots(croot, xroot, groot, hdb, antigravity_root=ag_root))
        assert search_sessions(inst, "Wattlebridge") == [], f"{harness}: edited X.@t1 resurrected"
        assert b"Wattlebridge" not in (inst / "sessions.sqlite3").read_bytes()
        assert [m["content"] for m in get_session(inst, sid)["item"]["messages"]] == [y_txt]


def test_p0_2_swapped_timestamp_with_edited_and_exact_copies_clears_on_first_import(tmp_path: Path):
    """P0-2: [X@t1, Y@t2] -> forget X -> [Y@t1, X.@t2, X@t2] clears BOTH X. and X on first import while preserving Y."""
    x_txt = "Our depot road is Wattlebridge"
    y_txt = "Pack spare kettle Riverbend"
    t1 = "2026-09-01T10:01:00Z"
    t2 = "2026-09-01T10:02:00Z"

    for kind in ("dup_id", "idless"):
        inst = tmp_path / f"p34_p2_{kind}"
        store.init_instance(inst, name=f"p34_p2_{kind}", scope="personal", record_sessions=True)

        def _m(txt: str, ts: str) -> dict:
            d = {"role": "user", "content": txt, "timestamp": ts}
            if kind == "dup_id":
                d["id"] = "dup"
            return d

        j1 = tmp_path / f"p2_1_{kind}.jsonl"
        j1.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "sw2",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(x_txt, t1), _m(y_txt, t2)],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j1)
        ledger.remember(inst, key="depot.road", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:sw2#1")
        assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        j2 = tmp_path / f"p2_2_{kind}.jsonl"
        j2.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "sw2",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(y_txt, t1), _m(f"{x_txt}.", t2), _m(x_txt, t2)],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j2)
        assert search_sessions(inst, "Wattlebridge") == []
        assert b"Wattlebridge" not in (inst / "sessions.sqlite3").read_bytes()
        qrows = sessions_query(inst, "SELECT content FROM messages ORDER BY seq")["rows"]
        assert [r["content"] for r in qrows] == [y_txt]
        assert [m["content"] for m in get_session(inst, "import:sw2")["item"]["messages"]] == [y_txt]


def test_p0_3_preexisting_unlinked_punctuated_turn_survives_linked_forget_and_sync(tmp_path: Path):
    """P0-3: [user:X@t1, assistant:X.@t2] -> forget #1 keeps #2 visible on reads and intact across subsequent sync."""
    x_txt = "Our depot road is Wattlebridge"
    t1 = "2026-09-01T10:01:00Z"
    t2 = "2026-09-01T10:02:00Z"

    for kind in ("dup_id", "idless"):
        inst = tmp_path / f"p34_p3_{kind}"
        store.init_instance(inst, name=f"p34_p3_{kind}", scope="personal", record_sessions=True)

        def _m(role: str, txt: str, ts: str) -> dict:
            d = {"role": role, "content": txt, "timestamp": ts}
            if kind == "dup_id":
                d["id"] = "dup"
            return d

        j1 = tmp_path / f"p3_1_{kind}.jsonl"
        j1.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "ua",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m("user", x_txt, t1), _m("assistant", f"{x_txt}.", t2)],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j1)
        ledger.remember(inst, key="depot.road", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:ua#1")
        fg = ledger.forget(inst, "depot.road", space="personal")
        assert fg["erasure_proof"]["turns_scrubbed"] == 1
        assert fg["erasure_proof"]["unlinked_session_matches"]

        # Reads MUST NOT hide #2, and reimporting MUST NOT delete #2!
        assert [m["content"] for m in get_session(inst, "import:ua")["item"]["messages"]] == [f"{x_txt}."]
        assert len(search_sessions(inst, "Wattlebridge")) == 1

        import_sessions_jsonl(inst, j1)
        assert [m["content"] for m in get_session(inst, "import:ua")["item"]["messages"]] == [f"{x_txt}."]
        assert len(search_sessions(inst, "Wattlebridge")) == 1


def test_p0_4_and_p1_5_grouped_decimal_and_unicode_minus_currency_erasure_parity(tmp_path: Path):
    """P0-4 & P1-5: Matching '100' preserves '-$1,100' and Unicode '−€100' with verified_zero_bytes=True; matching '+$100' preserves '+$100.50'."""
    inst = tmp_path / "p34_p4"
    store.init_instance(inst, name="p34_p4", scope="personal", record_sessions=True)
    j = tmp_path / "p4.jsonl"
    j.write_text(
        "\n".join([
            json.dumps({
                "harness": "import",
                "session_id": "qty",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [{"id": "q1", "role": "user", "content": "Order count is 100 boxes"}],
            }),
            json.dumps({
                "harness": "import",
                "session_id": "bigref",
                "started_at": "2026-09-01T10:05:00Z",
                "messages": [{"id": "b1", "role": "user", "content": "Customer refund is -$1,100 today"}],
            }),
            json.dumps({
                "harness": "import",
                "session_id": "euroref",
                "started_at": "2026-09-01T10:06:00Z",
                "messages": [{"id": "e1", "role": "user", "content": "European credit is \u2212\u20ac100 today"}],
            }),
            json.dumps({
                "harness": "import",
                "session_id": "plusint",
                "started_at": "2026-09-01T10:10:00Z",
                "messages": [{"id": "p1", "role": "user", "content": "Bonus adjustment is +$100."}],
            }),
            json.dumps({
                "harness": "import",
                "session_id": "plusdec",
                "started_at": "2026-09-01T10:11:00Z",
                "messages": [{"id": "p2", "role": "user", "content": "Fee adjustment is +$100.50 today"}],
            }),
        ]) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, j)

    ledger.remember(inst, key="order.qty", value="100", space="personal", confirmed=True, source_kind="session", source_location="import:qty#1")
    fg1 = ledger.forget(inst, "order.qty", space="personal", purge_sessions="matching")
    assert fg1["erasure_proof"]["verified_zero_bytes"] is True
    assert fg1["erasure_proof"]["residual_hits"] == 0
    assert get_session(inst, "import:qty")["found"] is False
    assert [m["content"] for m in get_session(inst, "import:bigref")["item"]["messages"]] == ["Customer refund is -$1,100 today"]
    assert [m["content"] for m in get_session(inst, "import:euroref")["item"]["messages"]] == ["European credit is \u2212\u20ac100 today"]

    ledger.remember(inst, key="bonus.adj", value="+$100", space="personal", confirmed=True, source_kind="session", source_location="import:plusint#1")
    fg2 = ledger.forget(inst, "bonus.adj", space="personal", purge_sessions="matching")
    assert fg2["erasure_proof"]["verified_zero_bytes"] is True
    assert get_session(inst, "import:plusint")["found"] is False
    assert [m["content"] for m in get_session(inst, "import:plusdec")["item"]["messages"]] == ["Fee adjustment is +$100.50 today"]

    # Replay must keep -$1,100, −€100, and +$100.50 intact while keeping 100 and +$100 suppressed!
    import_sessions_jsonl(inst, j)
    assert get_session(inst, "import:qty")["found"] is False
    assert get_session(inst, "import:plusint")["found"] is False
    assert [m["content"] for m in get_session(inst, "import:bigref")["item"]["messages"]] == ["Customer refund is -$1,100 today"]
    assert [m["content"] for m in get_session(inst, "import:euroref")["item"]["messages"]] == ["European credit is \u2212\u20ac100 today"]
    assert [m["content"] for m in get_session(inst, "import:plusdec")["item"]["messages"]] == ["Fee adjustment is +$100.50 today"]
