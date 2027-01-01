from __future__ import annotations

import io
import json
import os
import sqlite3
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


def test_p0_1_same_ts_pair_reimported_with_extra_edited_copy_clears_on_first_import(tmp_path: Path):
    """P0-1: [X@t1, Y@t1] -> forget X -> [X@t1, Y@t1, X.@t1] clears BOTH X and X. on the first import across dup-ID and ID-less."""
    x_txt = "Our depot road is Wattlebridge"
    y_txt = "Pack spare kettle Riverbend"
    t1 = "2026-09-01T10:01:00Z"

    for kind in ("dup_id", "idless"):
        inst = tmp_path / f"p35_p1_{kind}"
        store.init_instance(inst, name=f"p35_p1_{kind}", scope="personal", record_sessions=True)

        def _m(txt: str) -> dict:
            d = {"role": "user", "content": txt, "timestamp": t1}
            if kind == "dup_id":
                d["id"] = "dup"
            return d

        j1 = tmp_path / f"p1_1_{kind}.jsonl"
        j1.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "st1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(x_txt), _m(y_txt)],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j1)
        ledger.remember(inst, key="depot.road", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:st1#1")
        assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        j2 = tmp_path / f"p1_2_{kind}.jsonl"
        j2.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "st1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(x_txt), _m(y_txt), _m(f"{x_txt}.")],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j2)
        assert search_sessions(inst, "Wattlebridge") == []
        assert b"Wattlebridge" not in (inst / "sessions.sqlite3").read_bytes()
        qrows = sessions_query(inst, "SELECT content FROM messages ORDER BY seq")["rows"]
        assert [r["content"] for r in qrows] == [y_txt]


def test_p0_2_same_role_same_ts_punctuated_sibling_survives_forget_and_lone_reimport(tmp_path: Path):
    """P0-2: Same-role [X@t1, X.@t1] -> forget #1 keeps #2 visible immediately (fresh & v0.3.6 upgrade) and survives lone [X.@t1] import."""
    x_txt = "Our depot road is Wattlebridge"
    t1 = "2026-09-01T10:01:00Z"

    # (a) Fresh v1.0: dup-ID and ID-less
    for kind in ("dup_id", "idless"):
        inst = tmp_path / f"p35_p2_fresh_{kind}"
        store.init_instance(inst, name=f"p35_p2_{kind}", scope="personal", record_sessions=True)

        def _m(txt: str) -> dict:
            d = {"role": "user", "content": txt, "timestamp": t1}
            if kind == "dup_id":
                d["id"] = "dup"
            return d

        j1 = tmp_path / f"p2_1_{kind}.jsonl"
        j1.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "sp",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(x_txt), _m(f"{x_txt}.")],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j1)
        ledger.remember(inst, key="depot.road", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:sp#1")
        assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
        assert [m["content"] for m in get_session(inst, "import:sp")["item"]["messages"]] == [f"{x_txt}."]
        assert len(search_sessions(inst, "Wattlebridge")) == 1

        # Lone [X.@t1] must survive!
        j2 = tmp_path / f"p2_2_{kind}.jsonl"
        j2.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "sp",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(f"{x_txt}.")],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j2)
        assert [m["content"] for m in get_session(inst, "import:sp")["item"]["messages"]] == [f"{x_txt}."]
        assert len(search_sessions(inst, "Wattlebridge")) == 1

        # Reimporting both [X@t1, X.@t1] must suppress #1 and preserve #2!
        import_sessions_jsonl(inst, j1)
        assert [m["content"] for m in get_session(inst, "import:sp")["item"]["messages"]] == [f"{x_txt}."]

    # (b) Direct v0.3.6 upgrades across Claude, Codex, Antigravity
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p35")
    for harness in ("claude", "codex", "antigravity"):
        inst = tmp_path / f"p35_p2_upg_{harness}"
        croot = tmp_path / f"c_{harness}"
        xroot = tmp_path / f"x_{harness}"
        groot = tmp_path / f"g_{harness}"
        hdb = tmp_path / f"h_{harness}.db"
        ag_root = tmp_path / f"ag_{harness}"

        if harness == "claude":
            p = croot / "-tmp-c" / "sp.jsonl"
            p.parent.mkdir(parents=True, exist_ok=True)
            raw = "\n".join([
                json.dumps({"type": "user", "sessionId": "cl-sp", "timestamp": t1, "cwd": "/tmp/c", "message": {"role": "user", "content": x_txt}}),
                json.dumps({"type": "user", "sessionId": "cl-sp", "timestamp": t1, "cwd": "/tmp/c", "message": {"role": "user", "content": f"{x_txt}."}}),
            ]) + "\n"
            raw_lone = json.dumps({"type": "user", "sessionId": "cl-sp", "timestamp": t1, "cwd": "/tmp/c", "message": {"role": "user", "content": f"{x_txt}."}}) + "\n"
            sid = "claude:cl-sp"
        elif harness == "codex":
            p = xroot / "sp.jsonl"
            p.parent.mkdir(parents=True, exist_ok=True)
            meta = json.dumps({"type": "session_meta", "timestamp": "2026-09-01T10:00:00Z", "payload": {"id": "cx-sp", "cwd": "/tmp/x", "timestamp": "2026-09-01T10:00:00Z"}})
            raw = "\n".join([
                meta,
                json.dumps({"type": "response_item", "timestamp": t1, "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": x_txt}]}}),
                json.dumps({"type": "response_item", "timestamp": t1, "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": f"{x_txt}."}]}}),
            ]) + "\n"
            raw_lone = "\n".join([
                meta,
                json.dumps({"type": "response_item", "timestamp": t1, "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": f"{x_txt}."}]}}),
            ]) + "\n"
            sid = "codex:cx-sp"
        else:
            p = ag_root / "conv-sp" / ".system_generated" / "logs" / "transcript_full.jsonl"
            p.parent.mkdir(parents=True, exist_ok=True)
            raw = "\n".join([
                json.dumps({"type": "USER_INPUT", "created_at": t1, "content": x_txt}),
                json.dumps({"type": "USER_INPUT", "created_at": t1, "content": f"{x_txt}."}),
            ]) + "\n"
            raw_lone = json.dumps({"type": "USER_INPUT", "created_at": t1, "content": f"{x_txt}."}) + "\n"
            sid = "antigravity:conv-sp"

        p.write_text(raw, encoding="utf-8")
        _run_in_rev(
            rev_src,
            f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p35", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(xroot)!r}), Path({str(groot)!r}), Path({str(hdb)!r}), antigravity_root=Path({str(ag_root)!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="depot.road", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="{sid}#1")
""",
        )
        assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
        assert [m["content"] for m in get_session(inst, sid)["item"]["messages"]] == [f"{x_txt}."], f"{harness}: #2 hidden immediately after forget"
        assert len(search_sessions(inst, "Wattlebridge")) == 1

        p.write_text(raw_lone, encoding="utf-8")
        sync_sessions(inst, roots=SessionRoots(croot, xroot, groot, hdb, antigravity_root=ag_root))
        assert [m["content"] for m in get_session(inst, sid)["item"]["messages"]] == [f"{x_txt}."], f"{harness}: lone #2 deleted on sync"


def test_p0_3_p0_4_p0_5_currency_alnum_long_number_and_locked_retry_boundaries(tmp_path: Path):
    """P0-3/4/5: $100 preserves €100; 100 preserves XR100B; +$10,000,000 preserves +$10,000,000.50; locked retry of Bonus +$100 preserves Bonus +$100.50."""
    inst = tmp_path / "p35_num"
    store.init_instance(inst, name="p35_num", scope="personal", record_sessions=True)
    j = tmp_path / "num.jsonl"
    j.write_text(
        "\n".join([
            json.dumps({"harness": "import", "session_id": "usd", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "u1", "role": "user", "content": "Fee is $100 today"}]}),
            json.dumps({"harness": "import", "session_id": "eur", "started_at": "2026-09-01T10:01:00Z", "messages": [{"id": "e1", "role": "user", "content": "Fee is \u20ac100 today"}]}),
            json.dumps({"harness": "import", "session_id": "qty", "started_at": "2026-09-01T10:02:00Z", "messages": [{"id": "q1", "role": "user", "content": "Count is 100 items"}]}),
            json.dumps({"harness": "import", "session_id": "sku", "started_at": "2026-09-01T10:03:00Z", "messages": [{"id": "s1", "role": "user", "content": "Part code is XR100B today"}]}),
            json.dumps({"harness": "import", "session_id": "big1", "started_at": "2026-09-01T10:04:00Z", "messages": [{"id": "b1", "role": "user", "content": "Grant is +$10,000,000 today"}]}),
            json.dumps({"harness": "import", "session_id": "big2", "started_at": "2026-09-01T10:05:00Z", "messages": [{"id": "b2", "role": "user", "content": "Grant is +$10,000,000.50 today"}]}),
            json.dumps({"harness": "import", "session_id": "bon1", "started_at": "2026-09-01T10:06:00Z", "messages": [{"id": "m1", "role": "user", "content": "Approved Bonus +$100 today"}]}),
            json.dumps({"harness": "import", "session_id": "bon2", "started_at": "2026-09-01T10:07:00Z", "messages": [{"id": "m2", "role": "user", "content": "Approved Bonus +$100.50 today"}]}),
        ]) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, j)

    # P0-3a: $100 preserves €100
    ledger.remember(inst, key="fee.usd", value="$100", space="personal", confirmed=True, source_kind="session", source_location="import:usd#1")
    fg_usd = ledger.forget(inst, "fee.usd", space="personal", purge_sessions="matching")
    assert fg_usd["erasure_proof"]["verified_zero_bytes"] is True
    assert get_session(inst, "import:usd")["found"] is False
    assert [m["content"] for m in get_session(inst, "import:eur")["item"]["messages"]] == ["Fee is \u20ac100 today"]

    # P0-3b: 100 preserves XR100B (and €100)
    ledger.remember(inst, key="order.cnt", value="100", space="personal", confirmed=True, source_kind="session", source_location="import:qty#1")
    fg_qty = ledger.forget(inst, "order.cnt", space="personal", purge_sessions="matching")
    assert fg_qty["erasure_proof"]["verified_zero_bytes"] is True
    assert get_session(inst, "import:qty")["found"] is False
    assert [m["content"] for m in get_session(inst, "import:sku")["item"]["messages"]] == ["Part code is XR100B today"]
    assert [m["content"] for m in get_session(inst, "import:eur")["item"]["messages"]] == ["Fee is \u20ac100 today"]

    # P0-4: +$10,000,000 (12 chars!) preserves +$10,000,000.50
    ledger.remember(inst, key="grant.amt", value="+$10,000,000", space="personal", confirmed=True, source_kind="session", source_location="import:big1#1")
    fg_big = ledger.forget(inst, "grant.amt", space="personal", purge_sessions="matching")
    assert fg_big["erasure_proof"]["verified_zero_bytes"] is True
    assert get_session(inst, "import:big1")["found"] is False
    assert [m["content"] for m in get_session(inst, "import:big2")["item"]["messages"]] == ["Grant is +$10,000,000.50 today"]

    # P0-5: Locked retry of matching-forget 'Bonus +$100' preserves 'Bonus +$100.50'!
    ledger.remember(inst, key="pay.bonus", value="Bonus +$100", space="personal", confirmed=True, source_kind="session", source_location="import:bon1#1")
    lk = sqlite3.connect(str(inst / "sessions.sqlite3"), timeout=0.1)
    try:
        lk.execute("BEGIN EXCLUSIVE")
        fg_lk = ledger.forget(inst, "pay.bonus", space="personal", purge_sessions="matching")
        assert fg_lk["erasure_proof"]["verified_zero_bytes"] is False
    finally:
        lk.rollback()
        lk.close()
    fg_retry = ledger.forget(inst, "pay.bonus", space="personal", purge_sessions="matching")
    assert fg_retry["erasure_proof"]["verified_zero_bytes"] is True
    assert get_session(inst, "import:bon1")["found"] is False
    assert [m["content"] for m in get_session(inst, "import:bon2")["item"]["messages"]] == ["Approved Bonus +$100.50 today"]
