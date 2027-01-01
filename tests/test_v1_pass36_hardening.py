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


def test_p0_1_same_ts_punctuated_sibling_pair_still_blocks_exact_erased_return(tmp_path: Path):
    """P0-1: [X@t1, X.@t1] -> forget #1 -> lone [X@t1] stays erased (while lone [X.@t1] survives!) across fresh vaults and v0.3.6 upgrades."""
    x_txt = "Our depot road is Wattlebridge"
    t1 = "2026-09-01T10:01:00Z"

    # (a) Fresh v1.0: dup-ID and ID-less
    for kind in ("dup_id", "idless"):
        inst = tmp_path / f"p36_p1_fresh_{kind}"
        store.init_instance(inst, name=f"p36_p1_{kind}", scope="personal", record_sessions=True)

        def _m(txt: str) -> dict:
            d = {"role": "user", "content": txt, "timestamp": t1}
            if kind == "dup_id":
                d["id"] = "dup"
            return d

        j1 = tmp_path / f"p1_1_{kind}.jsonl"
        j1.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "sp1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(x_txt), _m(f"{x_txt}.")],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j1)
        ledger.remember(inst, key="depot.road", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:sp1#1")
        assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["turns_scrubbed"] == 1

        # Lone exact [X@t1] MUST stay suppressed!
        j_exact = tmp_path / f"p1_exact_{kind}.jsonl"
        j_exact.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "sp1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(x_txt)],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j_exact)
        assert search_sessions(inst, "Wattlebridge") == []
        assert b"Wattlebridge" not in (inst / "sessions.sqlite3").read_bytes()
        assert get_session(inst, "import:sp1")["found"] is False

        # Lone punctuated sibling [X.@t1] MUST still survive!
        j_sib = tmp_path / f"p1_sib_{kind}.jsonl"
        j_sib.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "sp1",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(f"{x_txt}.")],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j_sib)
        assert [m["content"] for m in get_session(inst, "import:sp1")["item"]["messages"]] == [f"{x_txt}."]

    # (b) Direct v0.3.6 upgrades across Claude, Codex, Antigravity
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p36")
    for harness in ("claude", "codex", "antigravity"):
        inst = tmp_path / f"p36_p1_upg_{harness}"
        croot = tmp_path / f"c_{harness}"
        xroot = tmp_path / f"x_{harness}"
        groot = tmp_path / f"g_{harness}"
        hdb = tmp_path / f"h_{harness}.db"
        ag_root = tmp_path / f"ag_{harness}"

        if harness == "claude":
            p = croot / "-tmp-c" / "sp1.jsonl"
            p.parent.mkdir(parents=True, exist_ok=True)
            raw = "\n".join([
                json.dumps({"type": "user", "sessionId": "cl-sp1", "timestamp": t1, "cwd": "/tmp/c", "message": {"role": "user", "content": x_txt}}),
                json.dumps({"type": "user", "sessionId": "cl-sp1", "timestamp": t1, "cwd": "/tmp/c", "message": {"role": "user", "content": f"{x_txt}."}}),
            ]) + "\n"
            raw_x = json.dumps({"type": "user", "sessionId": "cl-sp1", "timestamp": t1, "cwd": "/tmp/c", "message": {"role": "user", "content": x_txt}}) + "\n"
            sid = "claude:cl-sp1"
        elif harness == "codex":
            p = xroot / "sp1.jsonl"
            p.parent.mkdir(parents=True, exist_ok=True)
            meta = json.dumps({"type": "session_meta", "timestamp": "2026-09-01T10:00:00Z", "payload": {"id": "cx-sp1", "cwd": "/tmp/x", "timestamp": "2026-09-01T10:00:00Z"}})
            raw = "\n".join([
                meta,
                json.dumps({"type": "response_item", "timestamp": t1, "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": x_txt}]}}),
                json.dumps({"type": "response_item", "timestamp": t1, "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": f"{x_txt}."}]}}),
            ]) + "\n"
            raw_x = "\n".join([
                meta,
                json.dumps({"type": "response_item", "timestamp": t1, "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": x_txt}]}}),
            ]) + "\n"
            sid = "codex:cx-sp1"
        else:
            p = ag_root / "conv-sp1" / ".system_generated" / "logs" / "transcript_full.jsonl"
            p.parent.mkdir(parents=True, exist_ok=True)
            raw = "\n".join([
                json.dumps({"type": "USER_INPUT", "created_at": t1, "content": x_txt}),
                json.dumps({"type": "USER_INPUT", "created_at": t1, "content": f"{x_txt}."}),
            ]) + "\n"
            raw_x = json.dumps({"type": "USER_INPUT", "created_at": t1, "content": x_txt}) + "\n"
            sid = "antigravity:conv-sp1"

        p.write_text(raw, encoding="utf-8")
        _run_in_rev(
            rev_src,
            f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p36", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(xroot)!r}), Path({str(groot)!r}), Path({str(hdb)!r}), antigravity_root=Path({str(ag_root)!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="depot.road", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="{sid}#1")
""",
        )
        assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
        p.write_text(raw_x, encoding="utf-8")
        sync_sessions(inst, roots=SessionRoots(croot, xroot, groot, hdb, antigravity_root=ag_root))
        assert search_sessions(inst, "Wattlebridge") == [], f"{harness}: exact X resurrected!"
        assert b"Wattlebridge" not in (inst / "sessions.sqlite3").read_bytes()
        assert get_session(inst, sid)["found"] is False


def test_p0_2_multiple_same_timestamp_edited_copies_all_clear_on_first_import(tmp_path: Path):
    """P0-2: [X@t1, Y@t1] -> forget X -> [X@t1, Y@t1, X.@t1, X!@t1] clears X, X., and X! on the first import."""
    x_txt = "Our depot road is Wattlebridge"
    y_txt = "Pack spare kettle Riverbend"
    t1 = "2026-09-01T10:01:00Z"

    for kind in ("dup_id", "idless"):
        inst = tmp_path / f"p36_p2_{kind}"
        store.init_instance(inst, name=f"p36_p2_{kind}", scope="personal", record_sessions=True)

        def _m(txt: str) -> dict:
            d = {"role": "user", "content": txt, "timestamp": t1}
            if kind == "dup_id":
                d["id"] = "dup"
            return d

        j1 = tmp_path / f"p2_1_{kind}.jsonl"
        j1.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "m2",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(x_txt), _m(y_txt)],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j1)
        ledger.remember(inst, key="depot.road", value="Wattlebridge", space="personal", confirmed=True, source_kind="session", source_location="import:m2#1")
        assert ledger.forget(inst, "depot.road", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        j2 = tmp_path / f"p2_2_{kind}.jsonl"
        j2.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "m2",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(x_txt), _m(y_txt), _m(f"{x_txt}."), _m(f"{x_txt}!")],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j2)
        assert search_sessions(inst, "Wattlebridge") == []
        assert b"Wattlebridge" not in (inst / "sessions.sqlite3").read_bytes()
        qrows = sessions_query(inst, "SELECT content FROM messages ORDER BY seq")["rows"]
        assert [r["content"] for r in qrows] == [y_txt]


def test_p0_3_p0_4_p1_5_units_unicode_currencies_signed_prefix_and_persistent_substring_tombstone(tmp_path: Path):
    """P0-3/4/5: 100 preserves 100.5GB, 100,000km, ₩100; +100 preserves €+100 unlocked and locked; matching BlueOrchidVault blocks modified BlueOrchidVaultArchive replay."""
    inst = tmp_path / "p36_num"
    store.init_instance(inst, name="p36_num", scope="personal", record_sessions=True)
    j = tmp_path / "num36.jsonl"
    j.write_text(
        "\n".join([
            json.dumps({"harness": "import", "session_id": "qty", "started_at": "2026-09-01T10:00:00Z", "messages": [{"id": "q1", "role": "user", "content": "Count is 100 items"}]}),
            json.dumps({"harness": "import", "session_id": "gb", "started_at": "2026-09-01T10:01:00Z", "messages": [{"id": "g1", "role": "user", "content": "Disk usage is 100.5GB now"}]}),
            json.dumps({"harness": "import", "session_id": "km", "started_at": "2026-09-01T10:02:00Z", "messages": [{"id": "k1", "role": "user", "content": "Odometer reads 100,000km today"}]}),
            json.dumps({"harness": "import", "session_id": "krw", "started_at": "2026-09-01T10:03:00Z", "messages": [{"id": "w1", "role": "user", "content": "Snack cost \u20a9100 today"}]}),
            json.dumps({"harness": "import", "session_id": "p_plain", "started_at": "2026-09-01T10:04:00Z", "messages": [{"id": "p1", "role": "user", "content": "Delta is +100 today"}]}),
            json.dumps({"harness": "import", "session_id": "p_eur", "started_at": "2026-09-01T10:05:00Z", "messages": [{"id": "p2", "role": "user", "content": "Euro delta is \u20ac+100 today"}]}),
            json.dumps({"harness": "import", "session_id": "bov", "started_at": "2026-09-01T10:06:00Z", "messages": [{"role": "user", "content": "Version 1 of BlueOrchidVaultArchive", "timestamp": "2026-09-01T10:06:00Z"}]}),
        ]) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, j)

    # P0-3: 100 preserves 100.5GB, 100,000km, and ₩100
    ledger.remember(inst, key="order.qty", value="100", space="personal", confirmed=True, source_kind="session", source_location="import:qty#1")
    fg1 = ledger.forget(inst, "order.qty", space="personal", purge_sessions="matching")
    assert fg1["erasure_proof"]["verified_zero_bytes"] is True
    assert get_session(inst, "import:qty")["found"] is False
    assert [m["content"] for m in get_session(inst, "import:gb")["item"]["messages"]] == ["Disk usage is 100.5GB now"]
    assert [m["content"] for m in get_session(inst, "import:km")["item"]["messages"]] == ["Odometer reads 100,000km today"]
    assert [m["content"] for m in get_session(inst, "import:krw")["item"]["messages"]] == ["Snack cost \u20a9100 today"]

    # P0-4: +100 preserves €+100 unlocked (and locked control)
    ledger.remember(inst, key="delta.val", value="+100", space="personal", confirmed=True, source_kind="session", source_location="import:p_plain#1")
    fg2 = ledger.forget(inst, "delta.val", space="personal", purge_sessions="matching")
    assert fg2["erasure_proof"]["verified_zero_bytes"] is True
    assert get_session(inst, "import:p_plain")["found"] is False
    assert [m["content"] for m in get_session(inst, "import:p_eur")["item"]["messages"]] == ["Euro delta is \u20ac+100 today"]

    # P1-5: Matching BlueOrchidVault removes Version 1 of BlueOrchidVaultArchive and blocks Version 2 on ID-less reimport!
    ledger.remember(inst, key="vault.code", value="BlueOrchidVault", space="personal", confirmed=True)
    fg3 = ledger.forget(inst, "vault.code", space="personal", purge_sessions="matching")
    assert fg3["erasure_proof"]["verified_zero_bytes"] is True
    assert get_session(inst, "import:bov")["found"] is False

    j_v2 = tmp_path / "bov_v2.jsonl"
    j_v2.write_text(
        json.dumps({
            "harness": "import",
            "session_id": "bov",
            "started_at": "2026-09-01T10:06:00Z",
            "messages": [{"role": "user", "content": "Version 2 of BlueOrchidVaultArchive", "timestamp": "2026-09-01T10:07:00Z"}],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, j_v2)
    assert search_sessions(inst, "BlueOrchidVaultArchive") == []
    assert b"BlueOrchidVault" not in (inst / "sessions.sqlite3").read_bytes()
    assert get_session(inst, "import:bov")["found"] is False
