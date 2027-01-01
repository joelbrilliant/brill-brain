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


def test_p0_1_unsigned_numbers_and_multiword_language_boundaries_never_collide(tmp_path: Path):
    """P0-1: Matching forget of '100' preserves '-$100' / '+$100' / '-A$100'; forgetting 'We use C' preserves 'We use C++' / 'We use C#'."""
    inst = tmp_path / "p33_p1"
    store.init_instance(inst, name="p33_p1", scope="personal", record_sessions=True)
    j = tmp_path / "p1.jsonl"
    j.write_text(
        "\n".join(
            [
                json.dumps({
                    "harness": "import",
                    "session_id": "s_qty",
                    "started_at": "2026-09-01T10:00:00Z",
                    "messages": [{"id": "a1", "role": "user", "content": "Invoice total is 100 units"}],
                }),
                json.dumps({
                    "harness": "import",
                    "session_id": "s_neg_usd",
                    "started_at": "2026-09-01T10:05:00Z",
                    "messages": [{"id": "a2", "role": "user", "content": "Refund adjustment is -$100 today"}],
                }),
                json.dumps({
                    "harness": "import",
                    "session_id": "s_neg_aud",
                    "started_at": "2026-09-01T10:06:00Z",
                    "messages": [{"id": "a3", "role": "user", "content": "Debit adjustment is -A$100 today"}],
                }),
                json.dumps({
                    "harness": "import",
                    "session_id": "s_c",
                    "started_at": "2026-09-01T10:10:00Z",
                    "messages": [{"id": "c1", "role": "user", "content": "We use C for the firmware"}],
                }),
                json.dumps({
                    "harness": "import",
                    "session_id": "s_cpp",
                    "started_at": "2026-09-01T10:15:00Z",
                    "messages": [{"id": "c2", "role": "user", "content": "We use C++ for the engine"}],
                }),
                json.dumps({
                    "harness": "import",
                    "session_id": "s_cs",
                    "started_at": "2026-09-01T10:16:00Z",
                    "messages": [{"id": "c3", "role": "user", "content": "We use C# for the tooling"}],
                }),
            ]
        ) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, j)

    ledger.remember(inst, key="inv.count", value="100", space="personal", confirmed=True, source_kind="session", source_location="import:s_qty#1")
    fg1 = ledger.forget(inst, "inv.count", space="personal", purge_sessions="matching")
    assert fg1["erasure_proof"]["verified_zero_bytes"] is True
    assert get_session(inst, "import:s_qty")["found"] is False
    assert [m["content"] for m in get_session(inst, "import:s_neg_usd")["item"]["messages"]] == ["Refund adjustment is -$100 today"]
    assert [m["content"] for m in get_session(inst, "import:s_neg_aud")["item"]["messages"]] == ["Debit adjustment is -A$100 today"]

    ledger.remember(inst, key="stack.lang", value="We use C", space="personal", confirmed=True, source_kind="session", source_location="import:s_c#1")
    fg2 = ledger.forget(inst, "stack.lang", space="personal", purge_sessions="matching")
    assert fg2["erasure_proof"]["verified_zero_bytes"] is True
    assert get_session(inst, "import:s_c")["found"] is False
    assert [m["content"] for m in get_session(inst, "import:s_cpp")["item"]["messages"]] == ["We use C++ for the engine"]
    assert [m["content"] for m in get_session(inst, "import:s_cs")["item"]["messages"]] == ["We use C# for the tooling"]


def test_p0_2_edited_timestamp_swap_suppresses_edited_secret_and_preserves_survivor(tmp_path: Path):
    """P0-2: Forget X from [X@t1, Y@t2], then import [Y@t1, X.@t2] (both dup-ID and ID-less) -> X. stays erased and Y survives across repeats/swaps."""
    x_txt = "Our secret cottage code is JuniperCottage"
    y_txt = "Pack spare wool socks Riverloop"
    t1 = "2026-09-01T10:01:00Z"
    t2 = "2026-09-01T10:02:00Z"

    for kind in ("dup_id", "idless"):
        for timing in ("after_forget", "before_forget"):
            inst = tmp_path / f"p33_p2_{kind}_{timing}"
            store.init_instance(inst, name=f"p33_p2_{kind}_{timing}", scope="personal", record_sessions=True)

            def _m(txt: str, ts: str) -> dict:
                d = {"role": "user", "content": txt, "timestamp": ts}
                if kind == "dup_id":
                    d["id"] = "dup"
                return d

            j1 = tmp_path / f"p2_1_{kind}_{timing}.jsonl"
            j1.write_text(
                json.dumps({
                    "harness": "import",
                    "session_id": "sw",
                    "started_at": "2026-09-01T10:00:00Z",
                    "messages": [_m(x_txt, t1), _m(y_txt, t2)],
                }) + "\n",
                encoding="utf-8",
            )
            import_sessions_jsonl(inst, j1)
            ledger.remember(inst, key="cabin.code", value="JuniperCottage", space="personal", confirmed=True, source_kind="session", source_location="import:sw#1")

            j2 = tmp_path / f"p2_2_{kind}_{timing}.jsonl"
            j2.write_text(
                json.dumps({
                    "harness": "import",
                    "session_id": "sw",
                    "started_at": "2026-09-01T10:00:00Z",
                    "messages": [_m(y_txt, t1), _m(f"{x_txt}.", t2)],
                }) + "\n",
                encoding="utf-8",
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
            assert [m["content"] for m in get_session(inst, "import:sw")["item"]["messages"]] == [y_txt]
            assert len(search_sessions(inst, "Riverloop")) == 1

            # Repeat import & lone Y@t1 & swapped-back [X.@t1, Y@t2] must keep Y alive and X erased
            import_sessions_jsonl(inst, j2)
            assert [m["content"] for m in get_session(inst, "import:sw")["item"]["messages"]] == [y_txt]

            j3 = tmp_path / f"p2_3_{kind}_{timing}.jsonl"
            j3.write_text(
                json.dumps({
                    "harness": "import",
                    "session_id": "sw",
                    "started_at": "2026-09-01T10:00:00Z",
                    "messages": [_m(y_txt, t1)],
                }) + "\n",
                encoding="utf-8",
            )
            import_sessions_jsonl(inst, j3)
            assert [m["content"] for m in get_session(inst, "import:sw")["item"]["messages"]] == [y_txt]

            j4 = tmp_path / f"p2_4_{kind}_{timing}.jsonl"
            j4.write_text(
                json.dumps({
                    "harness": "import",
                    "session_id": "sw",
                    "started_at": "2026-09-01T10:00:00Z",
                    "messages": [_m(f"{x_txt}.", t1), _m(y_txt, t2)],
                }) + "\n",
                encoding="utf-8",
            )
            import_sessions_jsonl(inst, j4)
            assert search_sessions(inst, "JuniperCottage") == []
            assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes()
            assert [m["content"] for m in get_session(inst, "import:sw")["item"]["messages"]] == [y_txt]


def test_p0_3_same_timestamp_edited_and_exact_copies_cleared_on_first_import(tmp_path: Path):
    """P0-3: After forgetting X from [X@t1, Y@t2], importing [X.@t1, Y@t2, X@t1] clears BOTH copies on the first import (0 bytes, sessions_query unblocked)."""
    x_txt = "Our cabin address is JuniperCottage"
    y_txt = "Bring extra firewood"
    t1 = "2026-09-01T10:01:00Z"
    t2 = "2026-09-01T10:02:00Z"

    for kind in ("dup_id", "idless"):
        inst = tmp_path / f"p33_p3_{kind}"
        store.init_instance(inst, name=f"p33_p3_{kind}", scope="personal", record_sessions=True)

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
                "messages": [_m(x_txt, t1), _m(y_txt, t2)],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j1)
        ledger.remember(inst, key="cabin.addr", value="JuniperCottage", space="personal", confirmed=True, source_kind="session", source_location="import:s3#1")
        assert ledger.forget(inst, "cabin.addr", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        j2 = tmp_path / f"p3_2_{kind}.jsonl"
        j2.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "s3",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(f"{x_txt}.", t1), _m(y_txt, t2), _m(x_txt, t1)],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j2)
        assert search_sessions(inst, "JuniperCottage") == []
        assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes()
        qrows = sessions_query(inst, "SELECT content FROM messages ORDER BY seq")["rows"]
        assert [r["content"] for r in qrows] == [y_txt]
        assert [m["content"] for m in get_session(inst, "import:s3")["item"]["messages"]] == [y_txt]


def test_p1_4_same_timestamp_collision_survivor_persists_after_erased_turn_removed(tmp_path: Path):
    """P1-4: After forgetting X from [X@t1, Y@t2], importing [X.@t1, Y@t2, K@t1] then [Y@t2, K@t1] (or [K@t1]) keeps K alive while blocking returning X/X./X!."""
    x_txt = "Our cabin address is JuniperCottage"
    y_txt = "Bring hiking boots"
    k_txt = "Check ferry departure time"
    t1 = "2026-09-01T10:01:00Z"
    t2 = "2026-09-01T10:02:00Z"

    for kind in ("dup_id", "idless"):
        inst = tmp_path / f"p33_p4_{kind}"
        store.init_instance(inst, name=f"p33_p4_{kind}", scope="personal", record_sessions=True)

        def _m(txt: str, ts: str) -> dict:
            d = {"role": "user", "content": txt, "timestamp": ts}
            if kind == "dup_id":
                d["id"] = "dup"
            return d

        j1 = tmp_path / f"p4_1_{kind}.jsonl"
        j1.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "s4",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(x_txt, t1), _m(y_txt, t2)],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j1)
        ledger.remember(inst, key="cabin.addr", value="JuniperCottage", space="personal", confirmed=True, source_kind="session", source_location="import:s4#1")
        assert ledger.forget(inst, "cabin.addr", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        j2 = tmp_path / f"p4_2_{kind}.jsonl"
        j2.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "s4",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(f"{x_txt}.", t1), _m(y_txt, t2), _m(k_txt, t1)],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j2)
        assert [m["content"] for m in get_session(inst, "import:s4")["item"]["messages"]] == [y_txt, k_txt]

        j3 = tmp_path / f"p4_3_{kind}.jsonl"
        j3.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "s4",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(y_txt, t2), _m(k_txt, t1)],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j3)
        assert [m["content"] for m in get_session(inst, "import:s4")["item"]["messages"]] == [y_txt, k_txt]

        # Lone K@t1 must also survive!
        j4 = tmp_path / f"p4_4_{kind}.jsonl"
        j4.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "s4",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(k_txt, t1)],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j4)
        assert [m["content"] for m in get_session(inst, "import:s4")["item"]["messages"]] == [k_txt]

        # Returning X@t1 or X!@t1 must still be blocked!
        j5 = tmp_path / f"p4_5_{kind}.jsonl"
        j5.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "s4",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(f"{x_txt}!", t1), _m(y_txt, t2)],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j5)
        assert search_sessions(inst, "JuniperCottage") == []
        assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes()
        assert [m["content"] for m in get_session(inst, "import:s4")["item"]["messages"]] == [y_txt]


def test_p1_5_and_p1_6_offline_v036_same_ts_and_undated_numeric_twins_preserve_exact_survivor(tmp_path: Path):
    """P1-5 & P1-6: Offline v0.3.6 [401:X@t1, 402:X@t1] and undated [401:X, 402:X] erase the forgotten twin and preserve the survivor across Claude, Codex, and Antigravity."""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p33")
    x_txt = "Harbour berth code is MeadowCreek"
    t1 = "2026-09-01T10:01:00Z"

    for ts_mode in ("same_ts", "undated"):
        for harness in ("claude", "codex", "antigravity"):
            for forget_idx in (1, 2):
                inst = tmp_path / f"p33_{ts_mode}_{harness}_{forget_idx}"
                croot = tmp_path / f"c_{ts_mode}_{harness}_{forget_idx}"
                xroot = tmp_path / f"x_{ts_mode}_{harness}_{forget_idx}"
                groot = tmp_path / f"g_{ts_mode}_{harness}_{forget_idx}"
                hdb = tmp_path / f"h_{ts_mode}_{harness}_{forget_idx}.db"
                ag_root = tmp_path / f"ag_{ts_mode}_{harness}_{forget_idx}"

                if harness == "claude":
                    p = croot / "-tmp-c" / "tw.jsonl"
                    p.parent.mkdir(parents=True, exist_ok=True)
                    ts_k = {"timestamp": t1} if ts_mode == "same_ts" else {}
                    raw = "\n".join(
                        [
                            json.dumps({"type": "user", "sessionId": "cl-tw", "uuid": "401", "cwd": "/tmp/c", "message": {"role": "user", "content": x_txt}, **ts_k}),
                            json.dumps({"type": "user", "sessionId": "cl-tw", "uuid": "402", "cwd": "/tmp/c", "message": {"role": "user", "content": x_txt}, **ts_k}),
                        ]
                    ) + "\n"
                    sid = "claude:cl-tw"
                elif harness == "codex":
                    p = xroot / "tw.jsonl"
                    p.parent.mkdir(parents=True, exist_ok=True)
                    ts_k = {"timestamp": t1} if ts_mode == "same_ts" else {}
                    meta_ts = {"timestamp": "2026-09-01T10:00:00Z"} if ts_mode == "same_ts" else {}
                    raw = "\n".join(
                        [
                            json.dumps({"type": "session_meta", **meta_ts, "payload": {"id": "cx-tw", "cwd": "/tmp/x", **meta_ts}}),
                            json.dumps({"type": "response_item", **ts_k, "payload": {"type": "message", "id": "401", "role": "user", "content": [{"type": "input_text", "text": x_txt}]}}),
                            json.dumps({"type": "response_item", **ts_k, "payload": {"type": "message", "id": "402", "role": "user", "content": [{"type": "input_text", "text": x_txt}]}}),
                        ]
                    ) + "\n"
                    sid = "codex:cx-tw"
                else:
                    p = ag_root / "conv-tw" / ".system_generated" / "logs" / "transcript_full.jsonl"
                    p.parent.mkdir(parents=True, exist_ok=True)
                    ts_k = {"created_at": t1} if ts_mode == "same_ts" else {}
                    raw = "\n".join(
                        [
                            json.dumps({"type": "USER_INPUT", "step_index": 401, "content": x_txt, **ts_k}),
                            json.dumps({"type": "USER_INPUT", "step_index": 402, "content": x_txt, **ts_k}),
                        ]
                    ) + "\n"
                    sid = "antigravity:conv-tw"

                p.write_text(raw, encoding="utf-8")
                _run_in_rev(
                    rev_src,
                    f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p33", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(xroot)!r}), Path({str(groot)!r}), Path({str(hdb)!r}), antigravity_root=Path({str(ag_root)!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="berth.code", value="MeadowCreek", space="personal", confirmed=True, source_kind="session", source_location="{sid}#{forget_idx}")
""",
                )
                p.unlink()
                fg = ledger.forget(inst, "berth.code", space="personal")
                assert fg["erasure_proof"]["turns_scrubbed"] == 1

                p.write_text(raw, encoding="utf-8")
                sync_sessions(inst, roots=SessionRoots(croot, xroot, groot, hdb, antigravity_root=ag_root))
                gs = get_session(inst, sid)
                assert gs["found"] is True, f"{ts_mode}/{harness}/{forget_idx}: surviving twin disappeared"
                msgs = gs["item"]["messages"]
                assert len(msgs) == 1, f"{ts_mode}/{harness}/{forget_idx}: expected exactly 1 surviving twin, got {len(msgs)}"
                assert msgs[0]["content"] == x_txt
                expected_seq = 2 if forget_idx == 1 else 1
                assert msgs[0]["seq"] == expected_seq, f"{ts_mode}/{harness}/{forget_idx}: expected survivor seq {expected_seq}, got {msgs[0]['seq']}"
