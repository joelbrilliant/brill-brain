from __future__ import annotations

import io
import json
import os
import shutil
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


def test_p0_1_signed_currency_and_matching_signed_amounts_never_collide(tmp_path: Path):
    """P0-1: Forgetting 'Invoice adjustment: +$100' preserves '-$100' in the same session, and matching '+100' preserves '-100' in another session."""
    # (a) Same-session linked forget of full value 'Invoice adjustment: +$100'
    inst = tmp_path / "p32_p1_curr"
    store.init_instance(inst, name="p32_p1", scope="personal", record_sessions=True)
    j1 = tmp_path / "curr1.jsonl"
    j1.write_text(
        json.dumps({
            "harness": "import",
            "session_id": "inv",
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [{"id": "a", "role": "user", "content": "Invoice adjustment: +$100", "timestamp": "2026-09-01T10:01:00Z"}],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, j1)
    ledger.remember(
        inst,
        key="inv.adj",
        value="Invoice adjustment: +$100",
        space="personal",
        confirmed=True,
        source_kind="session",
        source_location="import:inv#1",
    )
    fg = ledger.forget(inst, "inv.adj", space="personal")
    assert fg["erasure_proof"]["verified_zero_bytes"] is True

    j2 = tmp_path / "curr2.jsonl"
    j2.write_text(
        json.dumps({
            "harness": "import",
            "session_id": "inv",
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [{"id": "b", "role": "user", "content": "Invoice adjustment: -$100", "timestamp": "2026-09-01T10:02:00Z"}],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, j2)
    gs = get_session(inst, "import:inv")
    assert gs["found"] is True
    assert [m["content"] for m in gs["item"]["messages"]] == ["Invoice adjustment: -$100"]

    # (b) Cross-session matching forget of '+100' preserves '-100', and 'C++' preserves 'C#' and 'C'
    inst_m = tmp_path / "p32_p1_match"
    store.init_instance(inst_m, name="p32_p1m", scope="personal", record_sessions=True)
    jm = tmp_path / "match_sign.jsonl"
    jm.write_text(
        "\n".join(
            [
                json.dumps({
                    "harness": "import",
                    "session_id": "pos",
                    "started_at": "2026-09-01T10:00:00Z",
                    "messages": [{"id": "p1", "role": "user", "content": "Ledger credit is +100 today"}],
                }),
                json.dumps({
                    "harness": "import",
                    "session_id": "neg",
                    "started_at": "2026-09-01T10:05:00Z",
                    "messages": [{"id": "n1", "role": "user", "content": "Ledger debit is -100 today"}],
                }),
                json.dumps({
                    "harness": "import",
                    "session_id": "cpp",
                    "started_at": "2026-09-01T10:10:00Z",
                    "messages": [{"id": "c1", "role": "user", "content": "Use C++ for this module"}],
                }),
                json.dumps({
                    "harness": "import",
                    "session_id": "csharp",
                    "started_at": "2026-09-01T10:15:00Z",
                    "messages": [{"id": "c2", "role": "user", "content": "Use C# for this module"}],
                }),
            ]
        ) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst_m, jm)
    ledger.remember(inst_m, key="acct.delta", value="+100", space="personal", confirmed=True, source_kind="session", source_location="import:pos#1")
    fg_m = ledger.forget(inst_m, "acct.delta", space="personal", purge_sessions="matching")
    assert fg_m["erasure_proof"]["verified_zero_bytes"] is True
    assert get_session(inst_m, "import:pos")["found"] is False
    gs_neg = get_session(inst_m, "import:neg")
    assert gs_neg["found"] is True
    assert [m["content"] for m in gs_neg["item"]["messages"]] == ["Ledger debit is -100 today"]
    ledger.remember(inst_m, key="lang.pref", value="C++", space="personal", confirmed=True, source_kind="session", source_location="import:cpp#1")
    assert ledger.forget(inst_m, "lang.pref", space="personal", purge_sessions="matching")["erasure_proof"]["verified_zero_bytes"] is True
    assert get_session(inst_m, "import:cpp")["found"] is False
    assert [m["content"] for m in get_session(inst_m, "import:csharp")["item"]["messages"]] == ["Use C# for this module"]


def test_p0_2_dup_timestamp_swap_after_forget_keeps_survivor_visible_and_durable(tmp_path: Path):
    """P0-2: Both dup-ID and ID-less timestamp swaps ([X@t1, Y@t2] -> [Y@t1, X@t2]) keep Y visible and durable, while catching swapped-back X or X.."""
    x_txt = "Secret cabin code JuniperCottage"
    y_txt = "Pack spare wool socks Riverloop"
    t1 = "2026-09-01T10:01:00Z"
    t2 = "2026-09-01T10:02:00Z"

    for kind in ("dup_id", "idless"):
        inst = tmp_path / f"p32_p2_swap_{kind}"
        store.init_instance(inst, name=f"p32_p2_{kind}", scope="personal", record_sessions=True)

        def _m(txt: str, ts: str) -> dict:
            d = {"role": "user", "content": txt, "timestamp": ts}
            if kind == "dup_id":
                d["id"] = "dup"
            return d

        j1 = tmp_path / f"s1_{kind}.jsonl"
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
        assert ledger.forget(inst, "cabin.code", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        j2 = tmp_path / f"s2_{kind}.jsonl"
        j2.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "sw",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [_m(y_txt, t1), _m(x_txt, t2)],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j2)
        assert search_sessions(inst, "JuniperCottage") == []
        assert len(search_sessions(inst, "Riverloop")) == 1, f"{kind}: Y must be immediately visible after swap import"
        assert [m["content"] for m in get_session(inst, "import:sw")["item"]["messages"]] == [y_txt]

        # Repeat import AND lone Y@t1 import AND ledger-only restore must keep Y alive and X erased!
        import_sessions_jsonl(inst, j2)
        assert len(search_sessions(inst, "Riverloop")) == 1
        assert [m["content"] for m in get_session(inst, "import:sw")["item"]["messages"]] == [y_txt]
        assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes()

        j3 = tmp_path / f"s3_{kind}.jsonl"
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

        # Swapping back with edited X.@t1 must still suppress X. while preserving Y@t2!
        j4 = tmp_path / f"s4_{kind}.jsonl"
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


def test_p0_3_dup_edited_original_and_extra_copy_both_erased_before_and_after_forget(tmp_path: Path):
    """P0-3: [dup:X@t1, dup:Y@t2] -> [dup:X.@t1, dup:Y@t2, dup:X@t3] suppresses BOTH X. and X (before and after forget) while preserving Y."""
    x_txt = "Our cabin address is JuniperCottage"
    y_txt = "Bring extra firewood"
    t1 = "2026-09-01T10:01:00Z"
    t2 = "2026-09-01T10:02:00Z"
    t3 = "2026-09-01T10:03:00Z"

    for kind in ("dup_id", "idless"):
        for timing in ("after_forget", "before_forget"):
            inst = tmp_path / f"p32_p3_{kind}_{timing}"
            store.init_instance(inst, name=f"p32_p3_{kind}_{timing}", scope="personal", record_sessions=True)

            def _m3(txt: str, ts: str) -> dict:
                d = {"role": "user", "content": txt, "timestamp": ts}
                if kind == "dup_id":
                    d["id"] = "dup"
                return d

            j1 = tmp_path / f"p3_1_{kind}_{timing}.jsonl"
            j1.write_text(
                json.dumps({
                    "harness": "import",
                    "session_id": "s3",
                    "started_at": "2026-09-01T10:00:00Z",
                    "messages": [_m3(x_txt, t1), _m3(y_txt, t2)],
                }) + "\n",
                encoding="utf-8",
            )
            import_sessions_jsonl(inst, j1)
            ledger.remember(inst, key="cabin.addr", value="JuniperCottage", space="personal", confirmed=True, source_kind="session", source_location="import:s3#1")

            j2 = tmp_path / f"p3_2_{kind}_{timing}.jsonl"
            j2.write_text(
                json.dumps({
                    "harness": "import",
                    "session_id": "s3",
                    "started_at": "2026-09-01T10:00:00Z",
                    "messages": [_m3(f"{x_txt}.", t1), _m3(y_txt, t2), _m3(x_txt, t3)],
                }) + "\n",
                encoding="utf-8",
            )
            if timing == "after_forget":
                assert ledger.forget(inst, "cabin.addr", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
                import_sessions_jsonl(inst, j2)
            else:
                import_sessions_jsonl(inst, j2)
                fg = ledger.forget(inst, "cabin.addr", space="personal")
                assert fg["erasure_proof"]["verified_zero_bytes"] is True
                assert fg["erasure_proof"]["turns_scrubbed"] == 2

            assert search_sessions(inst, "JuniperCottage") == []
            assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes()
            qrows = sessions_query(inst, "SELECT content FROM messages ORDER BY seq")["rows"]
            assert [r["content"] for r in qrows] == [y_txt]
            assert [m["content"] for m in get_session(inst, "import:s3")["item"]["messages"]] == [y_txt]


def test_p0_4_timestamp_collision_suppresses_edited_turn_and_preserves_colliding_turn(tmp_path: Path):
    """P0-4: Forget X from [X@t1, Y@t2] (both dup-ID and ID-less), then import [X.@t1, Y@t2, K@t1] -> X. stays erased while Y and K survive."""
    x_txt = "Our cabin address is JuniperCottage"
    y_txt = "Bring hiking boots"
    k_txt = "Check ferry departure time"
    t1 = "2026-09-01T10:01:00Z"
    t2 = "2026-09-01T10:02:00Z"

    for kind in ("dup_id", "idless"):
        inst = tmp_path / f"p32_p4_{kind}"
        store.init_instance(inst, name=f"p32_p4_{kind}", scope="personal", record_sessions=True)

        def _msg(txt: str, ts: str) -> dict:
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
                "messages": [_msg(x_txt, t1), _msg(y_txt, t2)],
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
                "messages": [_msg(f"{x_txt}.", t1), _msg(y_txt, t2), _msg(k_txt, t1)],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j2)
        assert search_sessions(inst, "JuniperCottage") == [], f"{kind}: edited X. leaked to FTS"
        assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes(), f"{kind}: edited X. leaked on disk"
        assert [m["content"] for m in get_session(inst, "import:s4")["item"]["messages"]] == [y_txt, k_txt]


def test_p0_5_offline_v036_undated_numeric_id_keeps_period_edit_protection(tmp_path: Path):
    """P0-5: On v0.3.6 (Claude, Codex, Antigravity), promote undated 401:X, remove transcript before forget, restore 401:X. and sync -> X. stays erased!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p32_5")
    x_txt = "Vault passkey is Obsidian401"
    y_txt = "Pack rain jacket"

    for harness in ("claude", "codex", "antigravity"):
        inst = tmp_path / f"p32_p5_{harness}"
        croot = tmp_path / f"c5_{harness}"
        xroot = tmp_path / f"x5_{harness}"
        groot = tmp_path / f"g5_{harness}"
        hdb = tmp_path / f"h5_{harness}.db"
        ag_root = tmp_path / f"ag5_{harness}"

        if harness == "claude":
            p = croot / "-tmp-c" / "u401.jsonl"
            p.parent.mkdir(parents=True, exist_ok=True)
            raw = "\n".join(
                [
                    json.dumps({"type": "user", "sessionId": "cl-u401", "uuid": "401", "cwd": "/tmp/c", "message": {"role": "user", "content": x_txt}}),
                    json.dumps({"type": "user", "sessionId": "cl-u401", "uuid": "402", "cwd": "/tmp/c", "message": {"role": "user", "content": y_txt}}),
                ]
            ) + "\n"
            sid = "claude:cl-u401"
        elif harness == "codex":
            p = xroot / "u401.jsonl"
            p.parent.mkdir(parents=True, exist_ok=True)
            raw = "\n".join(
                [
                    json.dumps({"type": "session_meta", "payload": {"id": "cx-u401", "cwd": "/tmp/x"}}),
                    json.dumps({"type": "response_item", "payload": {"type": "message", "id": "401", "role": "user", "content": [{"type": "input_text", "text": x_txt}]}}),
                    json.dumps({"type": "response_item", "payload": {"type": "message", "id": "402", "role": "user", "content": [{"type": "input_text", "text": y_txt}]}}),
                ]
            ) + "\n"
            sid = "codex:cx-u401"
        else:
            p = ag_root / "conv-u401" / ".system_generated" / "logs" / "transcript_full.jsonl"
            p.parent.mkdir(parents=True, exist_ok=True)
            raw = "\n".join(
                [
                    json.dumps({"type": "USER_INPUT", "step_index": 401, "content": x_txt}),
                    json.dumps({"type": "USER_INPUT", "step_index": 402, "content": y_txt}),
                ]
            ) + "\n"
            sid = "antigravity:conv-u401"

        p.write_text(raw, encoding="utf-8")
        _run_in_rev(
            rev_src,
            f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p32_p5", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(xroot)!r}), Path({str(groot)!r}), Path({str(hdb)!r}), antigravity_root=Path({str(ag_root)!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="vault.pass", value="Obsidian401", space="personal", confirmed=True, source_kind="session", source_location="{sid}#1")
""",
        )
        p.unlink()
        assert ledger.forget(inst, "vault.pass", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        p.write_text(raw.replace(x_txt, f"{x_txt}."), encoding="utf-8")
        sync_sessions(inst, roots=SessionRoots(croot, xroot, groot, hdb, antigravity_root=ag_root))
        assert search_sessions(inst, "Obsidian401") == [], f"{harness}: edited 401:X. resurrected!"
        assert b"Obsidian401" not in (inst / "sessions.sqlite3").read_bytes()
        assert [m["content"] for m in get_session(inst, sid)["item"]["messages"]] == [y_txt]


def test_p1_6_offline_v036_numeric_twins_preserve_other_twin_on_restore(tmp_path: Path):
    """P1-6: On v0.3.6 (Claude, Codex, Antigravity), forget either of [401:X@t1, 402:X@t2] offline, restore unchanged & sync -> the other twin survives!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p32_6")
    x_txt = "Harbour berth code is Garnet402"
    t1 = "2026-09-01T10:01:00Z"
    t2 = "2026-09-01T10:05:00Z"

    for harness in ("claude", "codex", "antigravity"):
        for forget_idx in (1, 2):
            inst = tmp_path / f"p32_p6_{harness}_{forget_idx}"
            croot = tmp_path / f"c6_{harness}_{forget_idx}"
            xroot = tmp_path / f"x6_{harness}_{forget_idx}"
            groot = tmp_path / f"g6_{harness}_{forget_idx}"
            hdb = tmp_path / f"h6_{harness}_{forget_idx}.db"
            ag_root = tmp_path / f"ag6_{harness}_{forget_idx}"

            if harness == "claude":
                p = croot / "-tmp-c" / "ntw.jsonl"
                p.parent.mkdir(parents=True, exist_ok=True)
                raw = "\n".join(
                    [
                        json.dumps({"type": "user", "sessionId": "cl-ntw", "uuid": "401", "timestamp": t1, "cwd": "/tmp/c", "message": {"role": "user", "content": x_txt}}),
                        json.dumps({"type": "user", "sessionId": "cl-ntw", "uuid": "402", "timestamp": t2, "cwd": "/tmp/c", "message": {"role": "user", "content": x_txt}}),
                    ]
                ) + "\n"
                sid = "claude:cl-ntw"
            elif harness == "codex":
                p = xroot / "ntw.jsonl"
                p.parent.mkdir(parents=True, exist_ok=True)
                raw = "\n".join(
                    [
                        json.dumps({"type": "session_meta", "timestamp": "2026-09-01T10:00:00Z", "payload": {"id": "cx-ntw", "cwd": "/tmp/x", "timestamp": "2026-09-01T10:00:00Z"}}),
                        json.dumps({"type": "response_item", "timestamp": t1, "payload": {"type": "message", "id": "401", "role": "user", "content": [{"type": "input_text", "text": x_txt}]}}),
                        json.dumps({"type": "response_item", "timestamp": t2, "payload": {"type": "message", "id": "402", "role": "user", "content": [{"type": "input_text", "text": x_txt}]}}),
                    ]
                ) + "\n"
                sid = "codex:cx-ntw"
            else:
                p = ag_root / "conv-ntw" / ".system_generated" / "logs" / "transcript_full.jsonl"
                p.parent.mkdir(parents=True, exist_ok=True)
                raw = "\n".join(
                    [
                        json.dumps({"type": "USER_INPUT", "step_index": 401, "created_at": t1, "content": x_txt}),
                        json.dumps({"type": "USER_INPUT", "step_index": 402, "created_at": t2, "content": x_txt}),
                    ]
                ) + "\n"
                sid = "antigravity:conv-ntw"

            p.write_text(raw, encoding="utf-8")
            _run_in_rev(
                rev_src,
                f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p32_p6", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(xroot)!r}), Path({str(groot)!r}), Path({str(hdb)!r}), antigravity_root=Path({str(ag_root)!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="berth.code", value="Garnet402", space="personal", confirmed=True, source_kind="session", source_location="{sid}#{forget_idx}")
""",
            )
            init_msgs = get_session(inst, sid)["item"]["messages"]
            want_ts = init_msgs[1]["timestamp"] if forget_idx == 1 else init_msgs[0]["timestamp"]

            backup = tmp_path / f"bak_{harness}_{forget_idx}.jsonl"
            shutil.copy2(p, backup)
            p.unlink()
            assert ledger.forget(inst, "berth.code", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
            shutil.copy2(backup, p)
            sync_sessions(inst, roots=SessionRoots(croot, xroot, groot, hdb, antigravity_root=ag_root))
            gs = get_session(inst, sid)
            assert gs["found"] is True, f"{harness}/forget#{forget_idx}: surviving numeric twin disappeared!"
            after = gs["item"]["messages"]
            assert len(after) == 1
            assert after[0]["content"] == x_txt
            assert after[0]["timestamp"] == want_ts
