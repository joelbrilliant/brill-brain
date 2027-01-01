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


def test_p0_1_reimport_edited_original_before_exact_copy_suppresses_both(tmp_path: Path):
    """P0-1: Forget a:X, then reimport [a:X., c:X, k] (and reversed [c:X, a:X., k]) across JSONL, Claude, and Codex -> both a and c stay suppressed and k survives."""
    x_txt = "Our cabin address is JuniperCottage"
    k_txt = "Pack extra wool socks"

    for mode in ("jsonl", "claude", "codex"):
        for order_name, entries in (
            ("edited_first", [("a", f"{x_txt}."), ("c", x_txt), ("k", k_txt)]),
            ("copy_first", [("c", x_txt), ("a", f"{x_txt}."), ("k", k_txt)]),
        ):
            inst = tmp_path / f"p31_p1_{mode}_{order_name}"
            store.init_instance(inst, name="p31_1", scope="personal", record_sessions=True)
            croot = tmp_path / f"c_{mode}_{order_name}"
            xroot = tmp_path / f"x_{mode}_{order_name}"
            roots = SessionRoots(croot, xroot, tmp_path / f"g_{mode}_{order_name}", tmp_path / f"h_{mode}_{order_name}.db")

            def _ingest(items: list[tuple[str, str]], tag: str) -> str:
                if mode == "jsonl":
                    jp = tmp_path / f"j_{order_name}_{tag}.jsonl"
                    jp.write_text(
                        json.dumps({
                            "harness": "import",
                            "session_id": "s1",
                            "started_at": "2026-09-01T10:00:00Z",
                            "messages": [
                                {"id": mid, "role": "user", "content": txt, "timestamp": f"2026-09-01T10:0{i}:00Z"}
                                for i, (mid, txt) in enumerate(items, start=1)
                            ],
                        }) + "\n",
                        encoding="utf-8",
                    )
                    import_sessions_jsonl(inst, jp)
                    return "import:s1"
                if mode == "claude":
                    p = croot / "-tmp-c" / "s1.jsonl"
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text(
                        "\n".join(
                            json.dumps({
                                "type": "user",
                                "sessionId": "s1",
                                "uuid": mid,
                                "timestamp": f"2026-09-01T10:0{i}:00Z",
                                "cwd": "/tmp/c",
                                "message": {"role": "user", "content": txt},
                            })
                            for i, (mid, txt) in enumerate(items, start=1)
                        ) + "\n",
                        encoding="utf-8",
                    )
                    sync_sessions(inst, roots=roots)
                    return "claude:s1"
                p = xroot / "s1.jsonl"
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(
                    "\n".join(
                        [
                            json.dumps({
                                "type": "session_meta",
                                "timestamp": "2026-09-01T10:00:00Z",
                                "payload": {"id": "s1", "cwd": "/tmp/x", "timestamp": "2026-09-01T10:00:00Z"},
                            }),
                            *[
                                json.dumps({
                                    "type": "response_item",
                                    "timestamp": f"2026-09-01T10:0{i}:00Z",
                                    "payload": {
                                        "type": "message",
                                        "id": mid,
                                        "role": "user",
                                        "content": [{"type": "input_text", "text": txt}],
                                    },
                                })
                                for i, (mid, txt) in enumerate(items, start=1)
                            ],
                        ]
                    ) + "\n",
                    encoding="utf-8",
                )
                sync_sessions(inst, roots=roots)
                return "codex:s1"

            sid = _ingest([("a", x_txt), ("k", k_txt)], "init")
            ledger.remember(
                inst,
                key="cabin.addr",
                value="JuniperCottage",
                space="personal",
                confirmed=True,
                source_kind="session",
                source_location=f"{sid}#1",
            )
            fg = ledger.forget(inst, "cabin.addr", space="personal")
            assert fg["erasure_proof"]["verified_zero_bytes"] is True

            _ingest(entries, "reimport")
            assert search_sessions(inst, "JuniperCottage") == [], f"{mode}/{order_name}: exact copy leaked to FTS"
            assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes(), f"{mode}/{order_name}: bytes leaked on disk"
            qrows = sessions_query(inst, "SELECT content FROM messages ORDER BY seq")["rows"]
            assert [r["content"] for r in qrows] == [k_txt]
            assert [m["content"] for m in get_session(inst, sid)["item"]["messages"]] == [k_txt]


def test_p0_2_offline_upgrades_with_header_lines_preserve_unrelated_numeric_jsonl_ids(tmp_path: Path):
    """P0-2: Offline v0.3.6 ID-less Claude (file-history-snapshot -> id '2'), Codex (turn_context -> id '3'), and Antigravity (id '1') preserve innocent Y."""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p31_2")
    x_txt = "Secret locker pin is Emerald902"
    y_txt = "Pick up fresh basil from the nursery"

    # (a) Claude with file-history-snapshot on line 1 -> X is line 2, Y is line 3
    inst_cl = tmp_path / "p31_off_cl"
    croot = tmp_path / "c_off_cl"
    p_cl = croot / "-tmp-c" / "snap.jsonl"
    p_cl.parent.mkdir(parents=True, exist_ok=True)
    p_cl.write_text(
        "\n".join(
            [
                json.dumps({"type": "file-history-snapshot", "sessionId": "cl-snap", "cwd": "/tmp/c"}),
                json.dumps({
                    "type": "user",
                    "sessionId": "cl-snap",
                    "timestamp": "2026-09-01T10:01:00Z",
                    "cwd": "/tmp/c",
                    "message": {"role": "user", "content": x_txt},
                }),
                json.dumps({
                    "type": "user",
                    "sessionId": "cl-snap",
                    "timestamp": "2026-09-01T10:02:00Z",
                    "cwd": "/tmp/c",
                    "message": {"role": "user", "content": y_txt},
                }),
            ]
        ) + "\n",
        encoding="utf-8",
    )
    _run_in_rev(
        rev_src,
        f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst_cl)!r})
store.init_instance(inst, name="p31_cl", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(tmp_path / 'x_cl')!r}), Path({str(tmp_path / 'g_cl')!r}), Path({str(tmp_path / 'h_cl.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="locker.pin", value="Emerald902", space="personal", confirmed=True, source_kind="session", source_location="claude:cl-snap#1")
""",
    )
    p_cl.unlink()
    assert ledger.forget(inst_cl, "locker.pin", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    jp_cl = tmp_path / "cl_only_y.jsonl"
    jp_cl.write_text(
        json.dumps({
            "harness": "claude",
            "session_id": "cl-snap",
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [{"id": "2", "role": "user", "content": y_txt, "timestamp": "2026-09-01T10:02:00Z"}],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst_cl, jp_cl)
    assert [m["content"] for m in get_session(inst_cl, "claude:cl-snap")["item"]["messages"]] == [y_txt]

    # (b) Codex with session_meta + turn_context -> X is line 3, Y is line 4
    inst_cx = tmp_path / "p31_off_cx"
    xroot = tmp_path / "x_off_cx"
    p_cx = xroot / "ctx.jsonl"
    p_cx.parent.mkdir(parents=True, exist_ok=True)
    p_cx.write_text(
        "\n".join(
            [
                json.dumps({
                    "type": "session_meta",
                    "timestamp": "2026-09-01T10:00:00Z",
                    "payload": {"id": "cx-ctx", "cwd": "/tmp/x", "timestamp": "2026-09-01T10:00:00Z"},
                }),
                json.dumps({"type": "turn_context", "timestamp": "2026-09-01T10:00:30Z", "payload": {"cwd": "/tmp/x"}}),
                json.dumps({
                    "type": "response_item",
                    "timestamp": "2026-09-01T10:01:00Z",
                    "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": x_txt}]},
                }),
                json.dumps({
                    "type": "response_item",
                    "timestamp": "2026-09-01T10:02:00Z",
                    "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": y_txt}]},
                }),
            ]
        ) + "\n",
        encoding="utf-8",
    )
    _run_in_rev(
        rev_src,
        f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst_cx)!r})
store.init_instance(inst, name="p31_cx", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(tmp_path / 'c_cx')!r}), Path({str(xroot)!r}), Path({str(tmp_path / 'g_cx')!r}), Path({str(tmp_path / 'h_cx.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="locker.pin", value="Emerald902", space="personal", confirmed=True, source_kind="session", source_location="codex:cx-ctx#1")
""",
    )
    p_cx.unlink()
    assert ledger.forget(inst_cx, "locker.pin", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    jp_cx = tmp_path / "cx_only_y.jsonl"
    jp_cx.write_text(
        json.dumps({
            "harness": "codex",
            "session_id": "cx-ctx",
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [{"id": "3", "role": "user", "content": y_txt, "timestamp": "2026-09-01T10:02:00Z"}],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst_cx, jp_cx)
    assert [m["content"] for m in get_session(inst_cx, "codex:cx-ctx")["item"]["messages"]] == [y_txt]

    # (c) Antigravity ID-less -> X is line 1, Y is line 2 -> offline forget #1 then import Y under id "1"
    inst_ag = tmp_path / "p31_off_ag"
    ag_root = tmp_path / "ag_off"
    p_ag = ag_root / "conv-off1" / ".system_generated" / "logs" / "transcript_full.jsonl"
    p_ag.parent.mkdir(parents=True, exist_ok=True)
    p_ag.write_text(
        "\n".join(
            [
                json.dumps({"type": "USER_INPUT", "content": x_txt, "created_at": "2026-09-01T10:01:00Z"}),
                json.dumps({"type": "USER_INPUT", "content": y_txt, "created_at": "2026-09-01T10:02:00Z"}),
            ]
        ) + "\n",
        encoding="utf-8",
    )
    _run_in_rev(
        rev_src,
        f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst_ag)!r})
store.init_instance(inst, name="p31_ag", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(tmp_path / 'c_ag')!r}), Path({str(tmp_path / 'x_ag')!r}), Path({str(tmp_path / 'g_ag')!r}), Path({str(tmp_path / 'h_ag.db')!r}), antigravity_root=Path({str(ag_root)!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="locker.pin", value="Emerald902", space="personal", confirmed=True, source_kind="session", source_location="antigravity:conv-off1#1")
""",
    )
    p_ag.unlink()
    assert ledger.forget(inst_ag, "locker.pin", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    jp_ag = tmp_path / "ag_only_y.jsonl"
    jp_ag.write_text(
        json.dumps({
            "harness": "antigravity",
            "session_id": "conv-off1",
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [{"id": "1", "role": "user", "content": y_txt, "timestamp": "2026-09-01T10:02:00Z"}],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst_ag, jp_ag)
    assert [m["content"] for m in get_session(inst_ag, "antigravity:conv-off1")["item"]["messages"]] == [y_txt]


def test_p0_3_distinct_symbol_and_signed_amount_messages_never_conflated(tmp_path: Path):
    """P0-3: Forgetting 'Use C++ for the client project' or '+100' never suppresses 'Use C# for the client project' or '-100'."""
    cases = [
        ("lang", "Use C++ for the client project", "Use C# for the client project", "C++"),
        ("amt", "Invoice adjustment is +100", "Invoice adjustment is -100", "+100"),
        ("amt_full", "Invoice adjustment is +100", "Invoice adjustment is -100", "Invoice adjustment is +100"),
    ]
    for tag, forget_txt, keep_txt, fact_val in cases:
        inst = tmp_path / f"p31_sym_{tag}"
        store.init_instance(inst, name=f"p31_{tag}", scope="personal", record_sessions=True)
        j1 = tmp_path / f"j1_{tag}.jsonl"
        j1.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "sym",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [{"id": "a", "role": "user", "content": forget_txt, "timestamp": "2026-09-01T10:01:00Z"}],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j1)
        ledger.remember(inst, key="proj.pref", value=fact_val, space="personal", confirmed=True, source_kind="session", source_location="import:sym#1")
        assert ledger.forget(inst, "proj.pref", space="personal")["erasure_proof"]["turns_scrubbed"] == 1

        j2 = tmp_path / f"j2_{tag}.jsonl"
        j2.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "sym",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [{"id": "b", "role": "user", "content": keep_txt, "timestamp": "2026-09-01T10:02:00Z"}],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j2)
        gs = get_session(inst, "import:sym")
        assert gs["found"] is True, f"{tag}: distinct message was wrongly deleted"
        assert [m["content"] for m in gs["item"]["messages"]] == [keep_txt]

        # Re-import b with edited text to confirm b was NOT learned as a suppressed alias!
        j3 = tmp_path / f"j3_{tag}.jsonl"
        j3.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "sym",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [{"id": "b", "role": "user", "content": f"{keep_txt} confirmed", "timestamp": "2026-09-01T10:02:00Z"}],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst, j3)
        assert [m["content"] for m in get_session(inst, "import:sym")["item"]["messages"]] == [f"{keep_txt} confirmed"]


def test_p1_4_duplicate_id_timestamp_twins_exact_identity_on_removal_and_reversal(tmp_path: Path):
    """P1-4: Identical 'dup' twins at distinct timestamps (fresh JSONL, upgraded Claude/Codex):
    remove #1 -> #2 survives; remove #2 -> #1 stays suppressed; reverse [#2, #1] -> #2 survives and #1 stays suppressed!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p31_4")
    same = "Pickup voucher is Cypress88"
    ts1_iso = "2026-09-01T10:01:00Z"
    ts2_iso = "2026-09-01T10:05:00Z"

    for mode in ("jsonl", "claude", "codex"):
        for scenario in ("remove_1", "remove_2", "reverse_both"):
            inst = tmp_path / f"p31_tw_{mode}_{scenario}"
            croot = tmp_path / f"c_{mode}_{scenario}"
            xroot = tmp_path / f"x_{mode}_{scenario}"
            roots = SessionRoots(croot, xroot, tmp_path / f"g_{mode}_{scenario}", tmp_path / f"h_{mode}_{scenario}.db")

            def _write_src(ts_list: list[str], tag: str) -> str:
                if mode == "jsonl":
                    jp = tmp_path / f"j_{scenario}_{tag}.jsonl"
                    jp.write_text(
                        json.dumps({
                            "harness": "import",
                            "session_id": "tw",
                            "started_at": "2026-09-01T10:00:00Z",
                            "messages": [{"id": "dup", "role": "user", "content": same, "timestamp": t} for t in ts_list],
                        }) + "\n",
                        encoding="utf-8",
                    )
                    import_sessions_jsonl(inst, jp)
                    return "import:tw"
                if mode == "claude":
                    p = croot / "-tmp-c" / "tw.jsonl"
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text(
                        "\n".join(
                            json.dumps({
                                "type": "user",
                                "sessionId": "tw",
                                "uuid": "dup",
                                "timestamp": t,
                                "cwd": "/tmp/c",
                                "message": {"role": "user", "content": same},
                            })
                            for t in ts_list
                        ) + "\n",
                        encoding="utf-8",
                    )
                    return "claude:tw"
                p = xroot / "tw.jsonl"
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(
                    "\n".join(
                        [
                            json.dumps({
                                "type": "session_meta",
                                "timestamp": "2026-09-01T10:00:00Z",
                                "payload": {"id": "tw", "cwd": "/tmp/x", "timestamp": "2026-09-01T10:00:00Z"},
                            }),
                            *[
                                json.dumps({
                                    "type": "response_item",
                                    "timestamp": t,
                                    "payload": {
                                        "type": "message",
                                        "id": "dup",
                                        "role": "user",
                                        "content": [{"type": "input_text", "text": same}],
                                    },
                                })
                                for t in ts_list
                            ],
                        ]
                    ) + "\n",
                    encoding="utf-8",
                )
                return "codex:tw"

            if mode == "jsonl":
                store.init_instance(inst, name="p31_tw", scope="personal", record_sessions=True)
                sid = _write_src([ts1_iso, ts2_iso], "init")
                ledger.remember(inst, key="vouch.one", value="Cypress88", space="personal", confirmed=True, source_kind="session", source_location=f"{sid}#1")
            else:
                sid = _write_src([ts1_iso, ts2_iso], "init")
                _run_in_rev(
                    rev_src,
                    f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p31_tw", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(xroot)!r}), Path({str(tmp_path / f'g_{mode}_{scenario}')!r}), Path({str(tmp_path / f'h_{mode}_{scenario}.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="vouch.one", value="Cypress88", space="personal", confirmed=True, source_kind="session", source_location="{sid}#1")
""",
                )

            init_msgs = get_session(inst, sid)["item"]["messages"]
            ts1_val, ts2_val = init_msgs[0]["timestamp"], init_msgs[1]["timestamp"]
            assert ledger.forget(inst, "vouch.one", space="personal")["erasure_proof"]["turns_scrubbed"] == 1

            if scenario == "remove_1":
                _write_src([ts2_iso], "after")
                if mode != "jsonl":
                    sync_sessions(inst, roots=roots)
                gs = get_session(inst, sid)
                assert gs["found"] is True, f"{mode}/{scenario}: innocent #2 disappeared"
                assert [(m["content"], m["timestamp"]) for m in gs["item"]["messages"]] == [(same, ts2_val)]
            elif scenario == "remove_2":
                _write_src([ts1_iso], "after")
                if mode != "jsonl":
                    sync_sessions(inst, roots=roots)
                gs = get_session(inst, sid)
                assert gs["found"] is False, f"{mode}/{scenario}: forgotten #1 resurrected!"
                assert b"Cypress88" not in (inst / "sessions.sqlite3").read_bytes()
            else:
                _write_src([ts2_iso, ts1_iso], "after")
                if mode != "jsonl":
                    sync_sessions(inst, roots=roots)
                gs = get_session(inst, sid)
                assert gs["found"] is True
                assert [(m["content"], m["timestamp"]) for m in gs["item"]["messages"]] == [(same, ts2_val)]

    # Also verify unique -> duplicate -> unique transition with distinct timestamps (promote #1 while unique, append #2, forget #1)!
    for sub in ("keep_2", "keep_1"):
        inst_u = tmp_path / f"p31_u2d_{sub}"
        store.init_instance(inst_u, name="p31_u2d", scope="personal", record_sessions=True)
        j1 = tmp_path / f"u1_{sub}.jsonl"
        j1.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "u2d",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [{"id": "dup", "role": "user", "content": same, "timestamp": ts1_iso}],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst_u, j1)
        ledger.remember(inst_u, key="vouch.u", value="Cypress88", space="personal", confirmed=True, source_kind="session", source_location="import:u2d#1")
        j2 = tmp_path / f"u2_{sub}.jsonl"
        j2.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "u2d",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [
                    {"id": "dup", "role": "user", "content": same, "timestamp": ts1_iso},
                    {"id": "dup", "role": "user", "content": same, "timestamp": ts2_iso},
                ],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst_u, j2)
        ts2_u = get_session(inst_u, "import:u2d")["item"]["messages"][1]["timestamp"]
        assert ledger.forget(inst_u, "vouch.u", space="personal")["erasure_proof"]["turns_scrubbed"] == 1

        j3 = tmp_path / f"u3_{sub}.jsonl"
        j3.write_text(
            json.dumps({
                "harness": "import",
                "session_id": "u2d",
                "started_at": "2026-09-01T10:00:00Z",
                "messages": [{"id": "dup", "role": "user", "content": same, "timestamp": (ts2_iso if sub == "keep_2" else ts1_iso)}],
            }) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(inst_u, j3)
        gs_u = get_session(inst_u, "import:u2d")
        if sub == "keep_2":
            assert gs_u["found"] is True
            assert [(m["content"], m["timestamp"]) for m in gs_u["item"]["messages"]] == [(same, ts2_u)]
        else:
            assert gs_u["found"] is False


def test_p1_5_offline_antigravity_created_at_twins_preserve_first_timestamp(tmp_path: Path):
    """P1-5: Offline v0.3.6 Antigravity ID-less twins with distinct created_at: remove transcript, forget #2, restore unchanged & sync -> #1 survives!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p31_5")
    same = "Confirm dock arrival at Marina70"
    inst = tmp_path / "p31_ag_off"
    ag_root = tmp_path / "ag_root_5"
    tpath = ag_root / "conv-ag-off" / ".system_generated" / "logs" / "transcript_full.jsonl"
    tpath.parent.mkdir(parents=True, exist_ok=True)
    raw = "\n".join(
        [
            json.dumps({"type": "USER_INPUT", "content": same, "created_at": "2026-09-01T10:01:00Z"}),
            json.dumps({"type": "USER_INPUT", "content": same, "created_at": "2026-09-01T10:05:00Z"}),
        ]
    ) + "\n"
    tpath.write_text(raw, encoding="utf-8")

    _run_in_rev(
        rev_src,
        f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p31_ag5", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(tmp_path / 'c5')!r}), Path({str(tmp_path / 'x5')!r}), Path({str(tmp_path / 'g5')!r}), Path({str(tmp_path / 'h5.db')!r}), antigravity_root=Path({str(ag_root)!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="dock.second", value="Marina70", space="personal", confirmed=True, source_kind="session", source_location="antigravity:conv-ag-off#2")
""",
    )
    first_ts = get_session(inst, "antigravity:conv-ag-off")["item"]["messages"][0]["timestamp"]

    # Remove transcript BEFORE forgetting #2, then restore unchanged and sync!
    backup = tmp_path / "ag_backup.jsonl"
    shutil.copy2(tpath, backup)
    tpath.unlink()
    assert ledger.forget(inst, "dock.second", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
    shutil.copy2(backup, tpath)
    sync_sessions(
        inst,
        roots=SessionRoots(tmp_path / "c5", tmp_path / "x5", tmp_path / "g5", tmp_path / "h5.db", antigravity_root=ag_root),
    )
    after = get_session(inst, "antigravity:conv-ag-off")["item"]["messages"]
    assert len(after) == 1
    assert after[0]["timestamp"] == first_ts
