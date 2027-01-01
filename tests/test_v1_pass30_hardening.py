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


def test_p0_1_prepended_new_turn_never_shifts_legacy_seq_forget_onto_wrong_turn(tmp_path: Path):
    """P0-1: Upgrade [k: Rosemary Gardens, r: caretaker Rosemary, a: Marigold780], forget #3, ingest [b: Marigold780., k, r, a], forget #2 -> deletes r and preserves k across Claude, Codex, and JSONL!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p30_1")

    for mode in ("jsonl", "claude", "codex"):
        inst = tmp_path / f"p30_p1_{mode}"
        croot = tmp_path / f"c_{mode}"
        xroot = tmp_path / f"x_{mode}"
        groot = tmp_path / f"g_{mode}"
        hdb = tmp_path / f"h_{mode}.db"
        roots = SessionRoots(croot, xroot, groot, hdb)
        sid = "codex:rosemary" if mode == "codex" else "claude:rosemary"

        def _write_native(entries: list[tuple[str, str]]) -> None:
            if mode in ("claude", "jsonl"):
                p = croot / "-tmp-c" / "rosemary.jsonl"
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(
                    "\n".join(
                        json.dumps({
                            "type": "user",
                            "sessionId": "rosemary",
                            "uuid": mid,
                            "timestamp": f"2026-09-01T10:0{i}:00Z",
                            "cwd": "/tmp/c",
                            "message": {"role": "user", "content": txt},
                        })
                        for i, (mid, txt) in enumerate(entries, start=1)
                    ) + "\n",
                    encoding="utf-8",
                )
            else:
                p = xroot / "rosemary.jsonl"
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(
                    "\n".join(
                        [
                            json.dumps({
                                "type": "session_meta",
                                "timestamp": "2026-09-01T10:00:00Z",
                                "payload": {"id": "rosemary", "cwd": "/tmp/x", "timestamp": "2026-09-01T10:00:00Z"},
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
                                for i, (mid, txt) in enumerate(entries, start=1)
                            ],
                        ]
                    ) + "\n",
                    encoding="utf-8",
                )

        _write_native([
            ("k", "We visited Rosemary Gardens on Sunday"),
            ("r", "The estate caretaker is Rosemary"),
            ("a", "Gate code is Marigold780"),
        ])

        _run_in_rev(
            rev_src,
            f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p30_1", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(xroot)!r}), Path({str(groot)!r}), Path({str(hdb)!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="estate.caretaker", value="Rosemary", space="personal", confirmed=True, source_kind="session", source_location="{sid}#2")
ledger.remember(inst, key="gate.code", value="Marigold780", space="personal", confirmed=True, source_kind="session", source_location="{sid}#3")
""",
        )

        assert ledger.forget(inst, "gate.code", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        new_entries = [
            ("b", "Gate code is Marigold780."),
            ("k", "We visited Rosemary Gardens on Sunday"),
            ("r", "The estate caretaker is Rosemary"),
            ("a", "Gate code is Marigold780"),
        ]
        if mode == "jsonl":
            jp = tmp_path / "rosemary_new.jsonl"
            jp.write_text(
                json.dumps({
                    "harness": "claude",
                    "session_id": "rosemary",
                    "started_at": "2026-09-01T10:00:00Z",
                    "messages": [{"id": mid, "role": "user", "content": txt} for mid, txt in new_entries],
                }) + "\n",
                encoding="utf-8",
            )
            import_sessions_jsonl(inst, jp)
        else:
            _write_native(new_entries)
            sync_sessions(inst, roots=roots)

        pre_fg2_msgs = get_session(inst, sid)["item"]["messages"]
        assert [m["seq"] for m in pre_fg2_msgs] == [1, 2], f"{mode}: survivors must keep seqs [1, 2], got {[m['seq'] for m in pre_fg2_msgs]}"
        fg2 = ledger.forget(inst, "estate.caretaker", space="personal")
        assert fg2["erasure_proof"]["turns_scrubbed"] == 1
        assert b"The estate caretaker is Rosemary" not in (inst / "sessions.sqlite3").read_bytes()
        surv = [m["content"] for m in get_session(inst, sid)["item"]["messages"]]
        assert "We visited Rosemary Gardens on Sunday" in surv
        assert "The estate caretaker is Rosemary" not in surv

    # Also verify exact [1, 2] survivor seqs AND correct deletion for a PARAPHRASED #2 under both linked & matching!
    for purge_mode in ("linked", "matching"):
        inst_p = tmp_path / f"p30_p1_para_{purge_mode}"
        croot_p = tmp_path / f"c_para_{purge_mode}"
        p_para = croot_p / "-tmp-c" / "rosemary.jsonl"
        p_para.parent.mkdir(parents=True, exist_ok=True)
        roots_p = SessionRoots(croot_p, tmp_path / f"xp_{purge_mode}", tmp_path / f"gp_{purge_mode}", tmp_path / f"hp_{purge_mode}.db")
        orig_rows = [
            ("k", "We visited Rosemary Gardens on Sunday"),
            ("r", "The estate caretaker is Rosemary"),
            ("a", "Gate code is Marigold780"),
        ]
        p_para.write_text(
            "\n".join(
                json.dumps({
                    "type": "user",
                    "sessionId": "rosemary",
                    "uuid": mid,
                    "timestamp": f"2026-09-01T10:0{i}:00Z",
                    "cwd": "/tmp/c",
                    "message": {"role": "user", "content": txt},
                })
                for i, (mid, txt) in enumerate(orig_rows, start=1)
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

inst = Path({str(inst_p)!r})
store.init_instance(inst, name="p30_para", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot_p)!r}), Path({str(tmp_path / f'xp_{purge_mode}')!r}), Path({str(tmp_path / f'gp_{purge_mode}')!r}), Path({str(tmp_path / f'hp_{purge_mode}.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="estate.caretaker", value="Primary liaison", space="personal", confirmed=True, source_kind="session", source_location="claude:rosemary#2")
ledger.remember(inst, key="gate.code", value="Marigold780", space="personal", confirmed=True, source_kind="session", source_location="claude:rosemary#3")
""",
        )
        assert ledger.forget(inst_p, "gate.code", space="personal", purge_sessions=purge_mode)["erasure_proof"]["verified_zero_bytes"] is True
        p_para.write_text(
            "\n".join(
                json.dumps({
                    "type": "user",
                    "sessionId": "rosemary",
                    "uuid": mid,
                    "timestamp": f"2026-09-01T10:0{i}:00Z",
                    "cwd": "/tmp/c",
                    "message": {"role": "user", "content": txt},
                })
                for i, (mid, txt) in enumerate([("b", "Gate code is Marigold780."), *orig_rows], start=1)
            ) + "\n",
            encoding="utf-8",
        )
        sync_sessions(inst_p, roots=roots_p)
        msgs_p = get_session(inst_p, "claude:rosemary")["item"]["messages"]
        assert [(m["seq"], m["content"]) for m in msgs_p] == [
            (1, "We visited Rosemary Gardens on Sunday"),
            (2, "The estate caretaker is Rosemary"),
        ]


def test_p0_2_restored_v036_numeric_id_archive_purges_pre_edit_original(tmp_path: Path):
    """P0-2: Save v0.3.6 archive [401, 402], upgrade, append period to 401, sync, forget 401, restore original v0.3.6 archive, import unrelated -> 401 original is purged!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p30_2")
    inst = tmp_path / "p30_num_rest"
    croot = tmp_path / "c_nr"
    p = croot / "-tmp-c" / "num.jsonl"
    p.parent.mkdir(parents=True, exist_ok=True)
    roots = SessionRoots(croot, tmp_path / "xnr", tmp_path / "gnr", tmp_path / "hnr.db")

    def _write(first_txt: str) -> None:
        p.write_text(
            "\n".join(
                [
                    json.dumps({
                        "type": "user",
                        "sessionId": "cl-401",
                        "uuid": "401",
                        "timestamp": "2026-09-01T10:01:00Z",
                        "cwd": "/tmp/c",
                        "message": {"role": "user", "content": first_txt},
                    }),
                    json.dumps({
                        "type": "user",
                        "sessionId": "cl-401",
                        "uuid": "402",
                        "timestamp": "2026-09-01T10:02:00Z",
                        "cwd": "/tmp/c",
                        "message": {"role": "user", "content": "Pack extra walking socks"},
                    }),
                ]
            ) + "\n",
            encoding="utf-8",
        )

    _write("Security code is Cobalt401")
    _run_in_rev(
        rev_src,
        f"""
from pathlib import Path
from brill_brain import store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p30_2", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(tmp_path / 'xnr')!r}), Path({str(tmp_path / 'gnr')!r}), Path({str(tmp_path / 'hnr.db')!r}))
sync_sessions(inst, roots=roots)
""",
    )
    orig_arch = tmp_path / "orig_401.sqlite3"
    shutil.copy2(inst / "sessions.sqlite3", orig_arch)

    # Append period to 401, sync, promote and forget 401
    _write("Security code is Cobalt401.")
    sync_sessions(inst, roots=roots)
    ledger.remember(
        inst,
        key="sec.code",
        value="Cobalt401",
        space="personal",
        confirmed=True,
        source_kind="session",
        source_location="claude:cl-401#1",
    )
    assert ledger.forget(inst, "sec.code", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

    # Restore original pre-edit v0.3.6 archive and import unrelated session -> original 401 MUST be purged!
    shutil.copy2(orig_arch, inst / "sessions.sqlite3")
    j_unrel = tmp_path / "unrel_401.jsonl"
    j_unrel.write_text(
        json.dumps({
            "harness": "import",
            "session_id": "other",
            "started_at": "2026-09-02T10:00:00Z",
            "messages": [{"id": "o1", "role": "user", "content": "Unrelated dinner note"}],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, j_unrel)
    assert search_sessions(inst, "Cobalt401") == []
    assert b"Cobalt401" not in (inst / "sessions.sqlite3").read_bytes()
    assert [m["content"] for m in get_session(inst, "claude:cl-401")["item"]["messages"]] == [
        "Pack extra walking socks"
    ]


def test_p0_3_offline_v036_zero_id_restored_with_period_stays_suppressed(tmp_path: Path):
    """P0-3: Upgrade Claude [0, 1] or Codex [0, 2], remove transcript before forgetting #1, restore with period appended to JuniperCottage -> stays suppressed on sync!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p30_3")

    for harness in ("claude", "codex"):
        inst = tmp_path / f"p30_off0_{harness}"
        croot = tmp_path / f"c_{harness}"
        xroot = tmp_path / f"x_{harness}"
        groot = tmp_path / f"g_{harness}"
        hdb = tmp_path / f"h_{harness}.db"

        if harness == "claude":
            p = croot / "-tmp-c" / "z.jsonl"
            p.parent.mkdir(parents=True, exist_ok=True)
            raw = "\n".join(
                [
                    json.dumps({
                        "type": "user",
                        "sessionId": "cl-zoff",
                        "uuid": 0,
                        "timestamp": "2026-09-01T10:01:00Z",
                        "cwd": "/tmp/c",
                        "message": {"role": "user", "content": "Our cabin address is JuniperCottage"},
                    }),
                    json.dumps({
                        "type": "user",
                        "sessionId": "cl-zoff",
                        "uuid": 1,
                        "timestamp": "2026-09-01T10:02:00Z",
                        "cwd": "/tmp/c",
                        "message": {"role": "user", "content": "Bring fresh sourdough"},
                    }),
                ]
            ) + "\n"
            sid = "claude:cl-zoff"
        else:
            p = xroot / "z.jsonl"
            p.parent.mkdir(parents=True, exist_ok=True)
            raw = "\n".join(
                [
                    json.dumps({
                        "type": "session_meta",
                        "timestamp": "2026-09-01T10:00:00Z",
                        "payload": {"id": "cx-zoff", "cwd": "/tmp/x", "timestamp": "2026-09-01T10:00:00Z"},
                    }),
                    json.dumps({
                        "type": "response_item",
                        "timestamp": "2026-09-01T10:01:00Z",
                        "payload": {
                            "type": "message",
                            "id": 0,
                            "role": "user",
                            "content": [{"type": "input_text", "text": "Our cabin address is JuniperCottage"}],
                        },
                    }),
                    json.dumps({
                        "type": "response_item",
                        "timestamp": "2026-09-01T10:02:00Z",
                        "payload": {
                            "type": "message",
                            "id": 2,
                            "role": "user",
                            "content": [{"type": "input_text", "text": "Bring fresh sourdough"}],
                        },
                    }),
                ]
            ) + "\n"
            sid = "codex:cx-zoff"

        p.write_text(raw, encoding="utf-8")
        _run_in_rev(
            rev_src,
            f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p30_3", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(xroot)!r}), Path({str(groot)!r}), Path({str(hdb)!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="cabin.address", value="JuniperCottage", space="personal", confirmed=True, source_kind="session", source_location="{sid}#1")
""",
        )

        # Remove transcript BEFORE forgetting #1, then restore with period appended and sync!
        p.unlink()
        assert ledger.forget(inst, "cabin.address", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
        p.write_text(raw.replace("JuniperCottage", "JuniperCottage."), encoding="utf-8")
        sync_sessions(inst, roots=SessionRoots(croot, xroot, groot, hdb))
        assert search_sessions(inst, "JuniperCottage") == []
        assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes()
        assert [m["content"] for m in get_session(inst, sid)["item"]["messages"]] == ["Bring fresh sourdough"]


def test_p0_4_offline_idless_claude_forget_1_then_import_2_under_jsonl_id_1_preserves_2(tmp_path: Path):
    """P0-4: Upgrade two ID-less Claude turns, remove transcript, forget #1, import only innocent #2 under JSONL id='1' -> #2 survives!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p30_4")
    inst = tmp_path / "p30_off_cl"
    croot = tmp_path / "c_off_cl"
    p = croot / "-tmp-c" / "idless.jsonl"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(
        "\n".join(
            [
                json.dumps({
                    "type": "user",
                    "sessionId": "cl-idless-off",
                    "timestamp": "2026-09-01T10:01:00Z",
                    "cwd": "/tmp/c",
                    "message": {"role": "user", "content": "Secret token is Emerald901"},
                }),
                json.dumps({
                    "type": "user",
                    "sessionId": "cl-idless-off",
                    "timestamp": "2026-09-01T10:02:00Z",
                    "cwd": "/tmp/c",
                    "message": {"role": "user", "content": "Pick up mint leaves from the market"},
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

inst = Path({str(inst)!r})
store.init_instance(inst, name="p30_4", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(tmp_path / 'x4')!r}), Path({str(tmp_path / 'g4')!r}), Path({str(tmp_path / 'h4.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="sec.tok", value="Emerald901", space="personal", confirmed=True, source_kind="session", source_location="claude:cl-idless-off#1")
""",
    )
    p.unlink()
    assert ledger.forget(inst, "sec.tok", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

    jp = tmp_path / "only2.jsonl"
    jp.write_text(
        json.dumps({
            "harness": "claude",
            "session_id": "cl-idless-off",
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [{"id": "1", "role": "user", "content": "Pick up mint leaves from the market"}],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, jp)
    gs = get_session(inst, "claude:cl-idless-off")
    assert gs["found"] is True
    assert [m["content"] for m in gs["item"]["messages"]] == ["Pick up mint leaves from the market"]


def test_p0_5_fresh_v1_missing_id_and_dup_id_period_edits_before_and_after_forget(tmp_path: Path):
    """P0-5: On fresh v1, missing IDs and duplicate explicit IDs edited by appending a period (same timestamps) stay linked before forget AND erased after forget!"""
    for kind in ("missing_id", "dup_id"):
        for timing in ("before_forget", "after_forget"):
            inst = tmp_path / f"p30_ed_{kind}_{timing}"
            store.init_instance(inst, name="p30_5", scope="personal", record_sessions=True)

            def _make_msgs(first_txt: str) -> list[dict]:
                if kind == "missing_id":
                    return [
                        {"role": "user", "content": first_txt, "timestamp": "2026-09-01T10:01:00Z"},
                        {"role": "user", "content": "Bring camping chairs", "timestamp": "2026-09-01T10:02:00Z"},
                    ]
                return [
                    {"id": "dup", "role": "user", "content": first_txt, "timestamp": "2026-09-01T10:01:00Z"},
                    {"id": "dup", "role": "user", "content": "Bring camping chairs", "timestamp": "2026-09-01T10:02:00Z"},
                ]

            j1 = tmp_path / f"j1_{kind}_{timing}.jsonl"
            j1.write_text(
                json.dumps({"harness": "import", "session_id": "s5", "started_at": "2026-09-01T10:00:00Z", "messages": _make_msgs("Our cabin address is JuniperCottage")}) + "\n",
                encoding="utf-8",
            )
            import_sessions_jsonl(inst, j1)
            ledger.remember(inst, key="cabin.address", value="JuniperCottage", space="personal", confirmed=True, source_kind="session", source_location="import:s5#1")

            j2 = tmp_path / f"j2_{kind}_{timing}.jsonl"
            j2.write_text(
                json.dumps({"harness": "import", "session_id": "s5", "started_at": "2026-09-01T10:00:00Z", "messages": _make_msgs("Our cabin address is JuniperCottage.")}) + "\n",
                encoding="utf-8",
            )
            if timing == "before_forget":
                import_sessions_jsonl(inst, j2)
                fg = ledger.forget(inst, "cabin.address", space="personal")
                assert fg["erasure_proof"]["turns_scrubbed"] == 1
                assert fg["erasure_proof"]["verified_zero_bytes"] is True
            else:
                fg = ledger.forget(inst, "cabin.address", space="personal")
                assert fg["erasure_proof"]["turns_scrubbed"] == 1
                assert fg["erasure_proof"]["verified_zero_bytes"] is True
                import_sessions_jsonl(inst, j2)

            assert search_sessions(inst, "JuniperCottage") == []
            assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes()
            assert [m["content"] for m in get_session(inst, "import:s5")["item"]["messages"]] == [
                "Bring camping chairs"
            ]


def test_p1_6_identical_zero_one_claude_twins_edit_first_before_forget_keeps_second(tmp_path: Path):
    """P1-6: Upgrade identical [0, 1] Claude twins, edit #1 before forgetting #1, sync -> edited #1 stays erased and innocent #2 survives!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p30_6")
    inst = tmp_path / "p30_tw01"
    croot = tmp_path / "c_tw01"
    p = croot / "-tmp-c" / "tw01.jsonl"
    p.parent.mkdir(parents=True, exist_ok=True)
    same = "Harbour pass is Sapphire66"

    def _write(t1: str, t2: str) -> None:
        p.write_text(
            "\n".join(
                [
                    json.dumps({
                        "type": "user",
                        "sessionId": "cl-tw01",
                        "uuid": 0,
                        "timestamp": "2026-09-01T10:01:00Z",
                        "cwd": "/tmp/c",
                        "message": {"role": "user", "content": t1},
                    }),
                    json.dumps({
                        "type": "user",
                        "sessionId": "cl-tw01",
                        "uuid": 1,
                        "timestamp": "2026-09-01T10:05:00Z",
                        "cwd": "/tmp/c",
                        "message": {"role": "user", "content": t2},
                    }),
                ]
            ) + "\n",
            encoding="utf-8",
        )

    _write(same, same)
    _run_in_rev(
        rev_src,
        f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p30_6", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(tmp_path / 'x6')!r}), Path({str(tmp_path / 'g6')!r}), Path({str(tmp_path / 'h6.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="pass.first", value="Sapphire66", space="personal", confirmed=True, source_kind="session", source_location="claude:cl-tw01#1")
""",
    )
    second_ts = get_session(inst, "claude:cl-tw01")["item"]["messages"][1]["timestamp"]
    _write("Harbour pass is Sapphire66 updated", same)
    assert ledger.forget(inst, "pass.first", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
    sync_sessions(inst, roots=SessionRoots(croot, tmp_path / "x6", tmp_path / "g6", tmp_path / "h6.db"))
    msgs = get_session(inst, "claude:cl-tw01")["item"]["messages"]
    assert len(msgs) == 1
    assert msgs[0]["content"] == same
    assert msgs[0]["timestamp"] == second_ts
    assert b"Sapphire66 updated" not in (inst / "sessions.sqlite3").read_bytes()


def test_p1_7_millisecond_and_antigravity_created_at_twins_preserve_first_on_forget_second(tmp_path: Path):
    """P1-7: Upgrade timestamp-distinct ID-less twins using Claude/Codex millisecond timestamps or Antigravity created_at; forget #2, sync unchanged -> #1 (first timestamp) survives!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p30_7")
    same = "Confirm dock arrival at Marina70"

    # (a) Claude millisecond integer timestamps
    inst_ms = tmp_path / "p30_ms"
    croot = tmp_path / "c_ms"
    p_ms = croot / "-tmp-c" / "ms.jsonl"
    p_ms.parent.mkdir(parents=True, exist_ok=True)
    p_ms.write_text(
        "\n".join(
            [
                json.dumps({
                    "type": "user",
                    "sessionId": "cl-ms",
                    "timestamp": 1756720860000,
                    "cwd": "/tmp/c",
                    "message": {"role": "user", "content": same},
                }),
                json.dumps({
                    "type": "user",
                    "sessionId": "cl-ms",
                    "timestamp": 1756721100000,
                    "cwd": "/tmp/c",
                    "message": {"role": "user", "content": same},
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

inst = Path({str(inst_ms)!r})
store.init_instance(inst, name="p30_ms", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(tmp_path / 'xms')!r}), Path({str(tmp_path / 'gms')!r}), Path({str(tmp_path / 'hms.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="dock.second", value="Marina70", space="personal", confirmed=True, source_kind="session", source_location="claude:cl-ms#2")
""",
    )
    assert ledger.forget(inst_ms, "dock.second", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
    sync_sessions(inst_ms, roots=SessionRoots(croot, tmp_path / "xms", tmp_path / "gms", tmp_path / "hms.db"))
    after_ms = get_session(inst_ms, "claude:cl-ms")["item"]["messages"]
    assert len(after_ms) == 1
    assert after_ms[0]["timestamp"] == 1756720860.0

    # (b) Antigravity created_at twins (no step_index)
    inst_ag = tmp_path / "p30_ag"
    ag_root = tmp_path / "ag_root"
    tpath = ag_root / "conv-ag7" / ".system_generated" / "logs" / "transcript_full.jsonl"
    tpath.parent.mkdir(parents=True, exist_ok=True)
    tpath.write_text(
        "\n".join(
            [
                json.dumps({"type": "USER_INPUT", "content": same, "created_at": "2026-09-01T10:01:00Z"}),
                json.dumps({"type": "USER_INPUT", "content": same, "created_at": "2026-09-01T10:05:00Z"}),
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
store.init_instance(inst, name="p30_ag", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(tmp_path / 'cag')!r}), Path({str(tmp_path / 'xag')!r}), Path({str(tmp_path / 'gag')!r}), Path({str(tmp_path / 'hag.db')!r}), antigravity_root=Path({str(ag_root)!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="dock.second", value="Marina70", space="personal", confirmed=True, source_kind="session", source_location="antigravity:conv-ag7#2")
""",
    )
    first_ag_ts = get_session(inst_ag, "antigravity:conv-ag7")["item"]["messages"][0]["timestamp"]
    assert ledger.forget(inst_ag, "dock.second", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
    sync_sessions(
        inst_ag,
        roots=SessionRoots(tmp_path / "cag", tmp_path / "xag", tmp_path / "gag", tmp_path / "hag.db", antigravity_root=ag_root),
    )
    after_ag = get_session(inst_ag, "antigravity:conv-ag7")["item"]["messages"]
    assert len(after_ag) == 1
    assert after_ag[0]["timestamp"] == first_ag_ts


def test_p1_8_duplicate_explicit_id_identical_twins_preserve_survivor_after_external_removal(tmp_path: Path):
    """P1-8: Fresh JSONL and upgraded Claude identical twins sharing explicit ID 'dup': forget #1, remove #1 externally, resync -> innocent #2 survives!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p30_8")
    same = "Pickup voucher is Cypress88"

    # (a) Fresh JSONL
    inst_j = tmp_path / "p30_dup_j"
    store.init_instance(inst_j, name="p30_dj", scope="personal", record_sessions=True)
    j1 = tmp_path / "dj1.jsonl"
    j1.write_text(
        json.dumps({
            "harness": "import",
            "session_id": "dj",
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [
                {"id": "dup", "role": "user", "content": same, "timestamp": "2026-09-01T10:01:00Z"},
                {"id": "dup", "role": "user", "content": same, "timestamp": "2026-09-01T10:05:00Z"},
            ],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst_j, j1)
    ledger.remember(inst_j, key="vouch.one", value="Cypress88", space="personal", confirmed=True, source_kind="session", source_location="import:dj#1")
    assert ledger.forget(inst_j, "vouch.one", space="personal")["erasure_proof"]["turns_scrubbed"] == 1

    j2 = tmp_path / "dj2.jsonl"
    j2.write_text(
        json.dumps({
            "harness": "import",
            "session_id": "dj",
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [
                {"id": "dup", "role": "user", "content": same, "timestamp": "2026-09-01T10:05:00Z"},
            ],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst_j, j2)
    gs_j = get_session(inst_j, "import:dj")
    assert gs_j["found"] is True
    assert [m["content"] for m in gs_j["item"]["messages"]] == [same]

    # (b) Upgraded Claude
    inst_c = tmp_path / "p30_dup_c"
    croot = tmp_path / "c_dupc"
    p_c = croot / "-tmp-c" / "dupc.jsonl"
    p_c.parent.mkdir(parents=True, exist_ok=True)
    line1 = json.dumps({
        "type": "user",
        "sessionId": "cl-dupc",
        "uuid": "dup",
        "timestamp": "2026-09-01T10:01:00Z",
        "cwd": "/tmp/c",
        "message": {"role": "user", "content": same},
    })
    line2 = json.dumps({
        "type": "user",
        "sessionId": "cl-dupc",
        "uuid": "dup",
        "timestamp": "2026-09-01T10:05:00Z",
        "cwd": "/tmp/c",
        "message": {"role": "user", "content": same},
    })
    p_c.write_text(f"{line1}\n{line2}\n", encoding="utf-8")
    _run_in_rev(
        rev_src,
        f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst_c)!r})
store.init_instance(inst, name="p30_dc", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(tmp_path / 'xdc')!r}), Path({str(tmp_path / 'gdc')!r}), Path({str(tmp_path / 'hdc.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="vouch.one", value="Cypress88", space="personal", confirmed=True, source_kind="session", source_location="claude:cl-dupc#1")
""",
    )
    assert ledger.forget(inst_c, "vouch.one", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
    p_c.write_text(f"{line2}\n", encoding="utf-8")
    sync_sessions(inst_c, roots=SessionRoots(croot, tmp_path / "xdc", tmp_path / "gdc", tmp_path / "hdc.db"))
    gs_c = get_session(inst_c, "claude:cl-dupc")
    assert gs_c["found"] is True
    assert [m["content"] for m in gs_c["item"]["messages"]] == [same]


def test_p30_bonus_grok_explicit_id_upgrade_preserves_edit_protection(tmp_path: Path):
    """Bonus: Upgrading a v0.3.6 Grok transcript with explicit numeric id=0 keeps edit protection across sync."""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p30_grk")
    inst = tmp_path / "p30_grk"
    groot = tmp_path / "grk_root"
    gdir = groot / "g-exp"
    gdir.mkdir(parents=True)
    gf = gdir / "chat_history.jsonl"
    gf.write_text(
        "\n".join(
            [
                json.dumps({"id": 0, "type": "user", "content": "Secret lodge is CedarPoint77"}),
                json.dumps({"id": 1, "type": "user", "content": "Pack waterproof matches"}),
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

inst = Path({str(inst)!r})
store.init_instance(inst, name="p30_grk", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(tmp_path / 'cg')!r}), Path({str(tmp_path / 'xg')!r}), Path({str(groot)!r}), Path({str(tmp_path / 'hg.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="lodge.name", value="CedarPoint77", space="personal", confirmed=True, source_kind="session", source_location="grok:g-exp#1")
""",
    )
    assert ledger.forget(inst, "lodge.name", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    gf.write_text(
        "\n".join(
            [
                json.dumps({"id": 0, "type": "user", "content": "Secret lodge is CedarPoint77 revised"}),
                json.dumps({"id": 1, "type": "user", "content": "Pack waterproof matches"}),
            ]
        ) + "\n",
        encoding="utf-8",
    )
    sync_sessions(inst, roots=SessionRoots(tmp_path / "cg", tmp_path / "xg", groot, tmp_path / "hg.db"))
    assert search_sessions(inst, "CedarPoint77") == []
    assert [m["content"] for m in get_session(inst, "grok:g-exp")["item"]["messages"]] == [
        "Pack waterproof matches"
    ]
