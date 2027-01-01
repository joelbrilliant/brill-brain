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


def test_p0_1_v036_numeric_zero_message_id_upgrade_suppresses_first_and_keeps_second(tmp_path: Path):
    """P0-1: On v0.3.6, Claude IDs [0, 1] and Codex IDs [0, 2] map falsy 0 to line_no (colliding with turn 2's ID); upgrade + forget #1 + sync unchanged must keep #1 erased and #2 intact!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p28_1")

    for harness in ("claude", "codex"):
        inst = tmp_path / f"p28_z_{harness}"
        croot = tmp_path / f"c_{harness}"
        xroot = tmp_path / f"x_{harness}"
        groot = tmp_path / f"g_{harness}"
        hdb = tmp_path / f"h_{harness}.db"

        if harness == "claude":
            p = croot / "-tmp-c" / "zero.jsonl"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(
                "\n".join(
                    [
                        json.dumps({
                            "type": "user",
                            "sessionId": "cl-zero",
                            "uuid": 0,
                            "timestamp": "2026-09-01T10:01:00Z",
                            "cwd": "/tmp/c",
                            "message": {"role": "user", "content": "Secret gate code is CedarZero99"},
                        }),
                        json.dumps({
                            "type": "user",
                            "sessionId": "cl-zero",
                            "uuid": 1,
                            "timestamp": "2026-09-01T10:02:00Z",
                            "cwd": "/tmp/c",
                            "message": {"role": "user", "content": "Buy roasted almonds from the deli"},
                        }),
                    ]
                ) + "\n",
                encoding="utf-8",
            )
            sid = "claude:cl-zero"
        else:
            p = xroot / "zero.jsonl"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(
                "\n".join(
                    [
                        json.dumps({
                            "type": "session_meta",
                            "timestamp": "2026-09-01T10:00:00Z",
                            "payload": {"id": "cx-zero", "cwd": "/tmp/x", "timestamp": "2026-09-01T10:00:00Z"},
                        }),
                        json.dumps({
                            "type": "response_item",
                            "timestamp": "2026-09-01T10:01:00Z",
                            "payload": {
                                "type": "message",
                                "id": 0,
                                "role": "user",
                                "content": [{"type": "input_text", "text": "Secret gate code is CedarZero99"}],
                            },
                        }),
                        json.dumps({
                            "type": "response_item",
                            "timestamp": "2026-09-01T10:02:00Z",
                            "payload": {
                                "type": "message",
                                "id": 2,
                                "role": "user",
                                "content": [{"type": "input_text", "text": "Buy roasted almonds from the deli"}],
                            },
                        }),
                    ]
                ) + "\n",
                encoding="utf-8",
            )
            sid = "codex:cx-zero"

        _run_in_rev(
            rev_src,
            f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p28_z", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(xroot)!r}), Path({str(groot)!r}), Path({str(hdb)!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="gate.code", value="CedarZero99", space="personal", confirmed=True, source_kind="session", source_location="{sid}#1")
""",
        )

        # Upgrade, forget #1, sync unchanged -> #1 stays erased, #2 survives!
        fg = ledger.forget(inst, "gate.code", space="personal")
        assert fg["erasure_proof"]["verified_zero_bytes"] is True

        roots = SessionRoots(croot, xroot, groot, hdb)
        sync_sessions(inst, roots=roots)
        assert search_sessions(inst, "CedarZero99") == []
        assert b"CedarZero99" not in (inst / "sessions.sqlite3").read_bytes()
        gs = get_session(inst, sid)
        assert gs["found"] is True
        assert [m["content"] for m in gs["item"]["messages"]] == ["Buy roasted almonds from the deli"]

        # Bonus: editing message id=0 in place and syncing MUST also stay suppressed while #2 survives!
        p.write_text(p.read_text(encoding="utf-8").replace("CedarZero99", "CedarZero99."), encoding="utf-8")
        sync_sessions(inst, roots=roots)
        assert search_sessions(inst, "CedarZero99") == []
        assert b"CedarZero99" not in (inst / "sessions.sqlite3").read_bytes()
        assert [m["content"] for m in get_session(inst, sid)["item"]["messages"]] == [
            "Buy roasted almonds from the deli"
        ]


def test_p0_2_v036_renamed_transcript_before_forget_keeps_explicit_numeric_id_edit_protection(tmp_path: Path):
    """P0-2: Upgrade Claude/Codex explicit IDs [1, 2], rename the transcript before forgetting #1, append a full stop to #1, sync -> stays erased everywhere!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p28_2")

    for harness in ("claude", "codex"):
        inst = tmp_path / f"p28_ren_{harness}"
        croot = tmp_path / f"c_{harness}"
        xroot = tmp_path / f"x_{harness}"
        groot = tmp_path / f"g_{harness}"
        hdb = tmp_path / f"h_{harness}.db"

        def _write_at(dest: Path, first_text: str) -> None:
            dest.parent.mkdir(parents=True, exist_ok=True)
            if harness == "claude":
                dest.write_text(
                    "\n".join(
                        [
                            json.dumps({
                                "type": "user",
                                "sessionId": "cl-ren",
                                "uuid": "1",
                                "timestamp": "2026-09-01T10:01:00Z",
                                "cwd": "/tmp/c",
                                "message": {"role": "user", "content": first_text},
                            }),
                            json.dumps({
                                "type": "user",
                                "sessionId": "cl-ren",
                                "uuid": "2",
                                "timestamp": "2026-09-01T10:02:00Z",
                                "cwd": "/tmp/c",
                                "message": {"role": "user", "content": "Bring lemon tart for dessert"},
                            }),
                        ]
                    ) + "\n",
                    encoding="utf-8",
                )
            else:
                dest.write_text(
                    "\n".join(
                        [
                            json.dumps({
                                "type": "session_meta",
                                "timestamp": "2026-09-01T10:00:00Z",
                                "payload": {"id": "cx-ren", "cwd": "/tmp/x", "timestamp": "2026-09-01T10:00:00Z"},
                            }),
                            json.dumps({
                                "type": "response_item",
                                "timestamp": "2026-09-01T10:01:00Z",
                                "payload": {
                                    "type": "message",
                                    "id": "1",
                                    "role": "user",
                                    "content": [{"type": "input_text", "text": first_text}],
                                },
                            }),
                            json.dumps({
                                "type": "response_item",
                                "timestamp": "2026-09-01T10:02:00Z",
                                "payload": {
                                    "type": "message",
                                    "id": "2",
                                    "role": "user",
                                    "content": [{"type": "input_text", "text": "Bring lemon tart for dessert"}],
                                },
                            }),
                        ]
                    ) + "\n",
                    encoding="utf-8",
                )

        orig = (croot / "-tmp-c" / "orig.jsonl") if harness == "claude" else (xroot / "orig.jsonl")
        renamed = (croot / "-tmp-c" / "renamed.jsonl") if harness == "claude" else (xroot / "renamed.jsonl")
        sid = "claude:cl-ren" if harness == "claude" else "codex:cx-ren"
        _write_at(orig, "Bike lock combination is MaplePin12")

        _run_in_rev(
            rev_src,
            f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p28_r", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(xroot)!r}), Path({str(groot)!r}), Path({str(hdb)!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="bike.combo", value="MaplePin12", space="personal", confirmed=True, source_kind="session", source_location="{sid}#1")
""",
        )

        # Rename transcript BEFORE forgetting #1, then edit #1 and sync
        orig.rename(renamed)
        fg = ledger.forget(inst, "bike.combo", space="personal")
        assert fg["erasure_proof"]["verified_zero_bytes"] is True

        _write_at(renamed, "Bike lock combination is MaplePin12.")
        roots = SessionRoots(croot, xroot, groot, hdb)
        sync_sessions(inst, roots=roots)

        assert search_sessions(inst, "MaplePin12") == []
        assert b"MaplePin12" not in (inst / "sessions.sqlite3").read_bytes()
        gs = get_session(inst, sid)
        assert gs["found"] is True
        assert [m["content"] for m in gs["item"]["messages"]] == ["Bring lemon tart for dessert"]


def test_p0_3_restored_v036_archive_with_jsonl_alias_never_deletes_unrelated_turn_1(tmp_path: Path):
    """P0-3: Forget #2 from two ID-less v0.3.6 Codex turns, import JSONL [1, 2] (learning alias '2' for #2), restore ledger backup alongside original pre-forget v0.3.6 archive (where #1 has line_no='2'), then import [1] -> #1 survives!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p28_3")
    inst = tmp_path / "p28_rest"
    codex_root = tmp_path / "codex3"
    codex_root.mkdir(parents=True)
    sid_uuid = "33333333-4444-5555-6666-777777777777"
    sid = f"codex:{sid_uuid}"
    (codex_root / "rollout.jsonl").write_text(
        "\n".join(
            [
                json.dumps({
                    "type": "session_meta",
                    "timestamp": "2026-09-01T10:00:00Z",
                    "payload": {"id": sid_uuid, "cwd": "/tmp/x", "timestamp": "2026-09-01T10:00:00Z"},
                }),
                json.dumps({
                    "type": "response_item",
                    "timestamp": "2026-09-01T10:01:00Z",
                    "payload": {
                        "type": "message",
                        "role": "user",
                        "content": [{"type": "input_text", "text": "Water the citrus trees on Sunday"}],
                    },
                }),
                json.dumps({
                    "type": "response_item",
                    "timestamp": "2026-09-01T10:02:00Z",
                    "payload": {
                        "type": "message",
                        "role": "user",
                        "content": [{"type": "input_text", "text": "Safe combination is Obsidian77"}],
                    },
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
store.init_instance(inst, name="p28_r3", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(tmp_path / 'ec')!r}), Path({str(codex_root)!r}), Path({str(tmp_path / 'eg')!r}), Path({str(tmp_path / 'eh.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="safe.combo", value="Obsidian77", space="personal", confirmed=True, source_kind="session", source_location="{sid}#2")
""",
    )

    # Save copy of original pre-forget v0.3.6 sessions.sqlite3 archive
    orig_archive = tmp_path / "orig_sessions.sqlite3"
    shutil.copy2(inst / "sessions.sqlite3", orig_archive)

    # Forget #2, import JSONL [1, 2] (learns alias '2' for turn #2), back up ledger
    assert ledger.forget(inst, "safe.combo", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    j12 = tmp_path / "j12.jsonl"
    j12.write_text(
        json.dumps({
            "harness": "codex",
            "session_id": sid_uuid,
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [
                {"id": "1", "role": "user", "content": "Water the citrus trees on Sunday"},
                {"id": "2", "role": "user", "content": "Safe combination is Obsidian77"},
            ],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, j12)

    bk_dir = tmp_path / "bk_p28_3"
    store.backup_instance(inst, bk_dir)
    tars = list(bk_dir.rglob("*.tar.gz"))
    assert len(tars) == 1
    rest_parent = tmp_path / "rest_p28_3"
    rest_parent.mkdir()
    with tarfile.open(tars[0], "r:gz") as tf:
        tf.extractall(rest_parent)
    restored = list(rest_parent.rglob("brain.sqlite3"))[0].parent
    shutil.copy2(orig_archive, restored / "sessions.sqlite3")

    # Import JSONL [1] -> #1 MUST survive and #2 MUST stay gone!
    j1 = tmp_path / "j1.jsonl"
    j1.write_text(
        json.dumps({
            "harness": "codex",
            "session_id": sid_uuid,
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [
                {"id": "1", "role": "user", "content": "Water the citrus trees on Sunday"},
            ],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(restored, j1)
    assert search_sessions(restored, "Obsidian77") == []
    assert b"Obsidian77" not in (restored / "sessions.sqlite3").read_bytes()
    gs = get_session(restored, sid)
    assert gs["found"] is True
    assert [m["content"] for m in gs["item"]["messages"]] == ["Water the citrus trees on Sunday"]
    assert len(search_sessions(restored, "citrus trees")) == 1


def test_p0_4_duplicate_alias_suppression_preserves_legacy_seq_references_jsonl_claude_codex(tmp_path: Path):
    """P0-4: Promote #1 and #3 on v0.3.6 from [a:X, k:Rosalind Gardens, r:caretaker Rosalind], upgrade, forget #1, ingest [b:X, a:X., k, r], forget #3 -> deletes r and preserves k across JSONL, Claude, and Codex!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p28_4")

    for mode in ("jsonl", "claude", "codex"):
        inst = tmp_path / f"p28_seq_{mode}"
        croot = tmp_path / f"c_{mode}"
        xroot = tmp_path / f"x_{mode}"
        groot = tmp_path / f"g_{mode}"
        hdb = tmp_path / f"h_{mode}.db"
        roots = SessionRoots(croot, xroot, groot, hdb)
        sid = "codex:ros" if mode == "codex" else "claude:ros"

        def _write_native(entries: list[tuple[str, str]]) -> None:
            if mode in ("claude", "jsonl"):
                p = croot / "-tmp-c" / "ros.jsonl"
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(
                    "\n".join(
                        json.dumps({
                            "type": "user",
                            "sessionId": "ros",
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
                p = xroot / "ros.jsonl"
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(
                    "\n".join(
                        [
                            json.dumps({
                                "type": "session_meta",
                                "timestamp": "2026-09-01T10:00:00Z",
                                "payload": {"id": "ros", "cwd": "/tmp/x", "timestamp": "2026-09-01T10:00:00Z"},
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

        orig_entries = [
            ("a", "Our cabin address is JuniperCottage"),
            ("k", "We visited Rosalind Gardens on Friday"),
            ("r", "The estate caretaker is Rosalind"),
        ]
        _write_native(orig_entries)

        _run_in_rev(
            rev_src,
            f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p28_s", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(xroot)!r}), Path({str(groot)!r}), Path({str(hdb)!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="cabin.address", value="JuniperCottage", space="personal", confirmed=True, source_kind="session", source_location="{sid}#1")
ledger.remember(inst, key="estate.caretaker", value="Rosalind", space="personal", confirmed=True, source_kind="session", source_location="{sid}#3")
""",
        )

        # Upgrade, forget #1, ingest [b:X, a:X., k, r], then forget #3
        assert ledger.forget(inst, "cabin.address", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        dup_entries = [
            ("b", "Our cabin address is JuniperCottage"),
            ("a", "Our cabin address is JuniperCottage."),
            ("k", "We visited Rosalind Gardens on Friday"),
            ("r", "The estate caretaker is Rosalind"),
        ]
        if mode == "jsonl":
            jp = tmp_path / "ros_dup.jsonl"
            jp.write_text(
                json.dumps({
                    "harness": "claude",
                    "session_id": "ros",
                    "started_at": "2026-09-01T10:00:00Z",
                    "messages": [{"id": mid, "role": "user", "content": txt} for mid, txt in dup_entries],
                }) + "\n",
                encoding="utf-8",
            )
            import_sessions_jsonl(inst, jp)
        else:
            _write_native(dup_entries)
            sync_sessions(inst, roots=roots)

        assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes()
        assert [(m["seq"], m["content"]) for m in get_session(inst, sid)["item"]["messages"]] == [
            (2, "We visited Rosalind Gardens on Friday"),
            (3, "The estate caretaker is Rosalind"),
        ]

        fg3 = ledger.forget(inst, "estate.caretaker", space="personal")
        assert fg3["erasure_proof"]["turns_scrubbed"] == 1
        assert fg3["erasure_proof"]["scrubbed_turn_ids"] == [f"{sid}#3"]
        assert b"The estate caretaker is Rosalind" not in (inst / "sessions.sqlite3").read_bytes()
        assert [m["content"] for m in get_session(inst, sid)["item"]["messages"]] == [
            "We visited Rosalind Gardens on Friday"
        ]


def test_p1_5_v036_identical_idless_turns_preserve_exact_identity_on_forget_second_then_sync_then_forget_first(tmp_path: Path):
    """P1-5: Promote two identical timestamp-distinct ID-less Claude/Codex turns on v0.3.6; upgrade, forget #2, sync unchanged -> #1 (first timestamp) survives, #2 stays gone, and forgetting #1 succeeds!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p28_5")

    for harness in ("claude", "codex"):
        inst = tmp_path / f"p28_dup_{harness}"
        croot = tmp_path / f"c_{harness}"
        xroot = tmp_path / f"x_{harness}"
        groot = tmp_path / f"g_{harness}"
        hdb = tmp_path / f"h_{harness}.db"

        ts1 = "2026-09-01T10:01:00Z"
        ts2 = "2026-09-01T10:05:00Z"
        same_text = "Confirm courier pickup at Harbourside42"

        if harness == "claude":
            p = croot / "-tmp-c" / "dup.jsonl"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(
                "\n".join(
                    [
                        json.dumps({
                            "type": "user",
                            "sessionId": "cl-dup",
                            "timestamp": ts1,
                            "cwd": "/tmp/c",
                            "message": {"role": "user", "content": same_text},
                        }),
                        json.dumps({
                            "type": "user",
                            "sessionId": "cl-dup",
                            "timestamp": ts2,
                            "cwd": "/tmp/c",
                            "message": {"role": "user", "content": same_text},
                        }),
                    ]
                ) + "\n",
                encoding="utf-8",
            )
            sid = "claude:cl-dup"
        else:
            p = xroot / "dup.jsonl"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(
                "\n".join(
                    [
                        json.dumps({
                            "type": "session_meta",
                            "timestamp": "2026-09-01T10:00:00Z",
                            "payload": {"id": "cx-dup", "cwd": "/tmp/x", "timestamp": "2026-09-01T10:00:00Z"},
                        }),
                        json.dumps({
                            "type": "response_item",
                            "timestamp": ts1,
                            "payload": {
                                "type": "message",
                                "role": "user",
                                "content": [{"type": "input_text", "text": same_text}],
                            },
                        }),
                        json.dumps({
                            "type": "response_item",
                            "timestamp": ts2,
                            "payload": {
                                "type": "message",
                                "role": "user",
                                "content": [{"type": "input_text", "text": same_text}],
                            },
                        }),
                    ]
                ) + "\n",
                encoding="utf-8",
            )
            sid = "codex:cx-dup"

        _run_in_rev(
            rev_src,
            f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p28_d", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(xroot)!r}), Path({str(groot)!r}), Path({str(hdb)!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="pickup.first", value="Harbourside42", space="personal", confirmed=True, source_kind="session", source_location="{sid}#1")
ledger.remember(inst, key="pickup.second", value="Harbourside42", space="personal", confirmed=True, source_kind="session", source_location="{sid}#2")
""",
        )

        # Capture exact timestamps of #1 and #2 before forgetting
        before = get_session(inst, sid)["item"]["messages"]
        assert len(before) == 2
        first_ts = before[0]["timestamp"]
        second_ts = before[1]["timestamp"]
        assert first_ts < second_ts

        # Upgrade, forget #2, sync unchanged -> #1 (first_ts) MUST survive at seq=1 and #2 (second_ts) MUST stay gone!
        fg2 = ledger.forget(inst, "pickup.second", space="personal")
        assert fg2["erasure_proof"]["turns_scrubbed"] == 1
        assert fg2["erasure_proof"]["scrubbed_turn_ids"] == [f"{sid}#2"]

        roots = SessionRoots(croot, xroot, groot, hdb)
        sync_sessions(inst, roots=roots)

        mid = get_session(inst, sid)["item"]["messages"]
        assert len(mid) == 1
        assert mid[0]["seq"] == 1
        assert mid[0]["timestamp"] == first_ts

        # Now forgetting #1 MUST succeed cleanly with verified zero bytes!
        fg1 = ledger.forget(inst, "pickup.first", space="personal")
        assert fg1["erasure_proof"]["turns_scrubbed"] == 1
        assert fg1["erasure_proof"]["verified_zero_bytes"] is True
        assert search_sessions(inst, "Harbourside42") == []
        assert b"Harbourside42" not in (inst / "sessions.sqlite3").read_bytes()
