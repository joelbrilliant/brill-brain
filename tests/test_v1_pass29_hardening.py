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


def test_p0_1_v036_numeric_zero_edited_before_forget_stays_suppressed_on_sync(tmp_path: Path):
    """P0-1: Upgrade Claude [0, 1] or Codex [0, 2], append a period to JuniperCottage BEFORE forgetting #1, then sync -> edited turn stays erased and #2 survives!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p29_1")

    for harness in ("claude", "codex"):
        inst = tmp_path / f"p29_z_ed_{harness}"
        croot = tmp_path / f"c_{harness}"
        xroot = tmp_path / f"x_{harness}"
        groot = tmp_path / f"g_{harness}"
        hdb = tmp_path / f"h_{harness}.db"

        if harness == "claude":
            p = croot / "-tmp-c" / "zero_ed.jsonl"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(
                "\n".join(
                    [
                        json.dumps({
                            "type": "user",
                            "sessionId": "cl-zed",
                            "uuid": 0,
                            "timestamp": "2026-09-01T10:01:00Z",
                            "cwd": "/tmp/c",
                            "message": {"role": "user", "content": "Our cabin address is JuniperCottage"},
                        }),
                        json.dumps({
                            "type": "user",
                            "sessionId": "cl-zed",
                            "uuid": 1,
                            "timestamp": "2026-09-01T10:02:00Z",
                            "cwd": "/tmp/c",
                            "message": {"role": "user", "content": "Pick up sourdough from the bakery"},
                        }),
                    ]
                ) + "\n",
                encoding="utf-8",
            )
            sid = "claude:cl-zed"
        else:
            p = xroot / "zero_ed.jsonl"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(
                "\n".join(
                    [
                        json.dumps({
                            "type": "session_meta",
                            "timestamp": "2026-09-01T10:00:00Z",
                            "payload": {"id": "cx-zed", "cwd": "/tmp/x", "timestamp": "2026-09-01T10:00:00Z"},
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
                                "content": [{"type": "input_text", "text": "Pick up sourdough from the bakery"}],
                            },
                        }),
                    ]
                ) + "\n",
                encoding="utf-8",
            )
            sid = "codex:cx-zed"

        _run_in_rev(
            rev_src,
            f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p29_z", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(xroot)!r}), Path({str(groot)!r}), Path({str(hdb)!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="cabin.address", value="JuniperCottage", space="personal", confirmed=True, source_kind="session", source_location="{sid}#1")
""",
        )

        # Edit #1 on disk BEFORE forgetting #1, then forget and sync!
        p.write_text(p.read_text(encoding="utf-8").replace("JuniperCottage", "JuniperCottage."), encoding="utf-8")
        fg = ledger.forget(inst, "cabin.address", space="personal")
        assert fg["erasure_proof"]["verified_zero_bytes"] is True

        roots = SessionRoots(croot, xroot, groot, hdb)
        sync_sessions(inst, roots=roots)
        assert search_sessions(inst, "JuniperCottage") == []
        assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes()
        gs = get_session(inst, sid)
        assert gs["found"] is True
        assert [m["content"] for m in gs["item"]["messages"]] == ["Pick up sourdough from the bakery"]


def test_p0_2_v036_renamed_codex_payload_session_id_with_explicit_2_3_keeps_edit_protection(tmp_path: Path):
    """P0-2: Codex session using session_meta.payload.session_id and explicit IDs [2, 3], renamed before forgetting #1, edited, and synced -> stays erased!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p29_2")
    inst = tmp_path / "p29_cx_sid"
    xroot = tmp_path / "x_sid"
    xroot.mkdir(parents=True)
    orig = xroot / "orig.jsonl"
    renamed = xroot / "renamed.jsonl"

    def _write(dest: Path, first_text: str) -> None:
        dest.write_text(
            "\n".join(
                [
                    json.dumps({
                        "type": "session_meta",
                        "timestamp": "2026-09-01T10:00:00Z",
                        "payload": {"session_id": "cx-meta-sid", "cwd": "/tmp/x", "timestamp": "2026-09-01T10:00:00Z"},
                    }),
                    json.dumps({
                        "type": "response_item",
                        "timestamp": "2026-09-01T10:01:00Z",
                        "payload": {
                            "type": "message",
                            "id": "2",
                            "role": "user",
                            "content": [{"type": "input_text", "text": first_text}],
                        },
                    }),
                    json.dumps({
                        "type": "response_item",
                        "timestamp": "2026-09-01T10:02:00Z",
                        "payload": {
                            "type": "message",
                            "id": "3",
                            "role": "user",
                            "content": [{"type": "input_text", "text": "Water the indoor ferns"}],
                        },
                    }),
                ]
            ) + "\n",
            encoding="utf-8",
        )

    _write(orig, "Storage locker code is TimberLock23")
    _run_in_rev(
        rev_src,
        f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p29_cx", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(tmp_path / 'ec')!r}), Path({str(xroot)!r}), Path({str(tmp_path / 'eg')!r}), Path({str(tmp_path / 'eh.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="locker.code", value="TimberLock23", space="personal", confirmed=True, source_kind="session", source_location="codex:cx-meta-sid#1")
""",
    )

    orig.rename(renamed)
    assert ledger.forget(inst, "locker.code", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    _write(renamed, "Storage locker code is TimberLock23.")
    roots = SessionRoots(tmp_path / "ec", xroot, tmp_path / "eg", tmp_path / "eh.db")
    sync_sessions(inst, roots=roots)
    assert search_sessions(inst, "TimberLock23") == []
    assert b"TimberLock23" not in (inst / "sessions.sqlite3").read_bytes()
    assert [m["content"] for m in get_session(inst, "codex:cx-meta-sid")["item"]["messages"]] == [
        "Water the indoor ferns"
    ]


def test_p0_3_offline_v036_claude_archive_and_offline_zero_one_preserve_innocent_turns(tmp_path: Path):
    """P0-3: (a) Restored offline ID-less Claude archive with JSONL alias '1' for #2 must preserve #1 on unrelated import; (b) offline Claude [0, 1] must keep #1 erased and #2 intact when transcript returns."""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p29_3")

    # Part (a): Two ID-less Claude turns, forget #2, import alias '1', restore orig archive + remove transcript, import unrelated session!
    inst_a = tmp_path / "p29_off_a"
    croot_a = tmp_path / "ca"
    p_a = croot_a / "-tmp-c" / "idless.jsonl"
    p_a.parent.mkdir(parents=True, exist_ok=True)
    p_a.write_text(
        "\n".join(
            [
                json.dumps({
                    "type": "user",
                    "sessionId": "cl-off-a",
                    "timestamp": "2026-09-01T10:01:00Z",
                    "cwd": "/tmp/c",
                    "message": {"role": "user", "content": "Plant lavender along the driveway"},
                }),
                json.dumps({
                    "type": "user",
                    "sessionId": "cl-off-a",
                    "timestamp": "2026-09-01T10:02:00Z",
                    "cwd": "/tmp/c",
                    "message": {"role": "user", "content": "Alarm code is Quartz881"},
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

inst = Path({str(inst_a)!r})
store.init_instance(inst, name="p29_oa", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot_a)!r}), Path({str(tmp_path / 'xa')!r}), Path({str(tmp_path / 'ga')!r}), Path({str(tmp_path / 'ha.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="alarm.code", value="Quartz881", space="personal", confirmed=True, source_kind="session", source_location="claude:cl-off-a#2")
""",
    )
    orig_arch = tmp_path / "orig_a_sessions.sqlite3"
    shutil.copy2(inst_a / "sessions.sqlite3", orig_arch)

    assert ledger.forget(inst_a, "alarm.code", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    j_alias = tmp_path / "alias1.jsonl"
    j_alias.write_text(
        json.dumps({
            "harness": "claude",
            "session_id": "cl-off-a",
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [
                {"id": "1", "role": "user", "content": "Alarm code is Quartz881"},
                {"id": "9", "role": "user", "content": "Plant lavender along the driveway"},
            ],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst_a, j_alias)

    # Restore original archive alongside updated ledger AND remove the transcript!
    shutil.copy2(orig_arch, inst_a / "sessions.sqlite3")
    p_a.unlink()

    j_unrel = tmp_path / "unrel.jsonl"
    j_unrel.write_text(
        json.dumps({
            "harness": "import",
            "session_id": "other",
            "started_at": "2026-09-02T10:00:00Z",
            "messages": [{"id": "o1", "role": "user", "content": "Unrelated grocery note"}],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst_a, j_unrel)
    assert search_sessions(inst_a, "Quartz881") == []
    assert b"Quartz881" not in (inst_a / "sessions.sqlite3").read_bytes()
    gs_a = get_session(inst_a, "claude:cl-off-a")
    assert gs_a["found"] is True
    assert [m["content"] for m in gs_a["item"]["messages"]] == ["Plant lavender along the driveway"]

    # Part (b): Offline Claude [0, 1] — remove transcript BEFORE forgetting #1, then bring transcript back and sync!
    inst_b = tmp_path / "p29_off_b"
    croot_b = tmp_path / "cb"
    p_b = croot_b / "-tmp-c" / "zero_off.jsonl"
    p_b.parent.mkdir(parents=True, exist_ok=True)
    raw_b = "\n".join(
        [
            json.dumps({
                "type": "user",
                "sessionId": "cl-off-b",
                "uuid": 0,
                "timestamp": "2026-09-01T10:01:00Z",
                "cwd": "/tmp/c",
                "message": {"role": "user", "content": "Vault cipher is CobaltZero0"},
            }),
            json.dumps({
                "type": "user",
                "sessionId": "cl-off-b",
                "uuid": 1,
                "timestamp": "2026-09-01T10:02:00Z",
                "cwd": "/tmp/c",
                "message": {"role": "user", "content": "Reserve ferry tickets for Saturday"},
            }),
        ]
    ) + "\n"
    p_b.write_text(raw_b, encoding="utf-8")
    _run_in_rev(
        rev_src,
        f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst_b)!r})
store.init_instance(inst, name="p29_ob", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot_b)!r}), Path({str(tmp_path / 'xb')!r}), Path({str(tmp_path / 'gb')!r}), Path({str(tmp_path / 'hb.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="vault.cipher", value="CobaltZero0", space="personal", confirmed=True, source_kind="session", source_location="claude:cl-off-b#1")
""",
    )
    p_b.unlink()
    assert ledger.forget(inst_b, "vault.cipher", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

    # Transcript returns and syncs -> #1 stays erased, #2 survives!
    p_b.write_text(raw_b, encoding="utf-8")
    sync_sessions(inst_b, roots=SessionRoots(croot_b, tmp_path / "xb", tmp_path / "gb", tmp_path / "hb.db"))
    assert search_sessions(inst_b, "CobaltZero0") == []
    assert b"CobaltZero0" not in (inst_b / "sessions.sqlite3").read_bytes()
    assert [m["content"] for m in get_session(inst_b, "claude:cl-off-b")["item"]["messages"]] == [
        "Reserve ferry tickets for Saturday"
    ]


def test_p0_4_prepended_duplicate_alias_preserves_earlier_legacy_seq_references(tmp_path: Path):
    """P0-4: Promote #2 and #3 from [k:Rosalind Gardens, r:caretaker Rosalind, a:X], forget #3, ingest [b:X, k, r, a:X.], forget #2 -> deletes r and preserves k across JSONL, Claude, and Codex!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p29_4")

    for mode in ("jsonl", "claude", "codex"):
        inst = tmp_path / f"p29_prep_{mode}"
        croot = tmp_path / f"c_{mode}"
        xroot = tmp_path / f"x_{mode}"
        groot = tmp_path / f"g_{mode}"
        hdb = tmp_path / f"h_{mode}.db"
        roots = SessionRoots(croot, xroot, groot, hdb)
        sid = "codex:ros2" if mode == "codex" else "claude:ros2"

        def _write_native(entries: list[tuple[str, str]]) -> None:
            if mode in ("claude", "jsonl"):
                p = croot / "-tmp-c" / "ros2.jsonl"
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(
                    "\n".join(
                        json.dumps({
                            "type": "user",
                            "sessionId": "ros2",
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
                p = xroot / "ros2.jsonl"
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(
                    "\n".join(
                        [
                            json.dumps({
                                "type": "session_meta",
                                "timestamp": "2026-09-01T10:00:00Z",
                                "payload": {"id": "ros2", "cwd": "/tmp/x", "timestamp": "2026-09-01T10:00:00Z"},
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
            ("k", "We visited Rosalind Gardens on Friday"),
            ("r", "The estate caretaker is Rosalind"),
            ("a", "Our cabin address is JuniperCottage"),
        ])

        _run_in_rev(
            rev_src,
            f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p29_p", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(xroot)!r}), Path({str(groot)!r}), Path({str(hdb)!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="estate.caretaker", value="Rosalind", space="personal", confirmed=True, source_kind="session", source_location="{sid}#2")
ledger.remember(inst, key="cabin.address", value="JuniperCottage", space="personal", confirmed=True, source_kind="session", source_location="{sid}#3")
""",
        )

        assert ledger.forget(inst, "cabin.address", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

        prep_entries = [
            ("b", "Our cabin address is JuniperCottage"),
            ("k", "We visited Rosalind Gardens on Friday"),
            ("r", "The estate caretaker is Rosalind"),
            ("a", "Our cabin address is JuniperCottage."),
        ]
        if mode == "jsonl":
            jp = tmp_path / "ros2_prep.jsonl"
            jp.write_text(
                json.dumps({
                    "harness": "claude",
                    "session_id": "ros2",
                    "started_at": "2026-09-01T10:00:00Z",
                    "messages": [{"id": mid, "role": "user", "content": txt} for mid, txt in prep_entries],
                }) + "\n",
                encoding="utf-8",
            )
            import_sessions_jsonl(inst, jp)
        else:
            _write_native(prep_entries)
            sync_sessions(inst, roots=roots)

        assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes()
        assert [(m["seq"], m["content"]) for m in get_session(inst, sid)["item"]["messages"]] == [
            (1, "We visited Rosalind Gardens on Friday"),
            (2, "The estate caretaker is Rosalind"),
        ]

        fg2 = ledger.forget(inst, "estate.caretaker", space="personal")
        assert fg2["erasure_proof"]["turns_scrubbed"] == 1
        assert fg2["erasure_proof"]["scrubbed_turn_ids"] == [f"{sid}#2"]
        assert b"The estate caretaker is Rosalind" not in (inst / "sessions.sqlite3").read_bytes()
        assert [m["content"] for m in get_session(inst, sid)["item"]["messages"]] == [
            "We visited Rosalind Gardens on Friday"
        ]


def test_p0_5_v036_duplicate_explicit_ids_before_first_v1_sync_preserve_second_turn(tmp_path: Path):
    """P0-5: Upgrade [dup:X, dup:Y] from v0.3.6; promote and forget #1 BEFORE first v1 sync -> only #1 is erased, #2 survives!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p29_5")
    inst = tmp_path / "p29_dup_exp"
    croot = tmp_path / "c_dup"
    p = croot / "-tmp-c" / "dup_exp.jsonl"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(
        "\n".join(
            [
                json.dumps({
                    "type": "user",
                    "sessionId": "cl-dup-exp",
                    "uuid": "dup",
                    "timestamp": "2026-09-01T10:01:00Z",
                    "cwd": "/tmp/c",
                    "message": {"role": "user", "content": "Private code is SilverPine7"},
                }),
                json.dumps({
                    "type": "user",
                    "sessionId": "cl-dup-exp",
                    "uuid": "dup",
                    "timestamp": "2026-09-01T10:02:00Z",
                    "cwd": "/tmp/c",
                    "message": {"role": "user", "content": "Buy espresso beans tomorrow"},
                }),
            ]
        ) + "\n",
        encoding="utf-8",
    )
    _run_in_rev(
        rev_src,
        f"""
from pathlib import Path
from brill_brain import store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p29_de", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(tmp_path / 'xde')!r}), Path({str(tmp_path / 'gde')!r}), Path({str(tmp_path / 'hde.db')!r}))
sync_sessions(inst, roots=roots)
""",
    )

    # Promote and forget #1 BEFORE first v1 sync!
    ledger.remember(
        inst,
        key="private.code",
        value="SilverPine7",
        space="personal",
        confirmed=True,
        source_kind="session",
        source_location="claude:cl-dup-exp#1",
    )
    fg = ledger.forget(inst, "private.code", space="personal")
    assert fg["erasure_proof"]["verified_zero_bytes"] is True
    assert fg["erasure_proof"]["turns_scrubbed"] == 1
    assert b"SilverPine7" not in (inst / "sessions.sqlite3").read_bytes()
    assert [m["content"] for m in get_session(inst, "claude:cl-dup-exp")["item"]["messages"]] == [
        "Buy espresso beans tomorrow"
    ]

    # Follow-up v1 sync keeps #1 erased and #2 intact!
    sync_sessions(inst, roots=SessionRoots(croot, tmp_path / "xde", tmp_path / "gde", tmp_path / "hde.db"))
    assert b"SilverPine7" not in (inst / "sessions.sqlite3").read_bytes()
    assert [m["content"] for m in get_session(inst, "claude:cl-dup-exp")["item"]["messages"]] == [
        "Buy espresso beans tomorrow"
    ]


def test_p1_6_mixed_missing_and_zero_identical_turns_preserve_exact_timestamp_identity(tmp_path: Path):
    """P1-6: Upgrade identical timestamp-distinct turns [missing, 0]; forget #2 and sync unchanged -> #1 (first timestamp) survives!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p29_6")
    inst = tmp_path / "p29_mix_0"
    croot = tmp_path / "c_mix"
    p = croot / "-tmp-c" / "mix0.jsonl"
    p.parent.mkdir(parents=True, exist_ok=True)
    same_text = "Confirm courier drop at Bayside99"
    p.write_text(
        "\n".join(
            [
                json.dumps({
                    "type": "user",
                    "sessionId": "cl-mix0",
                    "timestamp": "2026-09-01T10:01:00Z",
                    "cwd": "/tmp/c",
                    "message": {"role": "user", "content": same_text},
                }),
                json.dumps({
                    "type": "user",
                    "sessionId": "cl-mix0",
                    "uuid": 0,
                    "timestamp": "2026-09-01T10:05:00Z",
                    "cwd": "/tmp/c",
                    "message": {"role": "user", "content": same_text},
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
store.init_instance(inst, name="p29_m0", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(tmp_path / 'xm0')!r}), Path({str(tmp_path / 'gm0')!r}), Path({str(tmp_path / 'hm0.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="drop.second", value="Bayside99", space="personal", confirmed=True, source_kind="session", source_location="claude:cl-mix0#2")
""",
    )
    before = get_session(inst, "claude:cl-mix0")["item"]["messages"]
    first_ts, second_ts = before[0]["timestamp"], before[1]["timestamp"]
    assert first_ts < second_ts

    assert ledger.forget(inst, "drop.second", space="personal")["erasure_proof"]["turns_scrubbed"] == 1
    sync_sessions(inst, roots=SessionRoots(croot, tmp_path / "xm0", tmp_path / "gm0", tmp_path / "hm0.db"))
    after = get_session(inst, "claude:cl-mix0")["item"]["messages"]
    assert len(after) == 1
    assert after[0]["timestamp"] == first_ts


def test_p1_7_idless_timestamp_distinct_twins_preserve_identity_after_external_removal_fresh_and_upgraded(tmp_path: Path):
    """P1-7: On fresh v1 and upgraded v0.3.6 vaults, forget #2 of two identical timestamp-distinct ID-less turns, remove #1 externally, sync -> #2 stays erased; reversing (forget #1, remove #1, sync) preserves #2!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p29_7")

    ts1 = "2026-09-01T10:01:00Z"
    ts2 = "2026-09-01T10:05:00Z"
    same_text = "Confirm ferry berth at Docklands77"

    for kind in ("fresh_v1", "upgraded_v036"):
        for forget_which in ("forget_2", "forget_1"):
            case = f"{kind}_{forget_which}"
            inst = tmp_path / f"p29_tw_{case}"
            croot = tmp_path / f"c_{case}"
            p = croot / "-tmp-c" / "twins.jsonl"
            p.parent.mkdir(parents=True, exist_ok=True)
            roots = SessionRoots(croot, tmp_path / f"x_{case}", tmp_path / f"g_{case}", tmp_path / f"h_{case}.db")

            def _write_rows(ts_list: list[str]) -> None:
                p.write_text(
                    "\n".join(
                        json.dumps({
                            "type": "user",
                            "sessionId": "cl-twins",
                            "timestamp": t_s,
                            "cwd": "/tmp/c",
                            "message": {"role": "user", "content": same_text},
                        })
                        for t_s in ts_list
                    ) + "\n",
                    encoding="utf-8",
                )

            _write_rows([ts1, ts2])
            target_seq = 2 if forget_which == "forget_2" else 1

            if kind == "fresh_v1":
                store.init_instance(inst, name="p29_tw", scope="personal", record_sessions=True)
                sync_sessions(inst, roots=roots)
                ledger.remember(
                    inst,
                    key="ferry.berth",
                    value="Docklands77",
                    space="personal",
                    confirmed=True,
                    source_kind="session",
                    source_location=f"claude:cl-twins#{target_seq}",
                )
            else:
                _run_in_rev(
                    rev_src,
                    f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p29_tw", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(tmp_path / f'x_{case}')!r}), Path({str(tmp_path / f'g_{case}')!r}), Path({str(tmp_path / f'h_{case}.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="ferry.berth", value="Docklands77", space="personal", confirmed=True, source_kind="session", source_location="claude:cl-twins#{target_seq}")
""",
                )

            before = get_session(inst, "claude:cl-twins")["item"]["messages"]
            second_ts = before[1]["timestamp"]
            assert ledger.forget(inst, "ferry.berth", space="personal")["erasure_proof"]["turns_scrubbed"] == 1

            # Remove #1 externally (leaving ONLY #2 in file!) and sync!
            _write_rows([ts2])
            sync_sessions(inst, roots=roots)

            if forget_which == "forget_2":
                # #2 was forgotten and #1 was removed externally -> ZERO messages survive!
                assert search_sessions(inst, "Docklands77") == []
                assert b"Docklands77" not in (inst / "sessions.sqlite3").read_bytes()
                assert get_session(inst, "claude:cl-twins")["found"] is False
            else:
                # #1 was forgotten and removed externally -> innocent #2 MUST survive with second_ts!
                gs = get_session(inst, "claude:cl-twins")
                assert gs["found"] is True
                msgs = gs["item"]["messages"]
                assert len(msgs) == 1
                assert msgs[0]["timestamp"] == second_ts
