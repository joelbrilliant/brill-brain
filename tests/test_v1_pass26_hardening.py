from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path

from brill_brain import ledger, search, store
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


class _StubDenseHook:
    def __init__(self) -> None:
        self.seen_docs: list[str] = []

    def has_embedder(self) -> bool:
        return True

    def has_verifier(self) -> bool:
        return False

    def rank_candidates_scored(
        self,
        vault_key: str,
        write_seq: int,
        query: str,
        items: list[tuple[str, str]],
        top_k: int,
        cache_tag: str | None = None,
    ) -> list[tuple[str, float]]:
        self.seen_docs.extend(doc for _, doc in items)
        return [(cid, 0.92) for cid, _ in items[:top_k]]


def test_p0_1_v036_codex_partial_jsonl_import_then_full_import_keeps_erased_turn_gone_and_survivor_intact(tmp_path: Path):
    """P0-1: On v0.3.6 ID-less Codex fixture, upgrade & forget JuniperCottage, import ONLY JSONL id='2' (rosemary), then import complete JSONL [1: JuniperCottage, 2: rosemary] -> rosemary survives both imports and JuniperCottage never returns!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p26_1")
    inst = tmp_path / "p26_codex_partial"
    codex_root = tmp_path / "codex"
    codex_root.mkdir(parents=True)
    sid_uuid = "11111111-2222-3333-4444-555555555555"
    (codex_root / "rollout.jsonl").write_text(
        json.dumps({
            "type": "session_meta",
            "timestamp": "2026-09-01T10:00:00Z",
            "payload": {"id": sid_uuid, "cwd": "/tmp/x", "timestamp": "2026-09-01T10:00:00Z"},
        }) + "\n"
        + json.dumps({
            "type": "response_item",
            "timestamp": "2026-09-01T10:01:00Z",
            "payload": {
                "type": "message",
                "role": "user",
                "content": [{"type": "input_text", "text": "Our cabin address is JuniperCottage"}],
            },
        }) + "\n"
        + json.dumps({
            "type": "response_item",
            "timestamp": "2026-09-01T10:02:00Z",
            "payload": {
                "type": "message",
                "role": "user",
                "content": [{"type": "input_text", "text": "Pick up fresh rosemary at the market"}],
            },
        }) + "\n",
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
store.init_instance(inst, name="p26_cj", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(tmp_path / 'ec')!r}), Path({str(codex_root)!r}), Path({str(tmp_path / 'eg')!r}), Path({str(tmp_path / 'eh.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(
    inst,
    key="cabin.address",
    value="JuniperCottage",
    space="personal",
    confirmed=True,
    source_kind="session",
    source_location="codex:{sid_uuid}#1",
)
""",
    )

    # Step 1: Upgrade and forget BEFORE syncing
    fg = ledger.forget(inst, "cabin.address", space="personal")
    assert fg["erasure_proof"]["verified_zero_bytes"] is True

    # Step 2: Import ONLY JSONL id='2' (surviving rosemary message) — MUST NOT be deleted or pollute tombstone hashes!
    j_partial = tmp_path / "partial.jsonl"
    j_partial.write_text(
        json.dumps({
            "harness": "codex",
            "session_id": sid_uuid,
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [
                {"id": "2", "role": "user", "content": "Pick up fresh rosemary at the market"},
            ],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, j_partial)
    gs_p = get_session(inst, f"codex:{sid_uuid}")
    assert gs_p["found"] is True
    assert [m["content"] for m in gs_p["item"]["messages"]] == ["Pick up fresh rosemary at the market"]
    assert len(search_sessions(inst, "rosemary")) == 1

    # Step 3: Import complete JSONL [1: JuniperCottage, 2: rosemary] — MUST suppress JuniperCottage and keep rosemary!
    j_full = tmp_path / "full.jsonl"
    j_full.write_text(
        json.dumps({
            "harness": "codex",
            "session_id": sid_uuid,
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [
                {"id": "1", "role": "user", "content": "Our cabin address is JuniperCottage"},
                {"id": "2", "role": "user", "content": "Pick up fresh rosemary at the market"},
            ],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, j_full)

    assert search_sessions(inst, "JuniperCottage") == []
    assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes()
    dense = _StubDenseHook()
    search_sessions(inst, "cabin address", semantic_hook=dense)
    assert all("JuniperCottage" not in d for d in dense.seen_docs)
    rec = search.recall(inst, "What is our cabin address?", mode="explicit_recall", scope="personal")
    assert "JuniperCottage" not in json.dumps(rec)
    gs_f = get_session(inst, f"codex:{sid_uuid}")
    assert gs_f["found"] is True
    assert [m["content"] for m in gs_f["item"]["messages"]] == ["Pick up fresh rosemary at the market"]
    assert len(search_sessions(inst, "rosemary")) == 1

    # Bonus Step 4: Even after learning alias '1', editing '1' keeps JuniperCottage erased and rosemary intact!
    j_edit = tmp_path / "edit.jsonl"
    j_edit.write_text(
        json.dumps({
            "harness": "codex",
            "session_id": sid_uuid,
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [
                {"id": "1", "role": "user", "content": "Our cabin address is JuniperCottage."},
                {"id": "2", "role": "user", "content": "Pick up fresh rosemary at the market"},
            ],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, j_edit)
    assert search_sessions(inst, "JuniperCottage") == []
    assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes()
    assert [m["content"] for m in get_session(inst, f"codex:{sid_uuid}")["item"]["messages"]] == [
        "Pick up fresh rosemary at the market"
    ]


def test_p0_2_mixed_erased_turns_preserve_surviving_seqs_after_backup_restore_across_claude_codex_and_jsonl(tmp_path: Path):
    """P0-2: Promote facts from #1, #2, #3 (#3=Gwendoline, #4=Gwendoline Manor). Forget #1 & #2, remove only #1 (or only #2) externally, sync, backup & restore, sync/import -> survivors stay [3,4] so forgetting #3 deletes Gwendoline and preserves Manor!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p26_2")

    turns_full = [
        ("u1", "Wi-Fi passphrase is WillowBrook91"),
        ("u2", "Gate entry pin is Alder4412"),
        ("u3", "My emergency contact is Gwendoline"),
        ("u4", "We booked dinner at Gwendoline Manor"),
    ]

    for mode in ("claude", "codex", "jsonl"):
        for variant, kept_indices in (
            ("remove_t1_keep_t2", [1, 2, 3]),
            ("keep_t1_remove_t2", [0, 2, 3]),
        ):
            case = f"{mode}_{variant}"
            inst = tmp_path / f"p26_bk_{case}"
            croot = tmp_path / f"c_{case}"
            xroot = tmp_path / f"x_{case}"
            turns_partial = [turns_full[i] for i in kept_indices]

            def _write_src(turns: list[tuple[str, str]]) -> None:
                if mode in ("claude", "jsonl"):
                    p = croot / "-tmp-c0" / "gwen4.jsonl"
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text(
                        "\n".join(
                            json.dumps({
                                "type": "user",
                                "sessionId": "sess-gwen4",
                                "uuid": uid,
                                "timestamp": f"2026-09-01T10:0{i}:00Z",
                                "cwd": "/tmp/c0",
                                "message": {"role": "user", "content": txt},
                            })
                            for i, (uid, txt) in enumerate(turns, start=1)
                        ) + "\n",
                        encoding="utf-8",
                    )
                else:
                    p = xroot / "gwen4.jsonl"
                    p.parent.mkdir(parents=True, exist_ok=True)
                    lines = [
                        json.dumps({
                            "type": "session_meta",
                            "timestamp": "2026-09-01T10:00:00Z",
                            "payload": {"id": "sess-gwen4", "cwd": "/tmp/x0", "timestamp": "2026-09-01T10:00:00Z"},
                        })
                    ]
                    for i, (uid, txt) in enumerate(turns, start=1):
                        lines.append(
                            json.dumps({
                                "type": "response_item",
                                "timestamp": f"2026-09-01T10:0{i}:00Z",
                                "payload": {
                                    "type": "message",
                                    "id": uid,
                                    "role": "user",
                                    "content": [{"type": "input_text", "text": txt}],
                                },
                            })
                        )
                    p.write_text("\n".join(lines) + "\n", encoding="utf-8")

            _write_src(turns_full)
            sid = "codex:sess-gwen4" if mode == "codex" else "claude:sess-gwen4"

            _run_in_rev(
                rev_src,
                f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p26_bk", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(xroot)!r}), Path({str(tmp_path / f'eg_{case}')!r}), Path({str(tmp_path / f'eh_{case}.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="wifi.pass", value="WillowBrook91", space="personal", confirmed=True, source_kind="session", source_location="{sid}#1")
ledger.remember(inst, key="gate.pin", value="Alder4412", space="personal", confirmed=True, source_kind="session", source_location="{sid}#2")
ledger.remember(inst, key="emergency.contact", value="Gwendoline", space="personal", confirmed=True, source_kind="session", source_location="{sid}#3")
""",
            )

            # Upgrade, forget #1 and #2, remove only one externally, sync
            assert ledger.forget(inst, "wifi.pass", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
            assert ledger.forget(inst, "gate.pin", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
            _write_src(turns_partial)
            roots = SessionRoots(croot, xroot, tmp_path / f"eg_{case}", tmp_path / f"eh_{case}.db")
            sync_sessions(inst, roots=roots)
            assert [m["seq"] for m in get_session(inst, sid)["item"]["messages"]] == [3, 4]

            # Backup, restore without sessions.sqlite3, sync/import again
            bk_dir = tmp_path / f"bk_{case}"
            store.backup_instance(inst, bk_dir)
            tars = list(bk_dir.rglob("*.tar.gz"))
            assert len(tars) == 1
            rest_parent = tmp_path / f"rest_{case}"
            rest_parent.mkdir()
            with tarfile.open(tars[0], "r:gz") as tf:
                tf.extractall(rest_parent)
            restored = list(rest_parent.rglob("brain.sqlite3"))[0].parent

            if mode == "jsonl":
                j_part = tmp_path / f"part_{case}.jsonl"
                j_part.write_text(
                    json.dumps({
                        "harness": "claude",
                        "session_id": "sess-gwen4",
                        "started_at": "2026-09-01T10:00:00Z",
                        "messages": [
                            {"id": uid, "role": "user", "content": txt}
                            for uid, txt in turns_partial
                        ],
                    }) + "\n",
                    encoding="utf-8",
                )
                import_sessions_jsonl(restored, j_part)
            else:
                sync_sessions(restored, roots=roots)

            gs_rest = get_session(restored, sid)
            assert gs_rest["found"] is True
            assert [(m["seq"], m["content"]) for m in gs_rest["item"]["messages"]] == [
                (3, "My emergency contact is Gwendoline"),
                (4, "We booked dinner at Gwendoline Manor"),
            ]

            # Forget fact #3 -> MUST delete Gwendoline (#3) and preserve Gwendoline Manor (#4)!
            fg3 = ledger.forget(restored, "emergency.contact", space="personal")
            assert fg3["erasure_proof"]["turns_scrubbed"] == 1
            assert fg3["erasure_proof"]["scrubbed_turn_ids"] == [f"{sid}#3"]
            assert [m["content"] for m in get_session(restored, sid)["item"]["messages"]] == [
                "We booked dinner at Gwendoline Manor"
            ]
            assert b"My emergency contact is Gwendoline" not in (restored / "sessions.sqlite3").read_bytes()
            assert len(search_sessions(restored, "Gwendoline Manor")) == 1


def test_p0_3_fresh_v1_learning_alias_preserves_original_key_edit_protection(tmp_path: Path):
    """P0-3: On fresh v1.0 vault, import id='a' JuniperCottage, promote & forget, reimport identical under 'b' (learns alias), then reimport 'a' with full stop appended -> stays erased everywhere!"""
    inst = tmp_path / "p26_alias_edit"
    store.init_instance(inst, name="p26_ae", scope="personal", record_sessions=True)

    j1 = tmp_path / "s1.jsonl"
    j1.write_text(
        json.dumps({
            "harness": "import",
            "session_id": "cabin",
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [
                {"id": "a", "role": "user", "content": "Our cabin address is JuniperCottage"},
                {"id": "k", "role": "user", "content": "Pack extra blankets for the trip"},
            ],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, j1)
    ledger.remember(
        inst,
        key="cabin.address",
        value="JuniperCottage",
        space="personal",
        confirmed=True,
        source_kind="session",
        source_location="import:cabin#1",
    )
    fg = ledger.forget(inst, "cabin.address", space="personal")
    assert fg["erasure_proof"]["verified_zero_bytes"] is True

    # Step 2: Reimport identical text under ID 'b' -> suppressed and learns alias h16('b')
    j2 = tmp_path / "s2.jsonl"
    j2.write_text(
        json.dumps({
            "harness": "import",
            "session_id": "cabin",
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [
                {"id": "b", "role": "user", "content": "Our cabin address is JuniperCottage"},
                {"id": "k", "role": "user", "content": "Pack extra blankets for the trip"},
            ],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, j2)
    assert search_sessions(inst, "JuniperCottage") == []
    assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes()

    # Step 3: Reimport original ID 'a' with a full stop appended -> MUST remain suppressed everywhere!
    j3 = tmp_path / "s3.jsonl"
    j3.write_text(
        json.dumps({
            "harness": "import",
            "session_id": "cabin",
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [
                {"id": "a", "role": "user", "content": "Our cabin address is JuniperCottage."},
                {"id": "k", "role": "user", "content": "Pack extra blankets for the trip"},
            ],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, j3)
    assert search_sessions(inst, "JuniperCottage") == []
    assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes()
    dense = _StubDenseHook()
    search_sessions(inst, "cabin address", semantic_hook=dense)
    assert all("JuniperCottage" not in d for d in dense.seen_docs)
    gs = get_session(inst, "import:cabin")
    assert gs["found"] is True
    assert [m["content"] for m in gs["item"]["messages"]] == ["Pack extra blankets for the trip"]
