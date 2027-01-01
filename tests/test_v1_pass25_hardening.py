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


def test_p0_1_v036_codex_line_number_key_collision_on_jsonl_import_keeps_forgotten_turn_erased(tmp_path: Path):
    """P0-1: On v0.3.6, Codex session with string UUID & ID-less messages stores turn #1 as msg_key='2'; forgetting it then importing JSONL with id='1','2' must drop JuniperCottage and preserve turn #2!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p25_1")
    inst = tmp_path / "p25_codex_jsonl"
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
store.init_instance(inst, name="p25_cj", scope="personal", record_sessions=True)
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

    # Upgrade and forget BEFORE syncing
    fg = ledger.forget(inst, "cabin.address", space="personal")
    assert fg["erasure_proof"]["verified_zero_bytes"] is True

    # Import the same conversation via JSONL with explicit message IDs 1 and 2 (colliding with legacy line-number key '2'!)
    jpath = tmp_path / "reimport.jsonl"
    jpath.write_text(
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
    import_sessions_jsonl(inst, jpath)

    # JuniperCottage MUST be gone everywhere and rosemary MUST survive!
    assert search_sessions(inst, "JuniperCottage") == []
    assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes()
    dense = _StubDenseHook()
    search_sessions(inst, "cabin address", semantic_hook=dense)
    assert all("JuniperCottage" not in d for d in dense.seen_docs)
    rec = search.recall(inst, "What is our cabin address?", mode="explicit_recall", scope="personal")
    assert "JuniperCottage" not in json.dumps(rec)
    gs = get_session(inst, f"codex:{sid_uuid}")
    assert gs["found"] is True
    assert [m["content"] for m in gs["item"]["messages"]] == ["Pick up fresh rosemary at the market"]

    # Second re-import with an appended turn MUST keep rosemary intact and JuniperCottage suppressed!
    jpath2 = tmp_path / "reimport2.jsonl"
    jpath2.write_text(
        json.dumps({
            "harness": "codex",
            "session_id": sid_uuid,
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [
                {"id": "1", "role": "user", "content": "Our cabin address is JuniperCottage"},
                {"id": "2", "role": "user", "content": "Pick up fresh rosemary at the market"},
                {"id": "3", "role": "user", "content": "Bake focaccia on Sunday"},
            ],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, jpath2)
    assert search_sessions(inst, "JuniperCottage") == []
    assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes()
    gs2 = get_session(inst, f"codex:{sid_uuid}")
    assert [m["content"] for m in gs2["item"]["messages"]] == [
        "Pick up fresh rosemary at the market",
        "Bake focaccia on Sunday",
    ]


def test_p0_2_backup_restore_preserves_stable_seqs_after_removed_turn_across_claude_codex_and_jsonl(tmp_path: Path):
    """P0-2: Forget Turn 1, remove Turn 1 from transcript, sync, backup_instance(), restore, sync/import again -> survivors stay #2 & #3 so forgetting Fact 2 deletes Gwendoline and preserves Gwendoline Manor!"""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p25_2")

    for mode in ("claude", "codex", "jsonl"):
        inst = tmp_path / f"p25_bk_{mode}"
        croot = tmp_path / f"c_{mode}"
        xroot = tmp_path / f"x_{mode}"
        turns_full = [
            ("u1", "Wi-Fi passphrase is WillowBrook91"),
            ("u2", "My emergency contact is Gwendoline"),
            ("u3", "We booked dinner at Gwendoline Manor"),
        ]
        turns_trimmed = turns_full[1:]

        def _write_src(turns: list[tuple[str, str]]) -> None:
            if mode in ("claude", "jsonl"):
                p = croot / "-tmp-c0" / "gwen.jsonl"
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(
                    "\n".join(
                        json.dumps({
                            "type": "user",
                            "sessionId": "sess-gwen",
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
                p = xroot / "gwen.jsonl"
                p.parent.mkdir(parents=True, exist_ok=True)
                lines = [
                    json.dumps({
                        "type": "session_meta",
                        "timestamp": "2026-09-01T10:00:00Z",
                        "payload": {"id": "sess-gwen", "cwd": "/tmp/x0", "timestamp": "2026-09-01T10:00:00Z"},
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
        sid = "codex:sess-gwen" if mode == "codex" else "claude:sess-gwen"

        _run_in_rev(
            rev_src,
            f"""
from pathlib import Path
from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p25_bk", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(xroot)!r}), Path({str(tmp_path / f'eg_{mode}')!r}), Path({str(tmp_path / f'eh_{mode}.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="wifi.pass", value="WillowBrook91", space="personal", confirmed=True, source_kind="session", source_location="{sid}#1")
ledger.remember(inst, key="emergency.contact", value="Gwendoline", space="personal", confirmed=True, source_kind="session", source_location="{sid}#2")
""",
        )

        # Step 2: Upgrade, forget Turn 1, remove Turn 1 from external transcript, and sync!
        fg1 = ledger.forget(inst, "wifi.pass", space="personal")
        assert fg1["erasure_proof"]["verified_zero_bytes"] is True
        _write_src(turns_trimmed)
        roots = SessionRoots(croot, xroot, tmp_path / f"eg_{mode}", tmp_path / f"eh_{mode}.db")
        sync_sessions(inst, roots=roots)
        assert [m["seq"] for m in get_session(inst, sid)["item"]["messages"]] == [2, 3]

        # Step 3: Run backup_instance(), restore into a clean directory (no sessions.sqlite3!), and sync/import again!
        bk_dir = tmp_path / f"bk_{mode}"
        store.backup_instance(inst, bk_dir)
        tars = list(bk_dir.rglob("*.tar.gz"))
        assert len(tars) == 1
        rest_parent = tmp_path / f"rest_{mode}"
        rest_parent.mkdir()
        with tarfile.open(tars[0], "r:gz") as tf:
            tf.extractall(rest_parent)
        restored = list(rest_parent.rglob("brain.sqlite3"))[0].parent

        if mode == "jsonl":
            j_trim = tmp_path / f"trim_{mode}.jsonl"
            j_trim.write_text(
                json.dumps({
                    "harness": "claude",
                    "session_id": "sess-gwen",
                    "started_at": "2026-09-01T10:00:00Z",
                    "messages": [
                        {"id": uid, "role": "user", "content": txt}
                        for uid, txt in turns_trimmed
                    ],
                }) + "\n",
                encoding="utf-8",
            )
            import_sessions_jsonl(restored, j_trim)
        else:
            sync_sessions(restored, roots=roots)

        gs_rest = get_session(restored, sid)
        assert gs_rest["found"] is True
        assert [(m["seq"], m["content"]) for m in gs_rest["item"]["messages"]] == [
            (2, "My emergency contact is Gwendoline"),
            (3, "We booked dinner at Gwendoline Manor"),
        ]

        # Step 4: Forget emergency.contact -> MUST delete Gwendoline (#2) and keep Gwendoline Manor (#3)!
        fg2 = ledger.forget(restored, "emergency.contact", space="personal")
        assert fg2["erasure_proof"]["turns_scrubbed"] == 1
        assert fg2["erasure_proof"]["scrubbed_turn_ids"] == [f"{sid}#2"]
        gs_after = get_session(restored, sid)
        assert gs_after["found"] is True
        assert [m["content"] for m in gs_after["item"]["messages"]] == ["We booked dinner at Gwendoline Manor"]
        assert b"My emergency contact is Gwendoline" not in (restored / "sessions.sqlite3").read_bytes()
        assert len(search_sessions(restored, "Gwendoline Manor")) == 1

        # Subsequent sync/import MUST keep emergency contact gone and Gwendoline Manor intact!
        if mode == "jsonl":
            import_sessions_jsonl(restored, j_trim)
        else:
            sync_sessions(restored, roots=roots)
        assert [m["content"] for m in get_session(restored, sid)["item"]["messages"]] == [
            "We booked dinner at Gwendoline Manor"
        ]
