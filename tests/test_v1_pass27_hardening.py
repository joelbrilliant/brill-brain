from __future__ import annotations

import io
import json
import os
import sqlite3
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


def _init_hermes_db(db_path: Path, rows: list[tuple[int, str, str, float]]) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(db_path))
    try:
        con.executescript(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY,
                source TEXT,
                title TEXT,
                cwd TEXT,
                started_at REAL,
                ended_at REAL
            );
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY,
                session_id TEXT NOT NULL,
                role TEXT NOT NULL,
                content TEXT NOT NULL,
                timestamp REAL
            );
            DELETE FROM messages;
            DELETE FROM sessions;
            """
        )
        con.execute(
            "INSERT INTO sessions (id, source, title, cwd, started_at, ended_at) VALUES (?, ?, ?, ?, ?, ?)",
            ("h-num", "cli", "Hermes Numeric", "/tmp/h", 1756720800.0, 1756720900.0),
        )
        for mid, role, content, ts in rows:
            con.execute(
                "INSERT INTO messages (id, session_id, role, content, timestamp) VALUES (?, ?, ?, ?, ?)",
                (mid, "h-num", role, content, ts),
            )
        con.commit()
    finally:
        con.close()


def test_p0_1_v036_explicit_numeric_ids_preserve_edit_protection_on_upgrade_hermes_claude_and_codex(tmp_path: Path):
    """P0-1: On v0.3.6, Hermes messages 401/402 (and Claude/Codex explicit numeric IDs 401/402) must retain in-place edit suppression after upgrade."""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p27_1")

    for harness in ("hermes", "claude", "codex"):
        inst = tmp_path / f"p27_num_{harness}"
        croot = tmp_path / f"c_{harness}"
        xroot = tmp_path / f"x_{harness}"
        groot = tmp_path / f"g_{harness}"
        hdb = tmp_path / f"h_{harness}.db"

        def _write_src(first_text: str) -> None:
            if harness == "hermes":
                _init_hermes_db(
                    hdb,
                    [
                        (401, "user", first_text, 1756720810.0),
                        (402, "user", "Pick up fresh basil on the way home", 1756720820.0),
                    ],
                )
            elif harness == "claude":
                p = croot / "-tmp-c" / "num.jsonl"
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(
                    "\n".join(
                        [
                            json.dumps({
                                "type": "user",
                                "sessionId": "cl-num",
                                "uuid": "401",
                                "timestamp": "2026-09-01T10:01:00Z",
                                "cwd": "/tmp/c",
                                "message": {"role": "user", "content": first_text},
                            }),
                            json.dumps({
                                "type": "user",
                                "sessionId": "cl-num",
                                "uuid": "402",
                                "timestamp": "2026-09-01T10:02:00Z",
                                "cwd": "/tmp/c",
                                "message": {"role": "user", "content": "Pick up fresh basil on the way home"},
                            }),
                        ]
                    ) + "\n",
                    encoding="utf-8",
                )
            else:
                p = xroot / "num.jsonl"
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(
                    "\n".join(
                        [
                            json.dumps({
                                "type": "session_meta",
                                "timestamp": "2026-09-01T10:00:00Z",
                                "payload": {"id": "cx-num", "cwd": "/tmp/x", "timestamp": "2026-09-01T10:00:00Z"},
                            }),
                            json.dumps({
                                "type": "response_item",
                                "timestamp": "2026-09-01T10:01:00Z",
                                "payload": {
                                    "type": "message",
                                    "id": "401",
                                    "role": "user",
                                    "content": [{"type": "input_text", "text": first_text}],
                                },
                            }),
                            json.dumps({
                                "type": "response_item",
                                "timestamp": "2026-09-01T10:02:00Z",
                                "payload": {
                                    "type": "message",
                                    "id": "402",
                                    "role": "user",
                                    "content": [{"type": "input_text", "text": "Pick up fresh basil on the way home"}],
                                },
                            }),
                        ]
                    ) + "\n",
                    encoding="utf-8",
                )

        _write_src("Locker combination is Birchwood401")
        sid = {"hermes": "hermes:h-num", "claude": "claude:cl-num", "codex": "codex:cx-num"}[harness]

        _run_in_rev(
            rev_src,
            f"""
from pathlib import Path
from brill_brain import store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import sync_sessions

inst = Path({str(inst)!r})
store.init_instance(inst, name="p27_n", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(croot)!r}), Path({str(xroot)!r}), Path({str(groot)!r}), Path({str(hdb)!r}))
sync_sessions(inst, roots=roots)
""",
        )

        # Promote and forget #1 AFTER upgrade (before running v1 sync!)
        ledger.remember(
            inst,
            key="locker.combo",
            value="Birchwood401",
            space="personal",
            confirmed=True,
            source_kind="session",
            source_location=f"{sid}#1",
        )
        fg = ledger.forget(inst, "locker.combo", space="personal")
        assert fg["erasure_proof"]["verified_zero_bytes"] is True

        # Append a full stop to message 401 and sync -> MUST remain suppressed everywhere!
        _write_src("Locker combination is Birchwood401.")
        roots = SessionRoots(croot, xroot, groot, hdb)
        sync_sessions(inst, roots=roots)

        assert search_sessions(inst, "Birchwood401") == []
        assert b"Birchwood401" not in (inst / "sessions.sqlite3").read_bytes()
        gs = get_session(inst, sid)
        assert gs["found"] is True
        assert [m["content"] for m in gs["item"]["messages"]] == ["Pick up fresh basil on the way home"]


def test_p0_2_v036_idless_codex_then_jsonl_forgetting_turn1_and_turn2_never_merges_tombstones(tmp_path: Path):
    """P0-2: Promote 4 ID-less v0.3.6 Codex turns -> upgrade -> forget #1 -> import JSONL 1..4 -> forget #2 -> native sync keeps both #1 & #2 erased AND backup restore + [2,3,4] preserves [3,4] so forgetting #3 deletes Gwendoline and preserves Manor."""
    repo_root = Path(__file__).resolve().parents[1]
    rev_src = _export_git_revision(repo_root, "50e7ef3", tmp_path / "rev_50e7ef3_p27_2")
    inst = tmp_path / "p27_codex_4"
    codex_root = tmp_path / "codex4"
    codex_root.mkdir(parents=True)
    sid_uuid = "22222222-3333-4444-5555-666666666666"
    sid = f"codex:{sid_uuid}"
    turns = [
        "Wi-Fi passphrase is WillowBrook91",
        "Gate entry pin is Alder4412",
        "My emergency contact is Gwendoline",
        "We booked dinner at Gwendoline Manor",
    ]
    (codex_root / "rollout.jsonl").write_text(
        "\n".join(
            [
                json.dumps({
                    "type": "session_meta",
                    "timestamp": "2026-09-01T10:00:00Z",
                    "payload": {"id": sid_uuid, "cwd": "/tmp/x", "timestamp": "2026-09-01T10:00:00Z"},
                }),
                *[
                    json.dumps({
                        "type": "response_item",
                        "timestamp": f"2026-09-01T10:0{i}:00Z",
                        "payload": {
                            "type": "message",
                            "role": "user",
                            "content": [{"type": "input_text", "text": txt}],
                        },
                    })
                    for i, txt in enumerate(turns, start=1)
                ],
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
store.init_instance(inst, name="p27_c4", scope="personal", record_sessions=True)
roots = SessionRoots(Path({str(tmp_path / 'ec')!r}), Path({str(codex_root)!r}), Path({str(tmp_path / 'eg')!r}), Path({str(tmp_path / 'eh.db')!r}))
sync_sessions(inst, roots=roots)
ledger.remember(inst, key="wifi.pass", value="WillowBrook91", space="personal", confirmed=True, source_kind="session", source_location="{sid}#1")
ledger.remember(inst, key="gate.pin", value="Alder4412", space="personal", confirmed=True, source_kind="session", source_location="{sid}#2")
ledger.remember(inst, key="emergency.contact", value="Gwendoline", space="personal", confirmed=True, source_kind="session", source_location="{sid}#3")
ledger.remember(inst, key="dinner.venue", value="Gwendoline Manor", space="personal", confirmed=True, source_kind="session", source_location="{sid}#4")
""",
    )

    # Upgrade, forget #1, import JSONL IDs 1..4, then forget #2
    assert ledger.forget(inst, "wifi.pass", space="personal")["erasure_proof"]["verified_zero_bytes"] is True
    j_all = tmp_path / "all4.jsonl"
    j_all.write_text(
        json.dumps({
            "harness": "codex",
            "session_id": sid_uuid,
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [
                {"id": str(i), "role": "user", "content": txt}
                for i, txt in enumerate(turns, start=1)
            ],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, j_all)
    assert [m["seq"] for m in get_session(inst, sid)["item"]["messages"]] == [2, 3, 4]
    assert ledger.forget(inst, "gate.pin", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

    # Backup before native sync so we can verify BOTH branches!
    bk_dir = tmp_path / "bk_p27_2"
    store.backup_instance(inst, bk_dir)
    tars = list(bk_dir.rglob("*.tar.gz"))
    assert len(tars) == 1

    # Branch A: Native Codex sync MUST keep BOTH #1 and #2 erased!
    roots = SessionRoots(tmp_path / "ec", codex_root, tmp_path / "eg", tmp_path / "eh.db")
    sync_sessions(inst, roots=roots)
    assert search_sessions(inst, "WillowBrook91") == []
    assert search_sessions(inst, "Alder4412") == []
    assert b"WillowBrook91" not in (inst / "sessions.sqlite3").read_bytes()
    assert b"Alder4412" not in (inst / "sessions.sqlite3").read_bytes()
    assert [(m["seq"], m["content"]) for m in get_session(inst, sid)["item"]["messages"]] == [
        (3, "My emergency contact is Gwendoline"),
        (4, "We booked dinner at Gwendoline Manor"),
    ]

    # Branch B: Restore backup (no sessions.sqlite3!), import JSONL [2,3,4], verify survivors stay [3,4], then forget #3!
    rest_parent = tmp_path / "rest_p27_2"
    rest_parent.mkdir()
    with tarfile.open(tars[0], "r:gz") as tf:
        tf.extractall(rest_parent)
    restored = list(rest_parent.rglob("brain.sqlite3"))[0].parent

    j_234 = tmp_path / "j234.jsonl"
    j_234.write_text(
        json.dumps({
            "harness": "codex",
            "session_id": sid_uuid,
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [
                {"id": str(i), "role": "user", "content": turns[i - 1]}
                for i in (2, 3, 4)
            ],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(restored, j_234)
    assert [(m["seq"], m["content"]) for m in get_session(restored, sid)["item"]["messages"]] == [
        (3, "My emergency contact is Gwendoline"),
        (4, "We booked dinner at Gwendoline Manor"),
    ]

    fg3 = ledger.forget(restored, "emergency.contact", space="personal")
    assert fg3["erasure_proof"]["turns_scrubbed"] == 1
    assert fg3["erasure_proof"]["scrubbed_turn_ids"] == [f"{sid}#3"]
    assert b"My emergency contact is Gwendoline" not in (restored / "sessions.sqlite3").read_bytes()
    assert [m["content"] for m in get_session(restored, sid)["item"]["messages"]] == [
        "We booked dinner at Gwendoline Manor"
    ]


def test_p0_3_edited_original_and_known_alias_together_are_both_physically_suppressed_jsonl_claude_codex(tmp_path: Path):
    """P0-3: Fresh vault -> import/sync a:X -> promote & forget -> import/sync b:X -> import/sync [b:X, a:X.] (and [a:X., b:X]) -> zero plaintext copies on disk and clean sessions_query across JSONL, Claude, and Codex."""
    for mode in ("jsonl", "claude", "codex"):
        for order_name, pair_spec in (
            ("alias_then_orig", [("b", "Our cabin address is JuniperCottage"), ("a", "Our cabin address is JuniperCottage.")]),
            ("orig_then_alias", [("a", "Our cabin address is JuniperCottage."), ("b", "Our cabin address is JuniperCottage")]),
        ):
            case = f"{mode}_{order_name}"
            inst = tmp_path / f"p27_ao_{case}"
            store.init_instance(inst, name="p27_ao", scope="personal", record_sessions=True)
            croot = tmp_path / f"c_{case}"
            xroot = tmp_path / f"x_{case}"
            roots = SessionRoots(croot, xroot, tmp_path / f"g_{case}", tmp_path / f"h_{case}.db")
            sid = {"jsonl": "import:cabin", "claude": "claude:cabin", "codex": "codex:cabin"}[mode]

            def _ingest(step: str, entries: list[tuple[str, str]]) -> None:
                all_rows = [*entries, ("k", "Pack extra blankets for the trip")]
                if mode == "jsonl":
                    jp = tmp_path / f"{case}_{step}.jsonl"
                    jp.write_text(
                        json.dumps({
                            "harness": "import",
                            "session_id": "cabin",
                            "started_at": "2026-09-01T10:00:00Z",
                            "messages": [{"id": mid, "role": "user", "content": txt} for mid, txt in all_rows],
                        }) + "\n",
                        encoding="utf-8",
                    )
                    import_sessions_jsonl(inst, jp)
                elif mode == "claude":
                    p = croot / "-tmp-c" / "cabin.jsonl"
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text(
                        "\n".join(
                            json.dumps({
                                "type": "user",
                                "sessionId": "cabin",
                                "uuid": mid,
                                "timestamp": f"2026-09-01T10:0{i}:00Z",
                                "cwd": "/tmp/c",
                                "message": {"role": "user", "content": txt},
                            })
                            for i, (mid, txt) in enumerate(all_rows, start=1)
                        ) + "\n",
                        encoding="utf-8",
                    )
                    sync_sessions(inst, roots=roots)
                else:
                    p = xroot / "cabin.jsonl"
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text(
                        "\n".join(
                            [
                                json.dumps({
                                    "type": "session_meta",
                                    "timestamp": "2026-09-01T10:00:00Z",
                                    "payload": {"id": "cabin", "cwd": "/tmp/x", "timestamp": "2026-09-01T10:00:00Z"},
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
                                    for i, (mid, txt) in enumerate(all_rows, start=1)
                                ],
                            ]
                        ) + "\n",
                        encoding="utf-8",
                    )
                    sync_sessions(inst, roots=roots)

            _ingest("s1", [("a", "Our cabin address is JuniperCottage")])
            ledger.remember(
                inst,
                key="cabin.address",
                value="JuniperCottage",
                space="personal",
                confirmed=True,
                source_kind="session",
                source_location=f"{sid}#1",
            )
            assert ledger.forget(inst, "cabin.address", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

            _ingest("s2", [("b", "Our cabin address is JuniperCottage")])
            assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes()

            _ingest("s3", pair_spec)
            assert b"JuniperCottage" not in (inst / "sessions.sqlite3").read_bytes()
            assert search_sessions(inst, "JuniperCottage") == []
            dense = _StubDenseHook()
            search_sessions(inst, "cabin address", semantic_hook=dense)
            assert all("JuniperCottage" not in d for d in dense.seen_docs)
            gs = get_session(inst, sid)
            assert gs["found"] is True
            assert [m["content"] for m in gs["item"]["messages"]] == ["Pack extra blankets for the trip"]
            sq = search_sessions(inst, "blankets")
            assert len(sq) == 1

    # Also verify brand-new unlearned copy `[c:X, a:X.]` directly after forgetting `a:X` suppresses BOTH!
    inst_u = tmp_path / "p27_unlearned_copy_and_edit"
    store.init_instance(inst_u, name="p27_uce", scope="personal", record_sessions=True)
    j_u1 = tmp_path / "u1.jsonl"
    j_u1.write_text(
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
    import_sessions_jsonl(inst_u, j_u1)
    ledger.remember(
        inst_u,
        key="cabin.address",
        value="JuniperCottage",
        space="personal",
        confirmed=True,
        source_kind="session",
        source_location="import:cabin#1",
    )
    assert ledger.forget(inst_u, "cabin.address", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

    j_u2 = tmp_path / "u2.jsonl"
    j_u2.write_text(
        json.dumps({
            "harness": "import",
            "session_id": "cabin",
            "started_at": "2026-09-01T10:00:00Z",
            "messages": [
                {"id": "c", "role": "user", "content": "Our cabin address is JuniperCottage"},
                {"id": "a", "role": "user", "content": "Our cabin address is JuniperCottage."},
                {"id": "k", "role": "user", "content": "Pack extra blankets for the trip"},
            ],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst_u, j_u2)
    assert b"JuniperCottage" not in (inst_u / "sessions.sqlite3").read_bytes()
    assert search_sessions(inst_u, "JuniperCottage") == []
    assert [m["content"] for m in get_session(inst_u, "import:cabin")["item"]["messages"]] == [
        "Pack extra blankets for the trip"
    ]
