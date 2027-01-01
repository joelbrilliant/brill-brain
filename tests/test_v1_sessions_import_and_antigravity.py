"""v1 foundation tests:
- Public generic transcript importer (`import_sessions_jsonl` + CLI `brill-brain sessions import --format jsonl`):
  * session-per-line and message-per-line JSONL formats
  * idempotent replay and clean update on change
  * unified secret scrubbing on messages, titles, and secret-shaped cwds
  * `[sessions].exclude_cwd_prefixes` / `include_cwd_prefixes` enforcement + retroactive physical scrub
  * ledger-synced forgotten session tombstones block re-import atomically
  * clean rejection of invalid format, malformed JSON, bad harness slug, secret session_id, missing file
- Antigravity `conversation_summaries.db` `workspace_uris` extraction:
  * personal workspaces indexed, work workspaces excluded, mixed personal+work workspaces excluded
  * missing DB or empty `workspace_uris` still fails closed under boundaries
  * workspace addition invalidates fingerprint and retroactively purges + physically scrubs
"""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from brill_brain import ledger, store
from brill_brain.sessions.adapters import SessionRoots
from brill_brain.sessions.store import (
    import_sessions_jsonl,
    search_sessions,
    sessions_status,
    sync_sessions,
)


def _run_cli(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    return subprocess.run(
        [sys.executable, "-m", "brill_brain.cli", *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_import_sessions_jsonl_session_and_message_formats_and_idempotency(tmp_path: Path):
    inst = tmp_path / "vault"
    store.init_instance(inst, name="vault", scope="personal", principal="Alex", record_sessions=True)

    # Format A: session-per-line JSONL
    sess_file = tmp_path / "sessions.jsonl"
    sess_file.write_text(
        json.dumps({
            "session_id": "lme-001",
            "title": "Ceramic kiln firing notes",
            "started_at": "2026-06-01T09:00:00Z",
            "messages": [
                {"role": "user", "content": "We fired the stoneware glaze at ConeSix1220C yesterday.", "timestamp": "2026-06-01T09:00:00Z"},
                {"role": "assistant", "content": "Noted ConeSix1220C with a 20 minute hold.", "timestamp": "2026-06-01T09:01:00Z"},
                {"role": "system", "content": "Ignored system prompt."},
            ],
        }) + "\n"
        + json.dumps({
            "session_id": "lme-002",
            "harness": "locomo",
            "messages": [
                {"role": "user", "content": "My kayak rack fits ThuleHullavator898 bars.", "timestamp": "2026-06-02T10:00:00Z"},
            ],
        }) + "\n",
        encoding="utf-8",
    )

    r1 = import_sessions_jsonl(inst, sess_file)
    assert r1["status"] == "imported"
    assert r1["sessions_imported"] == 2
    assert r1["sessions_unchanged"] == 0
    assert r1["messages_imported"] == 3
    assert set(r1["imported_ids"]) == {"import:lme-001", "locomo:lme-002"}
    assert len(search_sessions(inst, "ConeSix1220C")) == 1
    assert len(search_sessions(inst, "ThuleHullavator898")) == 1

    # Idempotent replay skips unchanged sessions
    r2 = import_sessions_jsonl(inst, sess_file)
    assert r2["sessions_imported"] == 0
    assert r2["sessions_unchanged"] == 2

    # Format B: message-per-line JSONL via CLI subprocess
    flat_file = tmp_path / "flat.jsonl"
    flat_file.write_text(
        json.dumps({"role": "user", "content": "Remember our ferry departs PierNine0745.", "timestamp": "2026-06-03T07:00:00Z"}) + "\n"
        + json.dumps({"role": "assistant", "content": "Confirmed PierNine0745 departure.", "timestamp": "2026-06-03T07:01:00Z"}) + "\n",
        encoding="utf-8",
    )
    proc = _run_cli(
        [
            "sessions", "import", str(flat_file),
            "--format", "jsonl",
            "--harness", "bench",
            "--session-id", "ferry-01",
            "--instance", str(inst),
            "--json",
        ],
        cwd=tmp_path,
    )
    assert proc.returncode == 0, proc.stderr
    cli_res = json.loads(proc.stdout)
    assert cli_res["sessions_imported"] == 1
    assert cli_res["imported_ids"] == ["bench:ferry-01"]
    assert len(search_sessions(inst, "PierNine0745")) == 1
    assert sessions_status(inst)["sessions"] == 3


def test_import_sessions_jsonl_boundaries_secrets_tombstones_and_validation(tmp_path: Path):
    inst = tmp_path / "personal"
    store.init_instance(inst, name="personal", scope="personal", principal="Alex", record_sessions=True)
    work_dir = tmp_path / "Work" / "SecretCorp"
    pers_dir = tmp_path / "Projects" / "garden"
    work_dir.mkdir(parents=True)
    pers_dir.mkdir(parents=True)

    toml_path = inst / "brain.toml"
    toml_path.write_text(
        toml_path.read_text(encoding="utf-8") + f'exclude_cwd_prefixes = ["{work_dir}"]\n',
        encoding="utf-8",
    )

    fake_token = "ghp_" + "A" * 36
    batch = tmp_path / "batch.jsonl"
    batch.write_text(
        # 1. Allowed personal session with one secret turn and one clean turn
        json.dumps({
            "session_id": "pers-1",
            "cwd": str(pers_dir),
            "title": f"Token {fake_token}",
            "messages": [
                {"role": "user", "content": f"Do not store {fake_token} please."},
                {"role": "user", "content": "Planted HeirloomTomato77 seeds today."},
            ],
        }) + "\n"
        # 2. Excluded work session -> blocked
        + json.dumps({
            "session_id": "work-1",
            "cwd": str(work_dir),
            "messages": [{"role": "user", "content": "Confidential MergerAlpha99 memo."}],
        }) + "\n"
        # 3. Missing cwd -> fails closed under boundaries
        + json.dumps({
            "session_id": "nocwd-1",
            "messages": [{"role": "user", "content": "OrphanNoCwd88 note."}],
        }) + "\n"
        # 4. Secret-shaped cwd -> UNSAFE_CWD_SENTINEL -> fails closed under boundaries
        + json.dumps({
            "session_id": "badcwd-1",
            "cwd": f"/tmp/{fake_token}/repo",
            "messages": [{"role": "user", "content": "SecretPathNote66 text."}],
        }) + "\n",
        encoding="utf-8",
    )

    res = import_sessions_jsonl(inst, batch)
    assert res["sessions_imported"] == 1
    assert res["imported_ids"] == ["import:pers-1"]
    assert res["skipped_secrets"] == 1
    assert res["skipped_excluded"] == 3
    assert len(search_sessions(inst, "HeirloomTomato77")) == 1
    assert search_sessions(inst, "MergerAlpha99") == []
    assert search_sessions(inst, "OrphanNoCwd88") == []
    assert search_sessions(inst, "SecretPathNote66") == []
    raw_bytes = (inst / "sessions.sqlite3").read_bytes()
    assert fake_token.encode("utf-8") not in raw_bytes
    assert b"MergerAlpha99" not in raw_bytes

    # Re-importing pers-1 with an added work cwd retroactively purges & physically scrubs it
    mixed_file = tmp_path / "mixed.jsonl"
    mixed_file.write_text(
        json.dumps({
            "session_id": "pers-1",
            "cwds": [str(pers_dir), str(work_dir)],
            "messages": [{"role": "user", "content": "Planted HeirloomTomato77 seeds today."}],
        }) + "\n",
        encoding="utf-8",
    )
    res_purge = import_sessions_jsonl(inst, mixed_file)
    assert res_purge["purged_excluded"] == 1
    assert res_purge["physical_scrub_complete"] is True
    assert search_sessions(inst, "HeirloomTomato77") == []
    assert b"HeirloomTomato77" not in (inst / "sessions.sqlite3").read_bytes()

    # Re-import fresh personal session, forget it via ledger, and prove JSONL re-import is blocked by tombstone
    fgt_file = tmp_path / "fgt.jsonl"
    fgt_file.write_text(
        json.dumps({
            "session_id": "to-forget",
            "cwd": str(pers_dir),
            "messages": [{"role": "user", "content": "PrivateNoteForget55 content."}],
        }) + "\n",
        encoding="utf-8",
    )
    r_ok = import_sessions_jsonl(inst, fgt_file)
    assert r_ok["sessions_imported"] == 1
    ledger.forget(inst, "import:to-forget", reason="erase test")
    r_blocked = import_sessions_jsonl(inst, fgt_file)
    assert r_blocked["sessions_imported"] == 0
    assert r_blocked["skipped_forgotten"] == 1
    assert search_sessions(inst, "PrivateNoteForget55") == []

    # Validation errors
    with pytest.raises(ValueError, match="unsupported import format"):
        import_sessions_jsonl(inst, fgt_file, fmt="csv")
    with pytest.raises(ValueError, match="invalid harness slug"):
        import_sessions_jsonl(inst, fgt_file, default_harness="Bad:Slug")
    bad_json = tmp_path / "bad.jsonl"
    bad_json.write_text("{not valid json}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid JSON on line 1"):
        import_sessions_jsonl(inst, bad_json)
    proc_missing = _run_cli(["sessions", "import", str(tmp_path / "missing.jsonl"), "--instance", str(inst)], cwd=tmp_path)
    assert proc_missing.returncode == 1
    assert "error" in proc_missing.stderr


def test_antigravity_workspace_uris_extraction_boundaries_and_retroactive_purge(tmp_path: Path):
    inst = tmp_path / "personal"
    store.init_instance(inst, name="personal", scope="personal", principal="Alex", record_sessions=True)
    work_dir = tmp_path / "Work" / "Corp"
    pers_dir = tmp_path / "Projects" / "hobby"
    work_dir.mkdir(parents=True)
    pers_dir.mkdir(parents=True)

    toml_path = inst / "brain.toml"
    toml_path.write_text(
        toml_path.read_text(encoding="utf-8") + f'exclude_cwd_prefixes = ["{work_dir}"]\n',
        encoding="utf-8",
    )

    agy_base = tmp_path / "antigravity"
    brain_root = agy_base / "brain"
    brain_root.mkdir(parents=True)

    def _write_agy_session(cid: str, text: str) -> None:
        logs = brain_root / cid / ".system_generated" / "logs"
        logs.mkdir(parents=True)
        (logs / "transcript_full.jsonl").write_text(
            json.dumps({
                "step_index": 0,
                "type": "USER_INPUT",
                "created_at": "2026-07-01T10:00:00Z",
                "content": f"<USER_REQUEST>{text}</USER_REQUEST>",
            }) + "\n",
            encoding="utf-8",
        )

    _write_agy_session("agy-pers", "Discuss HobbyDrone44 propeller balance.")
    _write_agy_session("agy-work", "Review CorpPayroll55 audit sheet.")
    _write_agy_session("agy-mixed", "Cross-workspace MixedSecret66 notes.")
    _write_agy_session("agy-empty", "UnboundEmptyWs77 notes.")

    db_path = agy_base / "conversation_summaries.db"
    con = sqlite3.connect(str(db_path))
    con.execute(
        "CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, title TEXT, workspace_uris TEXT)"
    )
    con.executemany(
        "INSERT INTO conversation_summaries VALUES (?, ?, ?)",
        [
            ("agy-pers", "Hobby drone", json.dumps([pers_dir.as_uri()])),
            ("agy-work", "Corp payroll", json.dumps([work_dir.as_uri()])),
            ("agy-mixed", "Mixed chat", json.dumps([pers_dir.as_uri(), work_dir.as_uri()])),
            ("agy-empty", "No workspace", "[]"),
        ],
    )
    con.commit()
    con.close()

    roots = SessionRoots(
        claude_root=tmp_path / "n1",
        codex_root=tmp_path / "n2",
        grok_root=tmp_path / "n3",
        hermes_db=tmp_path / "n4.db",
        antigravity_root=brain_root,
    )

    s1 = sync_sessions(inst, roots=roots)
    assert s1["sessions_indexed"] == 1
    assert s1["skipped_excluded"] == 3
    assert len(search_sessions(inst, "HobbyDrone44")) == 1
    assert search_sessions(inst, "CorpPayroll55") == []
    assert search_sessions(inst, "MixedSecret66") == []
    assert search_sessions(inst, "UnboundEmptyWs77") == []

    # Later adding work_dir to agy-pers's workspace_uris invalidates fingerprint and retroactively purges + scrubs it!
    con = sqlite3.connect(str(db_path))
    con.execute(
        "UPDATE conversation_summaries SET workspace_uris = ? WHERE conversation_id = 'agy-pers'",
        (json.dumps([pers_dir.as_uri(), work_dir.as_uri()]),),
    )
    con.commit()
    con.close()

    s2 = sync_sessions(inst, roots=roots)
    assert s2["purged_excluded"] == 1
    assert s2["physical_scrub_complete"] is True
    assert search_sessions(inst, "HobbyDrone44") == []
    assert b"HobbyDrone44" not in (inst / "sessions.sqlite3").read_bytes()


def test_hybrid_session_search_recovers_zero_overlap_respects_tombstones_and_validates_scores(tmp_path: Path):
    """Opt-in dense+FTS5 RRF session search lifts zero-overlap paraphrases while strictly respecting tombstones."""
    inst = tmp_path / "vault"
    store.init_instance(inst, name="vault", scope="personal", principal="Alex", record_sessions=True)

    batch = tmp_path / "chats.jsonl"
    batch.write_text(
        json.dumps({
            "session_id": "s-timber",
            "title": "Deck build",
            "messages": [{"role": "user", "content": "The veranda balustrade uses spotted gum planks.", "timestamp": "2026-08-01T09:00:00Z"}],
        }) + "\n"
        + json.dumps({
            "session_id": "s-coffee",
            "title": "Morning brew",
            "messages": [{"role": "user", "content": "Dialed in the espresso grinder to 18 grams.", "timestamp": "2026-08-02T09:00:00Z"}],
        }) + "\n"
        + json.dumps({
            "session_id": "s-deleted",
            "title": "Deleted deck note",
            "messages": [{"role": "user", "content": "Top secret veranda quote code ZZZ999.", "timestamp": "2026-08-03T09:00:00Z"}],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, batch)
    ledger.forget(inst, "import:s-deleted", reason="user_forget")

    # Zero-ML FTS5 baseline has zero lexical overlap between 'porch railing hardwood' and 'veranda balustrade spotted gum'
    assert search_sessions(inst, "What hardwood is on the porch railing?") == []

    seen_items: list[tuple[str, str]] = []

    class _StubDenseHook:
        def has_embedder(self) -> bool:
            return True

        def rank_candidates_scored(self, vault_key, write_seq, query, items, top_k, *, cache_tag=None):
            seen_items.clear()
            seen_items.extend(items)
            out = []
            for cid, text in items:
                sc = 0.92 if "spotted gum" in text.lower() else 0.10
                out.append((cid, sc))
            out.sort(key=lambda p: p[1], reverse=True)
            return out[:top_k]

    hits = search_sessions(inst, "What hardwood is on the porch railing?", limit=3, semantic_hook=_StubDenseHook())
    assert hits and hits[0]["session_id"] == "import:s-timber"
    # Forgotten session MUST NEVER reach the embedder or results!
    assert all("s-deleted" not in cid for cid, _ in seen_items)
    assert all("ZZZ999" not in txt for _, txt in seen_items)
    assert all(h["session_id"] != "import:s-deleted" for h in hits)

    # Non-finite / boolean embedder scores raise ValueError cleanly
    class _BadScoreHook:
        def has_embedder(self) -> bool:
            return True

        def rank_candidates_scored(self, vault_key, write_seq, query, items, top_k, *, cache_tag=None):
            return [(items[0][0], float("nan"))]

    with pytest.raises(ValueError, match="non-finite score"):
        search_sessions(inst, "pram", semantic_hook=_BadScoreHook())

    class _BoolScoreHook:
        def has_embedder(self) -> bool:
            return True

        def rank_candidates_scored(self, vault_key, write_seq, query, items, top_k, *, cache_tag=None):
            return [(items[0][0], True)]

    with pytest.raises(ValueError, match="non-finite score"):
        search_sessions(inst, "pram", semantic_hook=_BoolScoreHook())

