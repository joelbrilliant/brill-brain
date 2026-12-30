"""Regression tests locking ALL FOUR Pass 7 findings (H1 CAS generation scrub, M1 strict YAML booleans + deep PyYAML
cross-check, L1 repeated comment preservation on reconnect/undo, L2 keep-chomping |+ block scalar safety).
"""
from __future__ import annotations

import json
import shlex
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
from brill_brain import connect, doctor, ledger, store  # noqa: E402
from brill_brain.sessions.adapters import SessionRoots  # noqa: E402
from brill_brain.sessions.store import sync_sessions  # noqa: E402


def _make_cli_wrapper(tmp_path: Path) -> Path:
    wrapper = tmp_path / "brill-brain"
    src_dir = ROOT / "src"
    wrapper.write_text(
        f"#!/bin/sh\nPYTHONPATH={shlex.quote(str(src_dir))} exec {shlex.quote(sys.executable)} -m brill_brain.cli \"$@\"\n",
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    return wrapper


def test_pass7_h1_cas_generation_prevents_concurrent_writer_clearing_newer_pending_scrub(tmp_path: Path):
    """H1: Writer A completing generation G1 MUST NOT clear Writer B's newer generation G2 on either DB!"""
    inst = tmp_path / "cas-scrub"
    store.init_instance(inst, name="cas-scrub", record_sessions=True)

    # 1. Ledger DB (brain.sqlite3): Writer A records G1, Writer B records G2 under a reader, Writer A CAS-clears G1 -> G2 MUST survive!
    ledger.remember(inst, key="k.a", value="SecretA111")
    ledger.remember(inst, key="k.b", value="SecretB222")

    con_a = store.connect_rw(inst)
    con_a.execute("BEGIN IMMEDIATE")
    gen_a = store.mark_pending_physical_scrub_in_tx(con_a, "writer A scrub")
    con_a.commit()

    # Now start a read-only snapshot and have Writer B forget k.b (creating newer generation G2)
    reader = sqlite3.connect(f"{(inst / 'brain.sqlite3').resolve().as_uri()}?mode=ro", uri=True)
    reader.isolation_level = None
    reader.execute("BEGIN")
    reader.execute("SELECT count(*) FROM facts").fetchone()
    try:
        rb = ledger.forget(inst, "k.b")
        assert rb["physical_scrub_complete"] is False
        assert store.verify_integrity(inst)["pending_physical_scrub"] is not None

        # Writer A now attempts its CAS clear for gen_a -> MUST return False and preserve Writer B's newer G2!
        cleared = store.clear_pending_physical_scrub_after_verified_scrub(con_a, gen_a)
        assert cleared is False
        assert store.verify_integrity(inst)["pending_physical_scrub"] is not None
    finally:
        con_a.close()
        reader.execute("ROLLBACK")
        reader.close()

    # Once uncontended, retry clears G2 and scrubs SecretB222 cleanly!
    ledger.remember(inst, "Trigger uncontended cleanup", kind="note")
    assert store.verify_integrity(inst)["pending_physical_scrub"] is None
    for f in inst.glob("brain.sqlite3*"):
        assert b"secretb222" not in f.read_bytes().lower()

    # 2. Sessions DB (sessions.sqlite3): exact same CAS race test!
    claude_root = tmp_path / "claude"
    (claude_root / "p").mkdir(parents=True)
    for sid, tok in (("s1", "SessTokenA333"), ("s2", "SessTokenB444")):
        (claude_root / "p" / f"{sid}.jsonl").write_text(
            json.dumps({
                "type": "user", "sessionId": sid, "timestamp": "2026-12-30T01:00:00Z", "uuid": f"u-{sid}",
                "message": {"role": "user", "content": f"Content {tok}"},
            }) + "\n",
            encoding="utf-8",
        )
    roots = SessionRoots(claude_root=claude_root, codex_root=tmp_path / "x1", grok_root=tmp_path / "x2", hermes_db=tmp_path / "x3", antigravity_root=tmp_path / "x4")
    sync_sessions(inst, roots=roots)

    from brill_brain.sessions.store import _connect_rw as connect_sess_rw, sessions_status

    scon_a = connect_sess_rw(inst)
    scon_a.execute("BEGIN IMMEDIATE")
    sgen_a = store.mark_pending_physical_scrub_in_tx(scon_a, "session writer A")
    scon_a.commit()

    s_reader = sqlite3.connect(f"{(inst / 'sessions.sqlite3').resolve().as_uri()}?mode=ro", uri=True)
    s_reader.isolation_level = None
    s_reader.execute("BEGIN")
    s_reader.execute("SELECT count(*) FROM sessions").fetchone()
    try:
        rs = ledger.forget(inst, "claude:s2")
        assert rs["physical_scrub_complete"] is False
        assert sessions_status(inst)["pending_physical_scrub"] is not None

        # Writer A's stale CAS clear MUST NOT erase Writer B's pending session scrub!
        assert store.clear_pending_physical_scrub_after_verified_scrub(scon_a, sgen_a) is False
        assert sessions_status(inst)["pending_physical_scrub"] is not None
    finally:
        scon_a.close()
        s_reader.execute("ROLLBACK")
        s_reader.close()

    sy = sync_sessions(inst, roots=roots)
    assert sy["physical_scrub_complete"] is True
    assert sessions_status(inst)["pending_physical_scrub"] is None
    for f in inst.glob("sessions.sqlite3*"):
        assert b"sesstokenb444" not in f.read_bytes().lower()


def test_pass7_m1_l1_l2_hermes_strict_booleans_reconnect_comment_and_keep_chomping(tmp_path: Path, monkeypatch):
    """M1, L1, L2 regressions tested both with and without PyYAML."""
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("HERMES_HOME", str(fake_home / ".hermes"))
    monkeypatch.setenv("PATH", "/usr/bin:/bin")

    inst = fake_home / "Brains" / "alex-ledger"
    store.init_instance(inst, name="alex-ledger", principal="Alex Rivera")
    wrapper = _make_cli_wrapper(tmp_path)
    hdir = fake_home / ".hermes"
    hdir.mkdir()
    hcfg = hdir / "config.yaml"

    # M1: `enabled: off` and `enabled: no` MUST fail doctor and connect (both with PyYAML and in pure stdlib mode)!
    for bad_bool in ("off", "no"):
        yaml_txt = (
            "mcp_servers:\n"
            "  brill-brain-alex-ledger:\n"
            f"    command: {wrapper}\n"
            "    args:\n"
            "      - serve\n"
            "      - --instance\n"
            f"      - \"{inst.resolve()}\"\n"
            f"    enabled: {bad_bool}\n"
        )
        hcfg.write_text(yaml_txt, encoding="utf-8")
        # 1. With PyYAML (default environment)
        d1 = doctor.run_doctor(inst, smoke=False, command=str(wrapper))
        assert d1["ok"] is False, f"doctor must fail for enabled: {bad_bool}"
        c1 = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(wrapper))
        assert c1["overall"] == "incomplete"
        # 2. Pure stdlib mode (PyYAML disabled)
        orig_opt = connect._optional_pyyaml_load
        monkeypatch.setattr(connect, "_optional_pyyaml_load", lambda _t: (False, None, ""))
        try:
            d2 = doctor.run_doctor(inst, smoke=False, command=str(wrapper))
            assert d2["ok"] is False, f"stdlib doctor must fail for enabled: {bad_bool}"
        finally:
            monkeypatch.setattr(connect, "_optional_pyyaml_load", orig_opt)

    # L1: Connect -> undo -> connect -> undo MUST preserve `# available tools` across repeated cycles!
    hcfg.write_text("mcp_servers: # available tools\n", encoding="utf-8")
    for cycle in range(2):
        assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(wrapper))["overall"] == "restart_required"
        assert connect.connect_all(inst, targets=["hermes"], remove=True, dry_run=False, command=str(wrapper))["overall"] == "removed"
        content = hcfg.read_text(encoding="utf-8")
        assert "# available tools" in content, f"comment lost on cycle {cycle + 1}: {content!r}"

    # L2: Trailing keep-chomping block scalar `system_prompt: |+` MUST be rejected without mutating file even without PyYAML!
    chomp_yaml = "system_prompt: |+\n  Keep trailing newline\n"
    hcfg.write_text(chomp_yaml, encoding="utf-8")
    orig_opt = connect._optional_pyyaml_load
    monkeypatch.setattr(connect, "_optional_pyyaml_load", lambda _t: (False, None, ""))
    try:
        res_chomp = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(wrapper))
        assert res_chomp["overall"] == "incomplete"
        assert hcfg.read_text(encoding="utf-8") == chomp_yaml
    finally:
        monkeypatch.setattr(connect, "_optional_pyyaml_load", orig_opt)
