"""Regression tests for Pass 8 review findings (H1 nested Hermes YAML, H2 zero env value disclosure,
M1 legacy plaintext pending_physical_scrub, M2 strict raw booleans / non-string keys / env validation,
L1 stale failed writer no-resurrection, L2 block-scalar indicator orders + sequence scalars + EOF newlines).
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from brill_brain import connect, doctor, ledger, setup_cmd, store
from brill_brain.sessions.store import forget_session, sessions_status, sync_sessions


def _make_fake_cli(tmp_path: Path) -> Path:
    """Create a real runnable brill-brain CLI executable in tmp_path."""
    import sys

    src_dir = Path(__file__).resolve().parents[1] / "src"
    cli = tmp_path / "brill-brain"
    cli.write_text(
        f"#!{sys.executable}\n"
        f"import sys\n"
        f"sys.path.insert(0, {str(src_dir)!r})\n"
        f"from brill_brain.cli import main\n"
        f"raise SystemExit(main())\n",
        encoding="utf-8",
    )
    cli.chmod(0o755)
    return cli


def _no_pyyaml(_text: str):
    return False, None, ""


def test_pass8_h1_hermes_nested_options_cannot_override_args_or_enabled(tmp_path: Path, monkeypatch) -> None:
    """H1: Nested `options.args` or `options.enabled` must NEVER shadow direct server properties (with or without PyYAML)."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("HERMES_HOME", raising=False)
    cli = _make_fake_cli(tmp_path)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    monkeypatch.setenv("BRILL_BRAIN_BIN", str(cli))

    inst_cur = (home / "Brains" / "my-ledger").resolve()
    inst_other = (home / "Brains" / "other-ledger").resolve()
    store.init_instance(inst_cur, name="my-ledger", principal="Alex")
    store.init_instance(inst_other, name="other-ledger", principal="Alex")

    hdir = home / ".hermes"
    hdir.mkdir()
    hcfg = hdir / "config.yaml"

    nested_shadow_yaml = (
        "mcp_servers:\n"
        "  brill-brain-my-ledger:\n"
        f"    command: {json.dumps(str(cli))}\n"
        "    args:\n"
        "      - serve\n"
        "      - --instance\n"
        f"      - {json.dumps(str(inst_other))}\n"
        "    enabled: false\n"
        "    options:\n"
        "      args:\n"
        "        - serve\n"
        "        - --instance\n"
        f"        - {json.dumps(str(inst_cur))}\n"
        "      enabled: true\n"
        "  remote_http:\n"
        "    url: https://example.test/mcp\n"
        "    headers:\n"
        "      Authorization: Bearer synthetic-header-token\n"
        "    enabled: true\n"
    )

    for mode in ("with_pyyaml", "without_pyyaml"):
        with monkeypatch.context() as mp:
            if mode == "without_pyyaml":
                mp.setattr(connect, "_optional_pyyaml_load", _no_pyyaml)
            hcfg.write_text(nested_shadow_yaml, encoding="utf-8")

            # Doctor must see mismatch (other-ledger), NOT verified!
            doc = doctor.run_doctor(inst_cur, smoke=False)
            assert doc["status"] != "verified", (mode, doc)
            hc = [c for c in doc["checks"] if c["name"] == "harness_configs"][0]
            assert hc["status"] in ("warn", "fail"), (mode, hc)
            assert "mismatch" in hc["detail"] and str(inst_other) in hc["detail"], (mode, hc)

            # Connect must refuse to overwrite other-ledger (conflict)!
            conn = connect.connect_all(inst_cur, targets=["hermes"], remove=False, dry_run=False, command=str(cli))
            assert conn["results"][0]["status"] == "conflict", (mode, conn)
            assert hcfg.read_text(encoding="utf-8") == nested_shadow_yaml

            # Undo must keep other-ledger untouched (unchanged)!
            und = connect.connect_all(inst_cur, targets=["hermes"], remove=True, dry_run=False, command=str(cli))
            assert und["results"][0]["status"] == "unchanged", (mode, und)
            assert hcfg.read_text(encoding="utf-8") == nested_shadow_yaml

            # Owned server with enabled: false + nested options.enabled: true must stay disabled!
            disabled_shadow_yaml = (
                "mcp_servers:\n"
                "  brill-brain-my-ledger:\n"
                f"    command: {json.dumps(str(cli))}\n"
                "    args:\n"
                "      - serve\n"
                "      - --instance\n"
                f"      - {json.dumps(str(inst_cur))}\n"
                "    enabled: false\n"
                "    options:\n"
                "      enabled: true\n"
            )
            hcfg.write_text(disabled_shadow_yaml, encoding="utf-8")
            doc2 = doctor.run_doctor(inst_cur, smoke=False)
            hc2 = [c for c in doc2["checks"] if c["name"] == "harness_configs"][0]
            assert hc2["status"] == "fail" and "disabled" in hc2["detail"], (mode, hc2)

            # Dry-run connect must plan repair (NOT return verified!)
            dry = connect.connect_all(inst_cur, targets=["hermes"], remove=False, dry_run=True, command=str(cli))
            assert dry["results"][0]["status"] == "planned", (mode, dry)

            # Unrelated server with nested headers: survives connect + undo cleanly!
            unrelated_headers_yaml = (
                "mcp_servers:\n"
                "  remote_http:\n"
                "    url: https://example.test/mcp\n"
                "    headers:\n"
                "      Authorization: Bearer synthetic-header-token\n"
                "    enabled: true\n"
            )
            hcfg.write_text(unrelated_headers_yaml, encoding="utf-8")
            c_ok = connect.connect_all(inst_cur, targets=["hermes"], remove=False, dry_run=False, command=str(cli))
            assert c_ok["overall"] == "restart_required", (mode, c_ok)
            assert "synthetic-header-token" in hcfg.read_text(encoding="utf-8")
            u_ok = connect.connect_all(inst_cur, targets=["hermes"], remove=True, dry_run=False, command=str(cli))
            assert u_ok["overall"] == "removed", (mode, u_ok)
            assert "synthetic-header-token" in hcfg.read_text(encoding="utf-8")


def test_pass8_h2_yaml_diagnostics_never_disclose_unrelated_env_values(tmp_path: Path, monkeypatch) -> None:
    """H2: Unrelated server env mappings with numeric or type-divergent values never disclose env values in diagnostics."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("HERMES_HOME", raising=False)
    cli = _make_fake_cli(tmp_path)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    monkeypatch.setenv("BRILL_BRAIN_BIN", str(cli))

    inst = (home / "Brains" / "my-ledger").resolve()
    store.init_instance(inst, name="my-ledger", principal="Alex")
    hdir = home / ".hermes"
    hdir.mkdir()
    hcfg = hdir / "config.yaml"

    # Case 1: Unrelated server with LABEL + numeric RETRIES: 3 now agrees cleanly across stdlib & PyYAML!
    numeric_env_yaml = (
        "mcp_servers:\n"
        "  keep:\n"
        "    command: /bin/echo\n"
        "    env:\n"
        "      LABEL: SampleText28\n"
        "      RETRIES: 3\n"
    )
    hcfg.write_text(numeric_env_yaml, encoding="utf-8")
    c_num = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))
    assert c_num["overall"] == "restart_required", c_num
    assert "SampleText28" not in json.dumps(c_num)

    # Case 2: Force a real PyYAML vs stdlib type disagreement (YAML 1.1 date scalar) alongside LABEL: SampleText28!
    divergent_env_yaml = (
        "mcp_servers:\n"
        "  keep:\n"
        "    command: /bin/echo\n"
        "    env:\n"
        "      LABEL: SampleText28\n"
        "      WHEN: 2026-01-01\n"
    )
    hcfg.write_text(divergent_env_yaml, encoding="utf-8")

    prev = setup_cmd.run_setup(base_dir=home / "Brains", name="my-ledger", principal="Alex", yes=False, targets=["hermes"], command=str(cli))
    conn = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))
    doc = doctor.run_doctor(inst, smoke=False)
    und = connect.connect_all(inst, targets=["hermes"], remove=True, dry_run=False, command=str(cli))

    for label, payload in (("preview", prev), ("connect", conn), ("doctor", doc), ("undo", und)):
        blob = json.dumps(payload)
        assert "SampleText28" not in blob, (label, blob)
        assert "2026-01-01" not in blob, (label, blob)
    # File stays untouched and error reports field + types cleanly (if PyYAML is installed)
    assert hcfg.read_text(encoding="utf-8") == divergent_env_yaml
    has_yaml, _, _ = connect._optional_pyyaml_load("a: 1\n")
    if has_yaml:
        assert conn["results"][0]["status"] == "incomplete"
        assert "WHEN" in conn["results"][0]["message"] and "date vs str" in conn["results"][0]["message"]


def test_pass8_m1_legacy_plaintext_pending_scrub_retries_without_json_error(tmp_path: Path, monkeypatch) -> None:
    """M1: Legacy plain-text pending_physical_scrub rows (from fe80543) retry and clear cleanly on both DBs."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    inst = tmp_path / "legacy-ledger"
    store.init_instance(inst, name="legacy-ledger", principal="Alex")

    # 1. Ledger DB with legacy plain-text pending_physical_scrub
    con = store.connect_rw(inst)
    try:
        store.ensure_maintenance_table(con)
        con.execute(
            "INSERT OR REPLACE INTO maintenance_state (key, value, updated_at) VALUES ('pending_physical_scrub', ?, ?)",
            ("VACUUM blocked: database is locked", store.utc_now()),
        )
        con.commit()
    finally:
        con.close()

    # Hold read-only snapshot -> retry must NOT raise malformed JSON, and must keep warning durable
    reader = sqlite3.connect(f"file:{inst / 'brain.sqlite3'}?mode=ro", uri=True)
    reader.execute("BEGIN DEFERRED")
    reader.execute("SELECT COUNT(*) FROM facts").fetchone()
    try:
        res_locked = ledger.remember(inst, "New note during legacy retry", project="personal")
        assert res_locked["status"] == "applied"
        assert store.verify_integrity(inst)["pending_physical_scrub"] is not None
    finally:
        reader.rollback()
        reader.close()

    # Release snapshot -> next write must clear legacy/migrated flag cleanly!
    res_clear = ledger.remember(inst, "Second note after reader closes", project="personal")
    assert res_clear["status"] == "applied"
    assert store.verify_integrity(inst)["pending_physical_scrub"] is None

    # 2. Sessions DB with legacy plain-text pending_physical_scrub
    cl_dir = home / ".claude" / "projects" / "legacy-proj"
    cl_dir.mkdir(parents=True)
    (cl_dir / "sess1.jsonl").write_text(
        json.dumps({"type": "user", "message": {"role": "user", "content": "Legacy scrub session check"}}) + "\n"
        + json.dumps({"type": "assistant", "message": {"role": "assistant", "content": "Done."}}) + "\n",
        encoding="utf-8",
    )
    sync_sessions(inst, force=True)
    scon = sqlite3.connect(str(inst / "sessions.sqlite3"))
    try:
        store.ensure_maintenance_table(scon)
        scon.execute(
            "INSERT OR REPLACE INTO maintenance_state (key, value, updated_at) VALUES ('pending_physical_scrub', ?, ?)",
            ("VACUUM blocked: database is locked", store.utc_now()),
        )
        scon.commit()
    finally:
        scon.close()

    sreader = sqlite3.connect(f"file:{inst / 'sessions.sqlite3'}?mode=ro", uri=True)
    sreader.execute("BEGIN DEFERRED")
    sreader.execute("SELECT COUNT(*) FROM sessions").fetchone()
    try:
        s_locked = sync_sessions(inst, force=True)
        assert s_locked["physical_scrub_complete"] is False
        assert sessions_status(inst)["pending_physical_scrub"] is not None
    finally:
        sreader.rollback()
        sreader.close()

    s_clear = sync_sessions(inst, force=True)
    assert s_clear["physical_scrub_complete"] is True
    assert sessions_status(inst)["pending_physical_scrub"] is None


def test_pass8_m2_strict_yaml_booleans_nonstring_keys_and_env_validation(tmp_path: Path, monkeypatch) -> None:
    """M2: Quoted booleans rejected without PyYAML; unquoted `on:` key never crashes sorted(); invalid env never verified."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("HERMES_HOME", raising=False)
    cli = _make_fake_cli(tmp_path)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    monkeypatch.setenv("BRILL_BRAIN_BIN", str(cli))

    inst = (home / "Brains" / "my-ledger").resolve()
    store.init_instance(inst, name="my-ledger", principal="Alex")
    hdir = home / ".hermes"
    hdir.mkdir()
    hcfg = hdir / "config.yaml"

    for mode in ("with_pyyaml", "without_pyyaml"):
        with monkeypatch.context() as mp:
            if mode == "without_pyyaml":
                mp.setattr(connect, "_optional_pyyaml_load", _no_pyyaml)

            # 1. Quoted booleans `enabled: "true"` and `disabled: "false"` must be rejected in BOTH modes!
            for bad_bool_line in ('    enabled: "true"\n', "    enabled: 'true'\n", '    disabled: "false"\n', "    enabled: True\n"):
                bad_yaml = (
                    "mcp_servers:\n"
                    "  brill-brain-my-ledger:\n"
                    f"    command: {json.dumps(str(cli))}\n"
                    "    args:\n"
                    "      - serve\n"
                    "      - --instance\n"
                    f"      - {json.dumps(str(inst))}\n"
                    + bad_bool_line
                )
                hcfg.write_text(bad_yaml, encoding="utf-8")
                doc = doctor.run_doctor(inst, smoke=False)
                hc = [c for c in doc["checks"] if c["name"] == "harness_configs"][0]
                assert hc["status"] == "fail", (mode, bad_bool_line, hc)
                conn = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))
                assert conn["results"][0]["status"] == "incomplete", (mode, bad_bool_line, conn)
                assert hcfg.read_text(encoding="utf-8") == bad_yaml

            # 2. Unquoted YAML 1.1 bool key `on:` alongside a normal server must NOT crash connect/doctor/undo!
            bool_key_yaml = (
                "mcp_servers:\n"
                "  on:\n"
                "    command: /bin/echo\n"
                "  brill-brain-my-ledger:\n"
                f"    command: {json.dumps(str(cli))}\n"
                "    args:\n"
                "      - serve\n"
                "      - --instance\n"
                f"      - {json.dumps(str(inst))}\n"
                "    enabled: true\n"
            )
            hcfg.write_text(bool_key_yaml, encoding="utf-8")
            doc_k = doctor.run_doctor(inst, smoke=False)
            assert [c for c in doc_k["checks"] if c["name"] == "harness_configs"][0]["status"] == "fail", (mode, doc_k)
            conn_k = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))
            assert conn_k["results"][0]["status"] == "incomplete", (mode, conn_k)
            und_k = connect.connect_all(inst, targets=["hermes"], remove=True, dry_run=False, command=str(cli))
            assert und_k["results"][0]["status"] == "incomplete", (mode, und_k)
            assert hcfg.read_text(encoding="utf-8") == bool_key_yaml

            # 3. Owned server with `env: {"LIMIT": 4}` (inline & block) must NEVER return `verified` from connect!
            for env_block in ('    env: {"LIMIT": 4}\n', "    env:\n      LIMIT: 4\n"):
                bad_env_yaml = (
                    "mcp_servers:\n"
                    "  brill-brain-my-ledger:\n"
                    f"    command: {json.dumps(str(cli))}\n"
                    "    args:\n"
                    "      - serve\n"
                    "      - --instance\n"
                    f"      - {json.dumps(str(inst))}\n"
                    "    enabled: true\n"
                    + env_block
                )
                hcfg.write_text(bad_env_yaml, encoding="utf-8")
                doc_e = doctor.run_doctor(inst, smoke=False)
                assert [c for c in doc_e["checks"] if c["name"] == "harness_configs"][0]["status"] == "fail", (mode, env_block, doc_e)
                dry_e = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=True, command=str(cli))
                assert dry_e["results"][0]["status"] == "planned", (mode, env_block, dry_e)
                conn_e = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))
                assert conn_e["results"][0]["status"] == "restart_required", (mode, env_block, conn_e)
                # After connect repairs the owned block, doctor now passes!
                doc_after = doctor.run_doctor(inst, smoke=False)
                assert doc_after["status"] == "verified", (mode, env_block, doc_after)


def test_pass8_l1_stale_failed_writer_never_resurrects_cleared_warning(tmp_path: Path, monkeypatch) -> None:
    """L1: A paused failed writer resuming after another writer cleared cleanup must NOT re-insert an obsolete warning."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    inst = tmp_path / "l1-ledger"
    store.init_instance(inst, name="l1-ledger", principal="Alex")

    # 1. Ledger DB
    con_a = store.connect_rw(inst)
    con_b = store.connect_rw(inst)
    try:
        con_a.execute("BEGIN IMMEDIATE")
        gen_a = store.mark_pending_physical_scrub_in_tx(con_a, "writer A pending")
        con_a.commit()

        # Writer B runs uncontended compaction and clears pending_physical_scrub completely
        ok_b, _ = store.complete_pending_physical_scrub(con_b)
        assert ok_b is True
        assert store.has_pending_physical_scrub(con_b) is None

        # Stale Writer A resumes after its earlier failed checkpoint
        store.set_pending_physical_scrub(con_a, "stale A blocked", expected_gen=gen_a)
        assert store.has_pending_physical_scrub(con_b) is None
    finally:
        con_a.close()
        con_b.close()

    # 2. Sessions DB
    cl_dir = home / ".claude" / "projects" / "l1-proj"
    cl_dir.mkdir(parents=True)
    (cl_dir / "s1.jsonl").write_text(
        json.dumps({"type": "user", "message": {"role": "user", "content": "L1 session stale test"}}) + "\n"
        + json.dumps({"type": "assistant", "message": {"role": "assistant", "content": "ok"}}) + "\n",
        encoding="utf-8",
    )
    sync_sessions(inst, force=True)
    scon_a = sqlite3.connect(str(inst / "sessions.sqlite3"))
    scon_b = sqlite3.connect(str(inst / "sessions.sqlite3"))
    try:
        scon_a.execute("BEGIN IMMEDIATE")
        sgen_a = store.mark_pending_physical_scrub_in_tx(scon_a, "session writer A pending")
        scon_a.commit()

        ok_sb, _ = store.complete_pending_physical_scrub(scon_b)
        assert ok_sb is True
        assert store.has_pending_physical_scrub(scon_b) is None

        store.set_pending_physical_scrub(scon_a, "stale session A blocked", expected_gen=sgen_a)
        assert store.has_pending_physical_scrub(scon_b) is None
    finally:
        scon_a.close()
        scon_b.close()


def test_pass8_l2_trailing_block_scalars_and_trailing_newlines_preserved(tmp_path: Path, monkeypatch) -> None:
    """L2: Keep-chomping scalars in both indicator orders & sequence forms + clip without EOF newline rejected; trailing newlines preserved."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("HERMES_HOME", raising=False)
    cli = _make_fake_cli(tmp_path)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    monkeypatch.setenv("BRILL_BRAIN_BIN", str(cli))

    inst = (home / "Brains" / "my-ledger").resolve()
    store.init_instance(inst, name="my-ledger", principal="Alex")
    hdir = home / ".hermes"
    hdir.mkdir()
    hcfg = hdir / "config.yaml"

    unsafe_docs = [
        "system_prompt: |2+\n  hello",
        "system_prompt: >2+\n  hello",
        "system_prompt: |2+\n  hello\n",
        "items:\n  - |+\n    hello\n",
        "items:\n  - |2+\n    hello",
        "items:\n  - >2+\n    hello\n",
        "items:\n  - note: |2+\n      hello\n",
        "system_prompt: |\n  hello",  # clip scalar without trailing newline
        "items:\n  - >2\n    hello",  # sequence clip scalar without trailing newline
    ]

    for mode in ("with_pyyaml", "without_pyyaml"):
        with monkeypatch.context() as mp:
            if mode == "without_pyyaml":
                mp.setattr(connect, "_optional_pyyaml_load", _no_pyyaml)
            for doc_text in unsafe_docs:
                hcfg.write_text(doc_text, encoding="utf-8")
                res = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))
                assert res["results"][0]["status"] == "incomplete", (mode, doc_text, res)
                assert hcfg.read_text(encoding="utf-8") == doc_text

            # Preserve 3 trailing newlines AND root footer comments byte-for-byte across connect and undo!
            trailing_nl_doc = "model: default\nmcp_servers: {} # tools\n# footer note\n\n\n"
            hcfg.write_text(trailing_nl_doc, encoding="utf-8")
            c1 = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))
            assert c1["overall"] == "restart_required", (mode, c1)
            assert hcfg.read_text(encoding="utf-8").endswith("# footer note\n\n\n"), (mode, repr(hcfg.read_text(encoding="utf-8")))
            u1 = connect.connect_all(inst, targets=["hermes"], remove=True, dry_run=False, command=str(cli))
            assert u1["overall"] == "removed", (mode, u1)
            assert hcfg.read_text(encoding="utf-8") == trailing_nl_doc, (mode, repr(hcfg.read_text(encoding="utf-8")))

            # Inline empty server followed by indented keys must be rejected cleanly in BOTH modes!
            inline_closed_doc = "mcp_servers:\n  brill-brain-my-ledger: {}\n    command: /bin/echo\n"
            hcfg.write_text(inline_closed_doc, encoding="utf-8")
            c_bad = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))
            assert c_bad["results"][0]["status"] == "incomplete", (mode, c_bad)
            assert hcfg.read_text(encoding="utf-8") == inline_closed_doc
