"""Regression tests for Pass 9 review findings (M1 preserve valid Hermes env/cwd/timeout & repair invalid fields
without discarding unrelated properties, M2 stdlib/PyYAML parity rejecting ambiguous unquoted env scalars like
010 and 2026-01-01 with value-free diagnostics, L1 root footer + trailing newlines preserved when adding
mcp_servers to a config that had no mcp_servers section).
"""

from __future__ import annotations

import json
from pathlib import Path

from brill_brain import connect, doctor, setup_cmd, store


def _make_fake_cli(tmp_path: Path) -> Path:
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


def test_pass9_m1_reconnect_preserves_valid_hermes_settings_and_repairs_surgically(tmp_path: Path, monkeypatch) -> None:
    """M1: Valid env/cwd/timeout stay byte-identical on preview & reconnect; broken fields repair without dropping unrelated properties."""
    home = tmp_path / "home"
    home.mkdir()
    workdir = tmp_path / "existing-workdir"
    workdir.mkdir()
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

    valid_custom_yaml = (
        "model: default\n"
        "mcp_servers:\n"
        "  brill-brain-my-ledger:\n"
        f"    command: {json.dumps(str(cli))}\n"
        "    args:\n"
        "      - serve\n"
        "      - --instance\n"
        f"      - {json.dumps(str(inst))}\n"
        "    enabled: true\n"
        "    env:\n"
        '      LANG: "en_US.UTF-8"\n'
        f"    cwd: {json.dumps(str(workdir))}\n"
        "    timeout: 90\n"
    )

    for mode in ("with_pyyaml", "without_pyyaml"):
        with monkeypatch.context() as mp:
            if mode == "without_pyyaml":
                mp.setattr(connect, "_optional_pyyaml_load", _no_pyyaml)

            # 1. Valid custom settings: doctor verified, preview/connect report unchanged/verified, file byte-identical!
            hcfg.write_text(valid_custom_yaml, encoding="utf-8")
            doc = doctor.run_doctor(inst, smoke=False)
            assert doc["status"] == "verified", (mode, doc)

            prev = setup_cmd.run_setup(
                base_dir=home / "Brains", name="my-ledger", principal="Alex",
                yes=False, targets=["hermes"], command=str(cli),
            )
            assert prev["applied"] is False
            assert prev["plan"]["planned_config_changes"][0]["status"] == "verified", (mode, prev)

            conn = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))
            assert conn["overall"] == "verified", (mode, conn)
            assert conn["results"][0]["status"] == "verified", (mode, conn)
            assert hcfg.read_text(encoding="utf-8") == valid_custom_yaml, (mode, hcfg.read_text(encoding="utf-8"))

            # 2. Repairing `enabled: false` must KEEP valid env, cwd, and timeout: 90!
            disabled_custom = valid_custom_yaml.replace("    enabled: true\n", "    enabled: false\n")
            hcfg.write_text(disabled_custom, encoding="utf-8")
            c_fix_en = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))
            assert c_fix_en["results"][0]["status"] == "restart_required", (mode, c_fix_en)
            after_en = hcfg.read_text(encoding="utf-8")
            assert 'LANG: "en_US.UTF-8"' in after_en and str(workdir) in after_en and "timeout: 90" in after_en, (mode, after_en)
            assert doctor.run_doctor(inst, smoke=False)["status"] == "verified", (mode, after_en)

            # 3. Repairing invalid `env: {"LIMIT": 4}` must drop ONLY broken env while keeping valid cwd and timeout: 90!
            broken_env_custom = (
                "model: default\n"
                "mcp_servers:\n"
                "  brill-brain-my-ledger:\n"
                f"    command: {json.dumps(str(cli))}\n"
                "    args:\n"
                "      - serve\n"
                "      - --instance\n"
                f"      - {json.dumps(str(inst))}\n"
                "    enabled: true\n"
                '    env: {"LIMIT": 4}\n'
                f"    cwd: {json.dumps(str(workdir))}\n"
                "    timeout: 90\n"
            )
            hcfg.write_text(broken_env_custom, encoding="utf-8")
            c_fix_env = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))
            assert c_fix_env["results"][0]["status"] == "restart_required", (mode, c_fix_env)
            after_env = hcfg.read_text(encoding="utf-8")
            assert "LIMIT" not in after_env and str(workdir) in after_env and "timeout: 90" in after_env, (mode, after_env)
            assert doctor.run_doctor(inst, smoke=False)["status"] == "verified", (mode, after_env)

            # 4. Pass 10 M1 literal fixture: inline YAML flow mapping `env: {LANG: "en_US.UTF-8"}`!
            inline_flow_yaml = (
                "model: default\n"
                "mcp_servers:\n"
                "  brill-brain-my-ledger:\n"
                f"    command: {json.dumps(str(cli))}\n"
                "    args:\n"
                "      - serve\n"
                "      - --instance\n"
                f"      - {json.dumps(str(inst))}\n"
                "    enabled: true\n"
                '    env: {LANG: "en_US.UTF-8"}\n'
                f"    cwd: {json.dumps(str(workdir))}\n"
                "    timeout: 90\n"
            )
            hcfg.write_text(inline_flow_yaml, encoding="utf-8")
            assert doctor.run_doctor(inst, smoke=False)["status"] == "verified", mode
            prev_flow = setup_cmd.run_setup(
                base_dir=home / "Brains", name="my-ledger", principal="Alex",
                yes=False, targets=["hermes"], command=str(cli),
            )
            assert prev_flow["plan"]["planned_config_changes"][0]["status"] == "verified", (mode, prev_flow)
            conn_flow = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))
            assert conn_flow["overall"] == "verified", (mode, conn_flow)
            assert hcfg.read_text(encoding="utf-8") == inline_flow_yaml, (mode, hcfg.read_text(encoding="utf-8"))

            # Disabled-entry repair with inline flow env keeps env, cwd, and timeout intact!
            hcfg.write_text(inline_flow_yaml.replace("    enabled: true\n", "    enabled: false\n"), encoding="utf-8")
            c_flow_fix = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))
            assert c_flow_fix["results"][0]["status"] == "restart_required", (mode, c_flow_fix)
            after_flow = hcfg.read_text(encoding="utf-8")
            assert 'env: {LANG: "en_US.UTF-8"}' in after_flow and str(workdir) in after_flow and "timeout: 90" in after_flow, (mode, after_flow)
            assert doctor.run_doctor(inst, smoke=False)["status"] == "verified", (mode, after_flow)

            # Inline flow env with ambiguous scalar or non-string key must reject cleanly with zero value disclosure!
            for bad_flow in ('    env: {SECRET_GUARD: SampleSecret99, LIMIT: 010}\n', '    env: {on: "1"}\n'):
                bad_flow_doc = inline_flow_yaml.replace('    env: {LANG: "en_US.UTF-8"}\n', bad_flow)
                hcfg.write_text(bad_flow_doc, encoding="utf-8")
                d_bad = doctor.run_doctor(inst, smoke=False)
                assert d_bad["status"] == "incomplete", (mode, bad_flow, d_bad)
                assert "SampleSecret99" not in json.dumps(d_bad)
                c_bad = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))
                assert c_bad["results"][0]["status"] == "incomplete", (mode, bad_flow, c_bad)
                assert hcfg.read_text(encoding="utf-8") == bad_flow_doc


def test_pass9_m2_stdlib_and_pyyaml_both_reject_ambiguous_unquoted_env_scalars(tmp_path: Path, monkeypatch) -> None:
    """M2: Both stdlib-only and PyYAML reject ambiguous unquoted YAML 1.1 scalars (010, 2026-01-01, 1:30, .inf, 1_000) without value disclosure."""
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

    ambiguous_cases = [
        ("010", "octal"),
        ("2026-01-01", "iso-date"),
        ("2026-01-01T10:20:30Z", "iso-ts"),
        ("1:30", "sexagesimal"),
        (".inf", "special-float"),
        ("1_000", "underscored-int"),
    ]

    for mode in ("with_pyyaml", "without_pyyaml"):
        with monkeypatch.context() as mp:
            if mode == "without_pyyaml":
                mp.setattr(connect, "_optional_pyyaml_load", _no_pyyaml)

            for raw_val, label in ambiguous_cases:
                bad_yaml = (
                    "mcp_servers:\n"
                    "  brill-brain-my-ledger:\n"
                    f"    command: {json.dumps(str(cli))}\n"
                    "    args:\n"
                    "      - serve\n"
                    "      - --instance\n"
                    f"      - {json.dumps(str(inst))}\n"
                    "    enabled: true\n"
                    "    env:\n"
                    "      SECRET_GUARD: SampleSecret99\n"
                    f"      LIMIT: {raw_val}\n"
                )
                hcfg.write_text(bad_yaml, encoding="utf-8")
                doc = doctor.run_doctor(inst, smoke=False)
                hc = [c for c in doc["checks"] if c["name"] == "harness_configs"][0]
                assert doc["status"] == "incomplete", (mode, label, doc)
                assert hc["status"] == "fail", (mode, label, hc)
                blob = json.dumps(doc)
                assert "SampleSecret99" not in blob, (mode, label, blob)
                assert raw_val not in blob, (mode, label, blob)

            # Quoted equivalents `"010"` and `"2026-01-01"` MUST pass in both modes!
            quoted_ok_yaml = (
                "mcp_servers:\n"
                "  brill-brain-my-ledger:\n"
                f"    command: {json.dumps(str(cli))}\n"
                "    args:\n"
                "      - serve\n"
                "      - --instance\n"
                f"      - {json.dumps(str(inst))}\n"
                "    enabled: true\n"
                "    env:\n"
                '      OCT_STR: "010"\n'
                '      DATE_STR: "2026-01-01"\n'
            )
            hcfg.write_text(quoted_ok_yaml, encoding="utf-8")
            assert doctor.run_doctor(inst, smoke=False)["status"] == "verified", mode


def test_pass9_l1_footer_and_trailing_newlines_preserved_without_existing_mcp_section(tmp_path: Path, monkeypatch) -> None:
    """L1: Configs without an existing `mcp_servers:` insert the new mapping BEFORE root footer comments and trailing blank lines."""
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

            # 1. Config with keys + root footer + 3 trailing newlines (NO mcp_servers yet!)
            initial = "model: default\n# root footer\n\n\n"
            hcfg.write_text(initial, encoding="utf-8")
            c1 = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))
            assert c1["overall"] == "restart_required", (mode, c1)
            after_add = hcfg.read_text(encoding="utf-8")
            assert after_add.endswith("# root footer\n\n\n"), (mode, repr(after_add))
            assert after_add.index("mcp_servers:") < after_add.index("# root footer"), (mode, repr(after_add))

            u1 = connect.connect_all(inst, targets=["hermes"], remove=True, dry_run=False, command=str(cli))
            assert u1["overall"] == "removed", (mode, u1)
            after_rm = hcfg.read_text(encoding="utf-8")
            assert after_rm == "model: default\nmcp_servers: {}\n# root footer\n\n\n", (mode, repr(after_rm))

            # 2. Comment-only header file keeps header comment at top!
            header_only = "# header comment\n"
            hcfg.write_text(header_only, encoding="utf-8")
            c2 = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))
            assert c2["overall"] == "restart_required", (mode, c2)
            assert hcfg.read_text(encoding="utf-8").startswith("# header comment\nmcp_servers:\n"), (mode, repr(hcfg.read_text(encoding="utf-8")))
