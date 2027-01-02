"""Regression tests for harness connection, Hermes YAML parsing/editing, and doctor checks (Passes 2–9).

Consolidates connect/Hermes/doctor coverage from former test_pass2..9_regressions.py
preserving every test case, Pass/finding ID, and assertion across PyYAML and stdlib modes.
"""
from __future__ import annotations

from contextlib import contextmanager
import json
from pathlib import Path
import shutil
import stat
from typing import Any, Iterator

from _helpers import hermes_cfg_yaml, make_cli_wrapper, no_pyyaml
from brill_brain import connect, doctor, setup_cmd, store


def _cursor_mcp(cmd: str, inst: Path, *, name: str = "brill-brain-personal", env: dict[str, str] | None = None) -> str:
    srv: dict[str, Any] = {"type": "stdio", "command": cmd, "args": ["serve", "--instance", str(inst.resolve())]}
    if env is not None:
        srv["env"] = env
    return json.dumps({"mcpServers": {name: srv}})


def _t3_settings(
    cmd: str,
    inst: Path,
    *,
    name: str = "brill-brain-personal",
    enabled: bool = True,
    env: dict[str, str] | None = None,
    cwd: str | None = None,
) -> str:
    transport: dict[str, Any] = {"type": "stdio", "command": cmd, "args": ["serve", "--instance", str(inst.resolve())]}
    if env is not None:
        transport["env"] = env
    if cwd is not None:
        transport["cwd"] = cwd
    return json.dumps({"mcpServers": {name: {"enabled": enabled, "transport": transport}}})


def _codex_toml(cmd: str, inst: Path, *, name: str = "brill-brain-personal", subcmd: str = "serve") -> str:
    return f'[mcp_servers."{name}"]\ncommand = "{cmd}"\nargs = ["{subcmd}", "--instance", "{inst.resolve()}"]\n'


def _setup_hermes_env(
    tmp_path: Path,
    monkeypatch,
    *,
    ledger_name: str = "my-ledger",
    principal: str = "Alex",
    python_shebang: bool = True,
    set_hermes_home: bool = False,
) -> tuple[Path, Path, Path, Path]:
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    if set_hermes_home:
        monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    else:
        monkeypatch.delenv("HERMES_HOME", raising=False)
    monkeypatch.delenv("CODEX_HOME", raising=False)
    cli = make_cli_wrapper(tmp_path, python_shebang=python_shebang)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin" if python_shebang else "/usr/bin:/bin")
    if python_shebang:
        monkeypatch.setenv("BRILL_BRAIN_BIN", str(cli))
    inst = (home / "Brains" / ledger_name).resolve()
    store.init_instance(inst, name=ledger_name, principal=principal)
    hdir = home / ".hermes"
    hdir.mkdir(exist_ok=True)
    return home, inst, cli, hdir / "config.yaml"


def _hc(doc: dict[str, Any]) -> dict[str, Any]:
    return next(c for c in doc["checks"] if c["name"] == "harness_configs")


@contextmanager
def _yaml_mode(monkeypatch, mode: str) -> Iterator[None]:
    with monkeypatch.context() as mp:
        if mode == "without_pyyaml":
            mp.setattr(connect, "_optional_pyyaml_load", no_pyyaml)
        yield


def test_pass2_h7_cli_exact_instance_boundary_and_malformed_undo_failure(tmp_path: Path, monkeypatch):
    """Pass 2 H7: `personal` must NOT match `personal-archive`; malformed JSON undo MUST report incomplete."""
    inst_short = tmp_path / "Brains" / "personal"
    inst_long = tmp_path / "Brains" / "personal-archive"
    fake_stdout = f"brill-brain-personal\n  command: /usr/local/bin/brill-brain\n  args: serve --instance {inst_long}\n"
    assert connect._stdout_owns_instance(fake_stdout, inst_short) is False
    assert connect._stdout_owns_instance(fake_stdout, inst_long) is True

    fake_home = tmp_path / "home"
    (fake_home / ".cursor").mkdir(parents=True)
    (fake_home / ".cursor" / "mcp.json").write_text("{malformed", encoding="utf-8")
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("PATH", "")
    store.init_instance(inst_short, name="personal")
    dummy_bin = tmp_path / "brill-brain"
    dummy_bin.write_text("#!/bin/sh\nexit 0\n")
    dummy_bin.chmod(0o755)
    rm = connect.connect_all(inst_short, targets=["cursor"], remove=True, dry_run=False, command=str(dummy_bin))
    assert rm["overall"] == "incomplete"


def test_pass2_h8_doctor_rejects_nonexistent_command_and_empty_codex_dir(tmp_path: Path, monkeypatch):
    """Pass 2 H8: nonexistent Cursor command fails doctor; empty ~/.codex dir does NOT pass as verified."""
    fake_home = tmp_path / "home"
    (fake_home / ".cursor").mkdir(parents=True)
    (fake_home / ".codex").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("PATH", "")

    inst = fake_home / "Brains" / "personal"
    store.init_instance(inst, name="personal")
    wrapper = make_cli_wrapper(tmp_path)

    (fake_home / ".cursor" / "mcp.json").write_text(_cursor_mcp("/nonexistent/path/brill-brain", inst), encoding="utf-8")
    d1 = doctor.run_doctor(inst, smoke=False, command=str(wrapper))
    assert d1["ok"] is False and d1["status"] == "incomplete"

    (fake_home / ".cursor" / "mcp.json").write_text(_cursor_mcp(str(wrapper), inst), encoding="utf-8")
    assert doctor.run_doctor(inst, smoke=False, command=str(wrapper))["status"] == "warn"


def test_pass3_h1_h2_m1_structured_ownership_spaces_commas_scopes_and_fail_closed(tmp_path: Path, monkeypatch):
    """Pass 3 H1, H2, M1: spaces/commas never collide; inspection errors fail closed on add/remove; Hermes ownership."""
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    for var in ("CODEX_HOME", "CLAUDE_CONFIG_DIR", "HERMES_HOME"):
        monkeypatch.delenv(var, raising=False)

    inst_base = fake_home / "Brains" / "personal"
    inst_space = fake_home / "Brains" / "personal archive"
    inst_comma = fake_home / "Brains" / "personal,archive"
    for p in (inst_base, inst_space, inst_comma):
        store.init_instance(p, name="personal")

    for other in (inst_space, inst_comma):
        fake_out = f"args: serve --instance {other.resolve()}\n"
        assert connect._stdout_owns_instance(fake_out, inst_base) is False
        assert connect._stdout_owns_instance(fake_out, other) is True

    wrapper = make_cli_wrapper(tmp_path)
    entry_base = connect.make_entry(inst_base, command=str(wrapper))

    (fake_home / ".codex").mkdir()
    (fake_home / ".codex" / "config.toml").write_text(_codex_toml(str(wrapper), inst_space), encoding="utf-8")
    assert connect._inspect_cli_registration("codex", None, entry_base).state == "other"

    (fake_home / ".claude.json").write_text(_cursor_mcp(str(wrapper), inst_space), encoding="utf-8")
    assert connect._inspect_cli_registration("claude", None, entry_base).state == "other"

    (fake_home / ".hermes").mkdir()
    hcfg = fake_home / ".hermes" / "config.yaml"
    hcfg.write_text("model:\n  default: test\nmcp_servers:\n  other_srv:\n    url: http://127.0.0.1:8799/mcp\n", encoding="utf-8")
    assert connect.connect_all(inst_space, targets=["hermes"], remove=False, dry_run=False, command=str(wrapper))["overall"] == "restart_required"
    assert connect._inspect_cli_registration("hermes", None, entry_base).state == "other"
    assert connect._inspect_cli_registration("hermes", None, connect.make_entry(inst_space, command=str(wrapper))).state == "owned"
    assert connect.connect_all(inst_base, targets=["hermes"], remove=True, dry_run=False, command=str(wrapper))["results"][0]["status"] == "unchanged"
    assert connect.connect_all(inst_space, targets=["hermes"], remove=True, dry_run=False, command=str(wrapper))["overall"] == "removed"
    final_yaml = hcfg.read_text(encoding="utf-8")
    assert "other_srv:" in final_yaml and "model:" in final_yaml and "brill-brain-personal" not in final_yaml

    stub_bin = tmp_path / "stub_bin"
    stub_bin.mkdir()
    for name, body in (
        ("codex", "#!/bin/sh\necho 'error: configuration file not found' >&2\nexit 1\n"),
        ("grok", "#!/bin/sh\necho 'error: unknown option --json' >&2\nexit 2\n"),
    ):
        p = stub_bin / name
        p.write_text(body)
        p.chmod(0o755)
    (fake_home / ".codex" / "config.toml").unlink()
    monkeypatch.setenv("PATH", f"{stub_bin}:/usr/bin:/bin")

    for remove in (True, False):
        res = connect.connect_all(inst_base, targets=["codex", "grok"], remove=remove, dry_run=False, command=str(wrapper))
        assert res["overall"] == "incomplete"
        assert all(r["status"] == "failed" for r in res["results"])


def test_pass3_h3_m8_doctor_rejects_fake_binary_disabled_t3_bad_codex_readonly_and_corrupt_sessions(tmp_path: Path, monkeypatch):
    """Pass 3 H3 & M8: fake binary symlink, disabled T3, bad Codex args, read-only DB, corrupt sessions DB."""
    fake_home = tmp_path / "home"
    (fake_home / ".cursor").mkdir(parents=True)
    (fake_home / ".t3" / "userdata").mkdir(parents=True)
    (fake_home / ".codex").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.setenv("PATH", "/usr/bin:/bin")

    inst = fake_home / "Brains" / "personal"
    store.init_instance(inst, name="personal")
    wrapper = make_cli_wrapper(tmp_path)

    sym_false = tmp_path / "sym-false"
    sym_false.symlink_to(shutil.which("false") or "/usr/bin/false")

    (fake_home / ".cursor" / "mcp.json").write_text(_cursor_mcp(str(sym_false), inst), encoding="utf-8")
    (fake_home / ".t3" / "userdata" / "settings.json").write_text(_t3_settings(str(wrapper), inst, enabled=False), encoding="utf-8")
    (fake_home / ".codex" / "config.toml").write_text(_codex_toml(str(wrapper), inst, subcmd="toc"), encoding="utf-8")

    doc = doctor.run_doctor(inst, smoke=False, command=str(wrapper))
    assert doc["ok"] is False
    hc = _hc(doc)
    assert hc["status"] == "fail" and all(k in hc["detail"] for k in ("cursor", "t3", "codex"))

    (fake_home / ".cursor" / "mcp.json").write_text(_cursor_mcp(str(wrapper), inst), encoding="utf-8")
    (fake_home / ".t3" / "userdata" / "settings.json").write_text(_t3_settings(str(wrapper), inst, enabled=True), encoding="utf-8")
    (fake_home / ".codex" / "config.toml").write_text(_codex_toml(str(wrapper), inst), encoding="utf-8")
    assert doctor.run_doctor(inst, smoke=False, command=str(wrapper))["status"] == "verified"

    (inst / "sessions.sqlite3").write_bytes(b"not a valid sqlite database at all")
    doc_corrupt = doctor.run_doctor(inst, smoke=False, command=str(wrapper))
    assert doc_corrupt["ok"] is False
    assert next(c for c in doc_corrupt["checks"] if c["name"] == "sessions_archive")["status"] == "fail"
    (inst / "sessions.sqlite3").unlink()

    db_file = inst / "brain.sqlite3"
    db_file.chmod(0o444)
    try:
        doc_ro = doctor.run_doctor(inst, smoke=False, command=str(wrapper))
        assert doc_ro["ok"] is False
        assert next(c for c in doc_ro["checks"] if c["name"] == "sqlite_writable")["status"] == "fail"
    finally:
        db_file.chmod(0o600)


def test_pass4_h1_m1_m2_m3_hermes_yaml_perms_undo_readback_and_doctor_env(tmp_path: Path, monkeypatch):
    """Pass 4 H1, M1, M2, M3: Hermes inline flow, quoted keys/perms, Codex post-remove readback, T3 broken env."""
    fake_home, inst, wrapper, hcfg = _setup_hermes_env(
        tmp_path, monkeypatch, ledger_name="alex-ledger", principal="Alex Rivera", python_shebang=False, set_hermes_home=True
    )

    inline_yaml = "mcp_servers: {existing: {command: /bin/echo}}\n"
    hcfg.write_text(inline_yaml, encoding="utf-8")
    hcfg.chmod(0o600)
    assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(wrapper))["overall"] == "incomplete"
    assert hcfg.read_text(encoding="utf-8") == inline_yaml
    assert stat.S_IMODE(hcfg.stat().st_mode) == 0o600

    quoted_yaml = '"mcp_servers":\n  other_srv:\n    url: http://127.0.0.1:8799/mcp\n'
    hcfg.write_text(quoted_yaml, encoding="utf-8")
    hcfg.chmod(0o600)
    assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(wrapper))["overall"] == "restart_required"
    assert stat.S_IMODE(hcfg.stat().st_mode) == 0o600
    parsed = connect._parse_hermes_mcp_servers(hcfg.read_text(encoding="utf-8"))
    assert "other_srv" in parsed and "brill-brain-alex-ledger" in parsed
    assert connect.connect_all(inst, targets=["hermes"], remove=True, dry_run=False, command=str(wrapper))["overall"] == "removed"
    assert stat.S_IMODE(hcfg.stat().st_mode) == 0o600
    parsed_after = connect._parse_hermes_mcp_servers(hcfg.read_text(encoding="utf-8"))
    assert "other_srv" in parsed_after and "brill-brain-alex-ledger" not in parsed_after
    hcfg.unlink()

    stub_bin = tmp_path / "stubs"
    stub_bin.mkdir()
    state_file = tmp_path / "codex_removed"
    (stub_bin / "codex").write_text(
        f"""#!/bin/sh
if [ "$1" = "mcp" ] && [ "$2" = "get" ]; then
  if [ -f "{state_file}" ]; then
    echo "corrupt unreadable config" >&2
    exit 1
  fi
  echo '{{"name":"brill-brain-alex-ledger","enabled":true,"transport":{{"type":"stdio","command":"{wrapper}","args":["serve","--instance","{inst.resolve()}"]}}}}'
  exit 0
fi
if [ "$1" = "mcp" ] && [ "$2" = "remove" ]; then
  touch "{state_file}"
  exit 0
fi
exit 0
""",
        encoding="utf-8",
    )
    (stub_bin / "codex").chmod(0o755)
    monkeypatch.setenv("PATH", f"{stub_bin}:/usr/bin:/bin")
    rm_m2 = connect.connect_all(inst, targets=["codex"], remove=True, dry_run=False, command=str(wrapper))
    assert rm_m2["overall"] == "incomplete" and rm_m2["results"][0]["status"] == "failed"

    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    (fake_home / ".t3" / "userdata").mkdir(parents=True)
    (fake_home / ".t3" / "userdata" / "settings.json").write_text(
        _t3_settings(str(wrapper), inst, name="brill-brain-alex-ledger", env={"PYTHONHOME": "/nonexistent/broken/pythonhome"}),
        encoding="utf-8",
    )
    doc_env = doctor.run_doctor(inst, smoke=False, command=str(wrapper))
    assert doc_env["ok"] is False
    hc = _hc(doc_env)
    assert hc["status"] == "fail" and "t3" in hc["detail"]


def test_pass5_h1_and_low_hermes_yaml_document_boundary_and_comments(tmp_path: Path, monkeypatch):
    """Pass 5 H1 + Low: reject root JSON/flow YAML and merges; support `mcp_servers: # available tools`."""
    _, inst, wrapper, hcfg = _setup_hermes_env(
        tmp_path, monkeypatch, ledger_name="alex-ledger", principal="Alex Rivera", python_shebang=False, set_hermes_home=True
    )

    for bad in (
        '{"mcp_servers":{"keep":{"command":"/bin/echo"}}}\n',
        "defaults: &d\n  mcp_servers:\n    keep:\n      command: /bin/echo\n<<: *d\n",
    ):
        hcfg.write_text(bad, encoding="utf-8")
        assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(wrapper))["overall"] == "incomplete"
        assert hcfg.read_text(encoding="utf-8") == bad

    hcfg.write_text("mcp_servers: # available tools\n  keep:\n    url: http://127.0.0.1:8799/mcp\n", encoding="utf-8")
    assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(wrapper))["overall"] == "restart_required"
    doc = doctor.run_doctor(inst, smoke=False, command=str(wrapper))
    assert doc["ok"] is True and doc["status"] == "verified"
    assert connect.connect_all(inst, targets=["hermes"], remove=True, dry_run=False, command=str(wrapper))["overall"] == "removed"
    parsed_after = connect._parse_hermes_mcp_servers(hcfg.read_text(encoding="utf-8"))
    assert "keep" in parsed_after and "brill-brain-alex-ledger" not in parsed_after


def test_pass5_m3_doctor_resolves_command_under_effective_env_and_cwd(tmp_path: Path, monkeypatch):
    """Pass 5 M3: bare `brill-brain` with restricted PATH and relative `./brill-brain` with different cwd MUST fail doctor."""
    fake_home = tmp_path / "home"
    (fake_home / ".cursor").mkdir(parents=True)
    (fake_home / ".t3" / "userdata").mkdir(parents=True)
    other_cwd = tmp_path / "other_cwd"
    other_cwd.mkdir()
    bin_dir = tmp_path / "bin_dir"
    bin_dir.mkdir()
    wrapper = make_cli_wrapper(bin_dir)

    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("PATH", f"{bin_dir}:/usr/bin:/bin")
    monkeypatch.chdir(bin_dir)

    inst = fake_home / "Brains" / "alex-ledger"
    store.init_instance(inst, name="alex-ledger")
    (fake_home / ".cursor" / "mcp.json").write_text(
        _cursor_mcp("brill-brain", inst, name="brill-brain-alex-ledger", env={"PATH": "/usr/bin:/bin"}),
        encoding="utf-8",
    )
    (fake_home / ".t3" / "userdata" / "settings.json").write_text(
        _t3_settings("./brill-brain", inst, name="brill-brain-alex-ledger", cwd=str(other_cwd)),
        encoding="utf-8",
    )
    doc = doctor.run_doctor(inst, smoke=False, command=str(wrapper))
    assert doc["ok"] is False
    hc = _hc(doc)
    assert hc["status"] == "fail" and "cursor" in hc["detail"] and "t3" in hc["detail"]


def test_pass6_h1_hermes_bom_indented_json_doc_marker_unindented_lists_and_comment(tmp_path: Path, monkeypatch):
    """Pass 6 H1 + M + L: reject indented JSON / `--- {...}`; handle UTF-8 BOM, unindented lists, comment on undo."""
    _, inst, wrapper, hcfg = _setup_hermes_env(
        tmp_path, monkeypatch, ledger_name="alex-ledger", principal="Alex Rivera", python_shebang=False, set_hermes_home=True
    )

    for bad in (
        '  {"mcp_servers":{"keep":{"command":"/bin/echo"}}}\n',
        '--- {"mcp_servers":{"keep":{"command":"/bin/echo"}}}\n',
    ):
        hcfg.write_text(bad, encoding="utf-8")
        assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(wrapper))["overall"] == "incomplete", f"must reject {bad!r}"
        assert hcfg.read_text(encoding="utf-8") == bad

    hcfg.write_text("\ufeffmcp_servers:\n  keep:\n    url: http://127.0.0.1:8799/mcp\n", encoding="utf-8")
    assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(wrapper))["overall"] == "restart_required"
    assert set(connect._parse_hermes_mcp_servers(hcfg.read_text(encoding="utf-8")).keys()) == {"keep", "brill-brain-alex-ledger"}
    assert connect.connect_all(inst, targets=["hermes"], remove=True, dry_run=False, command=str(wrapper))["overall"] == "removed"
    assert set(connect._parse_hermes_mcp_servers(hcfg.read_text(encoding="utf-8")).keys()) == {"keep"}

    hcfg.write_text("toolsets:\n- terminal\n- file\nmcp_servers:\n  keep:\n    url: http://127.0.0.1:8799/mcp\n", encoding="utf-8")
    assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(wrapper))["overall"] == "restart_required"
    assert doctor.run_doctor(inst, smoke=False, command=str(wrapper))["status"] == "verified"
    assert connect.connect_all(inst, targets=["hermes"], remove=True, dry_run=False, command=str(wrapper))["overall"] == "removed"
    assert "- terminal\n- file" in hcfg.read_text(encoding="utf-8")

    hcfg.write_text("mcp_servers: # available tools\n", encoding="utf-8")
    assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(wrapper))["overall"] == "restart_required"
    assert connect.connect_all(inst, targets=["hermes"], remove=True, dry_run=False, command=str(wrapper))["overall"] == "removed"
    assert "# available tools" in hcfg.read_text(encoding="utf-8")


def test_pass6_m3_relative_path_resolved_against_registered_cwd(tmp_path: Path, monkeypatch):
    """Pass 6 M3: relative PATH resolved against registered cwd passes doctor from another directory."""
    fake_home = tmp_path / "home"
    (fake_home / ".t3" / "userdata").mkdir(parents=True)
    reg_cwd = tmp_path / "app_root"
    (reg_cwd / "bin").mkdir(parents=True)
    wrapper = make_cli_wrapper(reg_cwd / "bin")
    other_dir = tmp_path / "elsewhere"
    other_dir.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    monkeypatch.chdir(other_dir)

    inst = fake_home / "Brains" / "alex-ledger"
    store.init_instance(inst, name="alex-ledger")
    (fake_home / ".t3" / "userdata" / "settings.json").write_text(
        _t3_settings("brill-brain", inst, name="brill-brain-alex-ledger", env={"PATH": "bin:/usr/bin:/bin"}, cwd=str(reg_cwd)),
        encoding="utf-8",
    )
    doc = doctor.run_doctor(inst, smoke=False, command=str(wrapper))
    assert doc["ok"] is True and doc["status"] == "verified", doc


def test_pass7_m1_l1_l2_hermes_strict_booleans_reconnect_comment_and_keep_chomping(tmp_path: Path, monkeypatch):
    """Pass 7 M1, L1, L2: strict YAML booleans (`off`/`no`), repeated comment preservation, trailing `|+`."""
    _, inst, wrapper, hcfg = _setup_hermes_env(
        tmp_path, monkeypatch, ledger_name="alex-ledger", principal="Alex Rivera", python_shebang=False, set_hermes_home=True
    )

    for bad_bool in ("off", "no"):
        yaml_txt = (
            f"mcp_servers:\n  brill-brain-alex-ledger:\n    command: {wrapper}\n"
            f'    args:\n      - serve\n      - --instance\n      - "{inst.resolve()}"\n'
            f"    enabled: {bad_bool}\n"
        )
        hcfg.write_text(yaml_txt, encoding="utf-8")
        assert doctor.run_doctor(inst, smoke=False, command=str(wrapper))["ok"] is False
        assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(wrapper))["overall"] == "incomplete"
        with _yaml_mode(monkeypatch, "without_pyyaml"):
            assert doctor.run_doctor(inst, smoke=False, command=str(wrapper))["ok"] is False

    hcfg.write_text("mcp_servers: # available tools\n", encoding="utf-8")
    for cycle in range(2):
        assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(wrapper))["overall"] == "restart_required"
        assert connect.connect_all(inst, targets=["hermes"], remove=True, dry_run=False, command=str(wrapper))["overall"] == "removed"
        assert "# available tools" in hcfg.read_text(encoding="utf-8"), f"comment lost on cycle {cycle + 1}"

    chomp_yaml = "system_prompt: |+\n  Keep trailing newline\n"
    hcfg.write_text(chomp_yaml, encoding="utf-8")
    with _yaml_mode(monkeypatch, "without_pyyaml"):
        assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(wrapper))["overall"] == "incomplete"
        assert hcfg.read_text(encoding="utf-8") == chomp_yaml


def test_pass8_h1_hermes_nested_options_cannot_override_args_or_enabled(tmp_path: Path, monkeypatch) -> None:
    """Pass 8 H1: Nested `options.args` or `options.enabled` must NEVER shadow direct server properties."""
    home, inst_cur, cli, hcfg = _setup_hermes_env(tmp_path, monkeypatch)
    inst_other = (home / "Brains" / "other-ledger").resolve()
    store.init_instance(inst_other, name="other-ledger", principal="Alex")

    nested_shadow_yaml = hermes_cfg_yaml(
        cli,
        inst_other,
        enabled=False,
        header="",
        extra_lines=(
            "    options:",
            "      args:",
            "        - serve",
            "        - --instance",
            f"        - {json.dumps(str(inst_cur))}",
            "      enabled: true",
            "  remote_http:",
            "    url: https://example.test/mcp",
            "    headers:",
            "      Authorization: Bearer synthetic-header-token",
            "    enabled: true",
        ),
    ).lstrip("\n")
    disabled_shadow_yaml = hermes_cfg_yaml(
        cli, inst_cur, enabled=False, header="", extra_lines=("    options:", "      enabled: true")
    ).lstrip("\n")
    unrelated_headers_yaml = (
        "mcp_servers:\n  remote_http:\n    url: https://example.test/mcp\n"
        "    headers:\n      Authorization: Bearer synthetic-header-token\n    enabled: true\n"
    )

    for mode in ("with_pyyaml", "without_pyyaml"):
        with _yaml_mode(monkeypatch, mode):
            hcfg.write_text(nested_shadow_yaml, encoding="utf-8")
            doc = doctor.run_doctor(inst_cur, smoke=False)
            assert doc["status"] != "verified", (mode, doc)
            hc = _hc(doc)
            assert hc["status"] in ("warn", "fail") and "mismatch" in hc["detail"] and str(inst_other) in hc["detail"]

            conn = connect.connect_all(inst_cur, targets=["hermes"], remove=False, dry_run=False, command=str(cli))
            assert conn["results"][0]["status"] == "conflict" and hcfg.read_text(encoding="utf-8") == nested_shadow_yaml
            und = connect.connect_all(inst_cur, targets=["hermes"], remove=True, dry_run=False, command=str(cli))
            assert und["results"][0]["status"] == "unchanged" and hcfg.read_text(encoding="utf-8") == nested_shadow_yaml

            hcfg.write_text(disabled_shadow_yaml, encoding="utf-8")
            hc2 = _hc(doctor.run_doctor(inst_cur, smoke=False))
            assert hc2["status"] == "fail" and "disabled" in hc2["detail"]
            assert connect.connect_all(inst_cur, targets=["hermes"], remove=False, dry_run=True, command=str(cli))["results"][0]["status"] == "planned"

            hcfg.write_text(unrelated_headers_yaml, encoding="utf-8")
            assert connect.connect_all(inst_cur, targets=["hermes"], remove=False, dry_run=False, command=str(cli))["overall"] == "restart_required"
            assert "synthetic-header-token" in hcfg.read_text(encoding="utf-8")
            assert connect.connect_all(inst_cur, targets=["hermes"], remove=True, dry_run=False, command=str(cli))["overall"] == "removed"
            assert "synthetic-header-token" in hcfg.read_text(encoding="utf-8")


def test_pass8_h2_yaml_diagnostics_never_disclose_unrelated_env_values(tmp_path: Path, monkeypatch) -> None:
    """Pass 8 H2: Unrelated server env mappings never disclose env values in diagnostics."""
    home, inst, cli, hcfg = _setup_hermes_env(tmp_path, monkeypatch)

    hcfg.write_text("mcp_servers:\n  keep:\n    command: /bin/echo\n    env:\n      LABEL: SampleText28\n      RETRIES: 3\n", encoding="utf-8")
    c_num = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))
    assert c_num["overall"] == "restart_required" and "SampleText28" not in json.dumps(c_num)

    divergent = "mcp_servers:\n  keep:\n    command: /bin/echo\n    env:\n      LABEL: SampleText28\n      WHEN: 2026-01-01\n"
    hcfg.write_text(divergent, encoding="utf-8")
    prev = setup_cmd.run_setup(base_dir=home / "Brains", name="my-ledger", principal="Alex", yes=False, targets=["hermes"], command=str(cli))
    conn = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))
    doc = doctor.run_doctor(inst, smoke=False)
    und = connect.connect_all(inst, targets=["hermes"], remove=True, dry_run=False, command=str(cli))
    for label, payload in (("preview", prev), ("connect", conn), ("doctor", doc), ("undo", und)):
        blob = json.dumps(payload)
        assert "SampleText28" not in blob and "2026-01-01" not in blob, (label, blob)
    assert hcfg.read_text(encoding="utf-8") == divergent
    assert conn["results"][0]["status"] == "incomplete" and "WHEN" in conn["results"][0]["message"]


def test_pass8_m2_strict_yaml_booleans_nonstring_keys_and_env_validation(tmp_path: Path, monkeypatch) -> None:
    """Pass 8 M2: Quoted booleans rejected; unquoted `on:` key never crashes sorted(); invalid env never verified."""
    _, inst, cli, hcfg = _setup_hermes_env(tmp_path, monkeypatch)
    base_no_en = (
        f"mcp_servers:\n  brill-brain-my-ledger:\n    command: {json.dumps(str(cli))}\n"
        f"    args:\n      - serve\n      - --instance\n      - {json.dumps(str(inst))}\n"
    )

    for mode in ("with_pyyaml", "without_pyyaml"):
        with _yaml_mode(monkeypatch, mode):
            for bad_bool in ('    enabled: "true"\n', "    enabled: 'true'\n", '    disabled: "false"\n', "    enabled: True\n"):
                bad_yaml = base_no_en + bad_bool
                hcfg.write_text(bad_yaml, encoding="utf-8")
                assert _hc(doctor.run_doctor(inst, smoke=False))["status"] == "fail", (mode, bad_bool)
                assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))["results"][0]["status"] == "incomplete"
                assert hcfg.read_text(encoding="utf-8") == bad_yaml

            bool_key_yaml = (
                "mcp_servers:\n  on:\n    command: /bin/echo\n"
                + base_no_en.removeprefix("mcp_servers:\n")
                + "    enabled: true\n"
            )
            hcfg.write_text(bool_key_yaml, encoding="utf-8")
            assert _hc(doctor.run_doctor(inst, smoke=False))["status"] == "fail"
            assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))["results"][0]["status"] == "incomplete"
            assert connect.connect_all(inst, targets=["hermes"], remove=True, dry_run=False, command=str(cli))["results"][0]["status"] == "incomplete"
            assert hcfg.read_text(encoding="utf-8") == bool_key_yaml

            for env_block in ('    env: {"LIMIT": 4}\n', "    env:\n      LIMIT: 4\n"):
                hcfg.write_text(base_no_en + "    enabled: true\n" + env_block, encoding="utf-8")
                assert _hc(doctor.run_doctor(inst, smoke=False))["status"] == "fail"
                assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=True, command=str(cli))["results"][0]["status"] == "planned"
                assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))["results"][0]["status"] == "restart_required"
                assert doctor.run_doctor(inst, smoke=False)["status"] == "verified"


def test_pass8_l2_trailing_block_scalars_and_trailing_newlines_preserved(tmp_path: Path, monkeypatch) -> None:
    """Pass 8 L2: Keep-chomping/clip-no-EOF block scalars rejected; trailing newlines & footers preserved."""
    _, inst, cli, hcfg = _setup_hermes_env(tmp_path, monkeypatch)
    unsafe_docs = [
        "system_prompt: |2+\n  hello",
        "system_prompt: >2+\n  hello",
        "system_prompt: |2+\n  hello\n",
        "items:\n  - |+\n    hello\n",
        "items:\n  - |2+\n    hello",
        "items:\n  - >2+\n    hello\n",
        "items:\n  - note: |2+\n      hello\n",
        "system_prompt: |\n  hello",
        "items:\n  - >2\n    hello",
    ]
    trailing_nl_doc = "model: default\nmcp_servers: {} # tools\n# footer note\n\n\n"
    inline_closed_doc = "mcp_servers:\n  brill-brain-my-ledger: {}\n    command: /bin/echo\n"

    for mode in ("with_pyyaml", "without_pyyaml"):
        with _yaml_mode(monkeypatch, mode):
            for doc_text in unsafe_docs:
                hcfg.write_text(doc_text, encoding="utf-8")
                assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))["results"][0]["status"] == "incomplete"
                assert hcfg.read_text(encoding="utf-8") == doc_text

            hcfg.write_text(trailing_nl_doc, encoding="utf-8")
            assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))["overall"] == "restart_required"
            assert hcfg.read_text(encoding="utf-8").endswith("# footer note\n\n\n")
            assert connect.connect_all(inst, targets=["hermes"], remove=True, dry_run=False, command=str(cli))["overall"] == "removed"
            assert hcfg.read_text(encoding="utf-8") == trailing_nl_doc

            hcfg.write_text(inline_closed_doc, encoding="utf-8")
            assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))["results"][0]["status"] == "incomplete"
            assert hcfg.read_text(encoding="utf-8") == inline_closed_doc


def test_pass9_m1_reconnect_preserves_valid_hermes_settings_and_repairs_surgically(tmp_path: Path, monkeypatch) -> None:
    """Pass 9 M1 (+ Pass 10 M1 inline flow): Valid env/cwd/timeout stay byte-identical; broken fields repair surgically."""
    home, inst, cli, hcfg = _setup_hermes_env(tmp_path, monkeypatch)
    workdir = tmp_path / "existing-workdir"
    workdir.mkdir()

    valid_custom = hermes_cfg_yaml(
        cli, inst, extra_lines=("    env:", '      LANG: "en_US.UTF-8"', f"    cwd: {json.dumps(str(workdir))}", "    timeout: 90")
    )
    broken_env = hermes_cfg_yaml(
        cli, inst, extra_lines=('    env: {"LIMIT": 4}', f"    cwd: {json.dumps(str(workdir))}", "    timeout: 90")
    )
    inline_flow = hermes_cfg_yaml(
        cli, inst, extra_lines=('    env: {LANG: "en_US.UTF-8"}', f"    cwd: {json.dumps(str(workdir))}", "    timeout: 90")
    )

    for mode in ("with_pyyaml", "without_pyyaml"):
        with _yaml_mode(monkeypatch, mode):
            hcfg.write_text(valid_custom, encoding="utf-8")
            assert doctor.run_doctor(inst, smoke=False)["status"] == "verified"
            prev = setup_cmd.run_setup(base_dir=home / "Brains", name="my-ledger", principal="Alex", yes=False, targets=["hermes"], command=str(cli))
            assert prev["applied"] is False and prev["plan"]["planned_config_changes"][0]["status"] == "verified"
            conn = connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))
            assert conn["overall"] == "verified" and conn["results"][0]["status"] == "verified"
            assert hcfg.read_text(encoding="utf-8") == valid_custom

            hcfg.write_text(valid_custom.replace("    enabled: true\n", "    enabled: false\n"), encoding="utf-8")
            assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))["results"][0]["status"] == "restart_required"
            after_en = hcfg.read_text(encoding="utf-8")
            assert 'LANG: "en_US.UTF-8"' in after_en and str(workdir) in after_en and "timeout: 90" in after_en
            assert doctor.run_doctor(inst, smoke=False)["status"] == "verified"

            hcfg.write_text(broken_env, encoding="utf-8")
            assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))["results"][0]["status"] == "restart_required"
            after_env = hcfg.read_text(encoding="utf-8")
            assert "LIMIT" not in after_env and str(workdir) in after_env and "timeout: 90" in after_env
            assert doctor.run_doctor(inst, smoke=False)["status"] == "verified"

            hcfg.write_text(inline_flow, encoding="utf-8")
            assert doctor.run_doctor(inst, smoke=False)["status"] == "verified"
            assert setup_cmd.run_setup(base_dir=home / "Brains", name="my-ledger", principal="Alex", yes=False, targets=["hermes"], command=str(cli))["plan"]["planned_config_changes"][0]["status"] == "verified"
            assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))["overall"] == "verified"
            assert hcfg.read_text(encoding="utf-8") == inline_flow

            hcfg.write_text(inline_flow.replace("    enabled: true\n", "    enabled: false\n"), encoding="utf-8")
            assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))["results"][0]["status"] == "restart_required"
            after_flow = hcfg.read_text(encoding="utf-8")
            assert 'env: {LANG: "en_US.UTF-8"}' in after_flow and str(workdir) in after_flow and "timeout: 90" in after_flow
            assert doctor.run_doctor(inst, smoke=False)["status"] == "verified"

            for bad_flow in ('    env: {SECRET_GUARD: SampleSecret99, LIMIT: 010}\n', '    env: {on: "1"}\n'):
                bad_doc = inline_flow.replace('    env: {LANG: "en_US.UTF-8"}\n', bad_flow)
                hcfg.write_text(bad_doc, encoding="utf-8")
                d_bad = doctor.run_doctor(inst, smoke=False)
                assert d_bad["status"] == "incomplete" and "SampleSecret99" not in json.dumps(d_bad)
                assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))["results"][0]["status"] == "incomplete"
                assert hcfg.read_text(encoding="utf-8") == bad_doc


def test_pass9_m2_stdlib_and_pyyaml_both_reject_ambiguous_unquoted_env_scalars(tmp_path: Path, monkeypatch) -> None:
    """Pass 9 M2: Both stdlib-only and PyYAML reject ambiguous unquoted YAML 1.1 scalars without value disclosure."""
    _, inst, cli, hcfg = _setup_hermes_env(tmp_path, monkeypatch)
    ambiguous = [
        ("010", "octal"), ("2026-01-01", "iso-date"), ("2026-01-01T10:20:30Z", "iso-ts"),
        ("1:30", "sexagesimal"), (".inf", "special-float"), ("1_000", "underscored-int"),
    ]
    quoted_ok = hermes_cfg_yaml(cli, inst, header="", extra_lines=("    env:", '      OCT_STR: "010"', '      DATE_STR: "2026-01-01"')).lstrip("\n")

    for mode in ("with_pyyaml", "without_pyyaml"):
        with _yaml_mode(monkeypatch, mode):
            for raw_val, label in ambiguous:
                bad_yaml = hermes_cfg_yaml(
                    cli, inst, header="", extra_lines=("    env:", "      SECRET_GUARD: SampleSecret99", f"      LIMIT: {raw_val}")
                ).lstrip("\n")
                hcfg.write_text(bad_yaml, encoding="utf-8")
                doc = doctor.run_doctor(inst, smoke=False)
                assert doc["status"] == "incomplete" and _hc(doc)["status"] == "fail", (mode, label, doc)
                blob = json.dumps(doc)
                assert "SampleSecret99" not in blob and raw_val not in blob, (mode, label)
            hcfg.write_text(quoted_ok, encoding="utf-8")
            assert doctor.run_doctor(inst, smoke=False)["status"] == "verified", mode


def test_pass9_l1_footer_and_trailing_newlines_preserved_without_existing_mcp_section(tmp_path: Path, monkeypatch) -> None:
    """Pass 9 L1: Insert new `mcp_servers:` before root footer comments and trailing blank lines."""
    _, inst, cli, hcfg = _setup_hermes_env(tmp_path, monkeypatch)
    for mode in ("with_pyyaml", "without_pyyaml"):
        with _yaml_mode(monkeypatch, mode):
            hcfg.write_text("model: default\n# root footer\n\n\n", encoding="utf-8")
            assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))["overall"] == "restart_required"
            after_add = hcfg.read_text(encoding="utf-8")
            assert after_add.endswith("# root footer\n\n\n") and after_add.index("mcp_servers:") < after_add.index("# root footer")
            assert connect.connect_all(inst, targets=["hermes"], remove=True, dry_run=False, command=str(cli))["overall"] == "removed"
            assert hcfg.read_text(encoding="utf-8") == "model: default\nmcp_servers: {}\n# root footer\n\n\n"

            hcfg.write_text("# header comment\n", encoding="utf-8")
            assert connect.connect_all(inst, targets=["hermes"], remove=False, dry_run=False, command=str(cli))["overall"] == "restart_required"
            assert hcfg.read_text(encoding="utf-8").startswith("# header comment\nmcp_servers:\n")
