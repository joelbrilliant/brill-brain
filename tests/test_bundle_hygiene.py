"""Phase 4 tests: B3 2-file SHA256SUMS check, B4/H9/M5 hygiene allowlist & empty-scan guard, H6 zero-side-effect preview."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bundle  # noqa: E402
import hygiene_check  # noqa: E402


def test_b3_documented_two_file_download_checksum_passes(tmp_path: Path):
    """B3 regression: downloading ONLY install-brill-brain-*.sh and SHA256SUMS must pass shasum/sha256sum -c."""
    dist = tmp_path / "dist"
    res = bundle.build(dist, engine=ROOT)
    inst_sh = Path(res["installer"])
    sums_file = Path(res["checksums"])

    # Copy ONLY the exact 2 files AGENT-INSTALL.md downloads!
    dl = tmp_path / "downloads"
    dl.mkdir()
    shutil.copy2(inst_sh, dl / inst_sh.name)
    shutil.copy2(sums_file, dl / "SHA256SUMS")

    checker = ["shasum", "-a", "256", "-c", "SHA256SUMS"] if shutil.which("shasum") else ["sha256sum", "-c", "SHA256SUMS"]
    proc = subprocess.run(checker, cwd=str(dl), capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"STDOUT: {proc.stdout}\nSTDERR: {proc.stderr}"
    assert f"{inst_sh.name}: OK" in proc.stdout


def test_b4_h9_m5_allowlist_hygiene_and_scratch_scan(tmp_path: Path):
    """B4, H9 & M5 regressions: untracked .sqlite3 never packaged; wheel with .sqlite3 rejected; .scratch scan works; 0-file scan fails."""
    # H9: Copy repo into a scratch folder and plant an untracked .sqlite3 inside src/brill_brain/
    scratch_copy = tmp_path / ".scratch" / "repo-copy"
    shutil.copytree(ROOT, scratch_copy, ignore=shutil.ignore_patterns(".git", ".scratch", ".pytest_cache", "__pycache__"))
    stray_db = scratch_copy / "src" / "brill_brain" / "stray_leak.sqlite3"
    stray_db.write_bytes(b"SQLite format 3\x00dummy")

    dist = tmp_path / "dist"
    res = bundle.build(dist, engine=scratch_copy)
    whl = Path(res["wheel"])
    inst_sh = Path(res["installer"])

    # Explicit allowlist MUST exclude stray_leak.sqlite3 from the wheel, and METADATA MUST advertise [potion] & [semantic]!
    with zipfile.ZipFile(whl, "r") as zf:
        names = set(zf.namelist())
        meta_name = next(n for n in names if n.endswith(".dist-info/METADATA"))
        meta_text = zf.read(meta_name).decode("utf-8")
    assert "brill_brain/stray_leak.sqlite3" not in names
    assert "Provides-Extra: potion\n" in meta_text
    assert 'Requires-Dist: numpy>=1.26; extra == "potion"\n' in meta_text
    assert "Provides-Extra: semantic\n" in meta_text

    # If someone tampers a wheel to inject a .sqlite3 file, hygiene_check MUST reject it!
    bad_whl = tmp_path / "tampered.whl"
    shutil.copy2(whl, bad_whl)
    with zipfile.ZipFile(bad_whl, "a") as zf:
        zf.writestr("brill_brain/leak.sqlite3", b"SQLite format 3\x00")
    _, wf_bad = hygiene_check.scan_wheel(bad_whl, [])
    assert any(f["kind"] == "unexpected_wheel_member" for f in wf_bad)

    # M5: Scanning a clean repo located INSIDE a `.scratch/` parent path MUST scan >0 files (not skip everything!)
    stray_db.unlink()
    checked, findings = hygiene_check.scan_tree(scratch_copy, [])
    assert checked >= 25
    assert findings == []

    # M5: Empty directory scan MUST exit nonzero
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    p_empty = subprocess.run([sys.executable, str(ROOT / "tools" / "hygiene_check.py"), "--root", str(empty_dir)], capture_output=True, text=True)
    assert p_empty.returncode == 1
    assert json.loads(p_empty.stdout)["ok"] is False

    # Full scan of real repo + wheel + installer MUST scan ALL tracked files including tools/hygiene_check.py!
    p_ok = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "hygiene_check.py"), "--wheel", str(whl), "--installer", str(inst_sh)],
        capture_output=True, text=True,
    )
    assert p_ok.returncode == 0, p_ok.stdout
    rep = json.loads(p_ok.stdout)
    assert rep["ok"] is True
    assert rep["tree_files_scanned"] >= 30


def test_h6_preview_installs_zero_files_and_apply_installs_offline(tmp_path: Path):
    """H6 regression: running installer without --yes installs NOTHING to ~/.local or ~/Brains."""
    dist = tmp_path / "dist"
    res = bundle.build(dist, engine=ROOT)
    inst_sh = Path(res["installer"])

    clean_home = tmp_path / "clean_home"
    (clean_home / ".cursor").mkdir(parents=True)
    (clean_home / ".gemini" / "config").mkdir(parents=True)

    py_bin = str(Path(sys.executable).parent)
    env = {
        "HOME": str(clean_home),
        "XDG_DATA_HOME": str(clean_home / ".local" / "share"),
        "PATH": f"{py_bin}:/usr/bin:/bin",
        "TERM": "dumb",
    }

    # Step 1: Preview without --yes -> creates NOTHING anywhere in HOME!
    p_plan = subprocess.run(
        ["sh", str(inst_sh), "--principal", "Morgan Taylor"],
        env=env, capture_output=True, text=True, check=False,
    )
    assert p_plan.returncode == 0, p_plan.stderr
    assert '"status": "approval_required"' in p_plan.stdout
    assert '"planned_config_changes"' in p_plan.stdout
    assert not (clean_home / "Brains").exists()
    assert not (clean_home / ".local").exists()

    # Step 2: Apply with --yes -> installs offline, connects harnesses, passes doctor --smoke!
    p_run = subprocess.run(
        ["sh", str(inst_sh), "--yes", "--principal", "Morgan Taylor"],
        env=env, capture_output=True, text=True, check=False,
    )
    assert p_run.returncode == 0, f"STDOUT:\n{p_run.stdout}\nSTDERR:\n{p_run.stderr}"
    assert '"status": "restart_required"' in p_run.stdout

    bin_path = clean_home / ".local" / "bin" / "brill-brain"
    assert bin_path.is_file()

    p_doc = subprocess.run(
        [str(bin_path), "doctor", "--smoke", "--instance", str(clean_home / "Brains" / "morgan-ledger")],
        env=env, capture_output=True, text=True, check=False,
    )
    assert p_doc.returncode == 0, p_doc.stderr
    doc_json = json.loads(p_doc.stdout)
    assert doc_json["ok"] is True
    assert doc_json["status"] == "verified"

    # Tampered installer MUST refuse before unpacking
    bad = tmp_path / "corrupt.sh"
    data = bytearray(inst_sh.read_bytes())
    data[-10] ^= 0xFF
    bad.write_bytes(bytes(data))
    bad.chmod(0o755)
    p_bad = subprocess.run(["sh", str(bad), "--yes", "--no-connect"], capture_output=True, text=True)
    assert p_bad.returncode != 0
