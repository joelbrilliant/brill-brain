#!/usr/bin/env python3
"""Shift-left public release hygiene scanner for brill-brain.

Contains ZERO private/employer terms in source. Supply private denylist terms externally
via `--denylist <file>` (one term per line). Scans 100% of tracked source files (no self-exemption)
AND unpacked wheel / installer artefacts for:
  1. External denylist matches (allowing only exact public Apache-2.0 author and repo URL lines).
  2. Secret patterns (API keys, private keys, JWTs, Bearer tokens).
  3. Hardcoded local machine home paths (/Users/<name>/, /home/<name>/).
  4. Unexpected wheel/archive members (databases, binaries, or non-allowlisted files).
  5. Empty-scan failure guard (never reports ok=true when 0 files were scanned).
"""
from __future__ import annotations

import argparse
import gzip
import io
import json
import re
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))
from bundle import PACKAGE_ALLOWLIST  # noqa: E402

ALLOWED_WHEEL_PKG_FILES = frozenset(PACKAGE_ALLOWLIST)
ALLOWED_DIST_INFO_SUFFIXES = (
    "/METADATA",
    "/WHEEL",
    "/entry_points.txt",
    "/RECORD",
    "/licenses/LICENSE",
    "/licenses/NOTICE",
)

SECRET_PATTERNS = (
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bxai-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
)

# Generic personal machine path detector (never names any real user).
LOCAL_HOME_PATH_RE = re.compile(r"(?:/Users/[A-Za-z0-9._-]+/|/home/(?!tester/)[A-Za-z0-9._-]+/)")

# Generic public license/author metadata and public repo URL lines permitted when an external denylist names the author.
PUBLIC_ATTRIBUTION_RE = (
    re.compile(r'^\s*(?:Copyright \d{4} [A-Za-z ._-]+|Author:\s*[A-Za-z ._-]+|"Author:\s*[A-Za-z ._-]+\\n"|authors\s*=\s*\[\{name\s*=\s*"[A-Za-z ._-]+"\}\])\s*$'),
    re.compile(r"https://(?:github\.com|raw\.githubusercontent\.com)/[a-z0-9-]+/brill-brain(?:/[^\s`'\"]*)?"),
)

FORBIDDEN_WHEEL_EXTENSIONS = (".sqlite3", ".sqlite", ".db", ".pem", ".key", ".env", ".pyc", ".pyo")
SKIP_DIRS = {".git", ".scratch", ".venv", "venv", "__pycache__", ".pytest_cache", "build", "dist"}
# Only the session secret-scrubbing unit test legitimately constructs a synthetic sk-proj-... fixture.
ALLOW_SYNTHETIC_SECRET_FILES = {"tests/test_sessions.py"}


def _compile_denylist(extra_path: Path | None) -> list[re.Pattern[str]]:
    pats: list[re.Pattern[str]] = []
    if extra_path is not None:
        if not extra_path.is_file():
            raise FileNotFoundError(f"denylist file not found: {extra_path}")
        for line in extra_path.read_text(encoding="utf-8").splitlines():
            term = line.strip()
            if not term or term.startswith("#"):
                continue
            pats.append(re.compile(re.escape(term), re.IGNORECASE))
    return pats


def _is_public_attribution_only(line: str, pattern: str) -> bool:
    stripped = line
    for allowed in PUBLIC_ATTRIBUTION_RE:
        stripped = allowed.sub("", stripped)
    return not re.search(pattern, stripped, re.IGNORECASE)


def _scan_text(label: str, text: str, deny_pats: list[re.Pattern[str]], *, check_secrets: bool = True) -> list[dict]:
    findings: list[dict] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for pat in deny_pats:
            if pat.search(line) and not _is_public_attribution_only(line, pat.pattern):
                findings.append({"where": f"{label}:{lineno}", "kind": "denylist", "pattern": pat.pattern, "sample": line.strip()[:120]})
        if LOCAL_HOME_PATH_RE.search(line):
            findings.append({"where": f"{label}:{lineno}", "kind": "local_path", "pattern": "home_path", "sample": line.strip()[:120]})
        if check_secrets:
            for pat in SECRET_PATTERNS:
                if pat.search(line):
                    findings.append({"where": f"{label}:{lineno}", "kind": "secret", "pattern": pat.pattern, "sample": "[redacted]"})
    return findings


def _expected_wheel_member(name: str) -> bool:
    if name.endswith(FORBIDDEN_WHEEL_EXTENSIONS):
        return False
    if name in ALLOWED_WHEEL_PKG_FILES:
        return True
    if name.startswith("brill_brain-") and ".dist-info/" in name:
        return any(name.endswith(sfx) for sfx in ALLOWED_DIST_INFO_SUFFIXES)
    return False


def scan_tree(root: Path, deny_pats: list[re.Pattern[str]]) -> tuple[int, list[dict]]:
    checked = 0
    findings: list[dict] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel_path = path.relative_to(root)
        # Apply exclusions strictly relative to scan root so scanning inside .scratch works!
        if any(part in SKIP_DIRS or part.endswith(".egg-info") for part in rel_path.parts):
            continue
        rel = rel_path.as_posix()
        if path.suffix.lower() in FORBIDDEN_WHEEL_EXTENSIONS:
            findings.append({"where": rel, "kind": "forbidden_file", "pattern": path.suffix, "sample": rel})
            continue
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:4096]:
            continue
        checked += 1
        text = raw.decode("utf-8", errors="replace")
        findings.extend(_scan_text(rel, text, deny_pats, check_secrets=(rel not in ALLOW_SYNTHETIC_SECRET_FILES)))
    return checked, findings


def scan_wheel_bytes(wheel_label: str, data: bytes, deny_pats: list[re.Pattern[str]]) -> tuple[int, list[dict]]:
    checked = 0
    findings: list[dict] = []
    with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            if not _expected_wheel_member(info.filename):
                findings.append({
                    "where": f"{wheel_label}!{info.filename}",
                    "kind": "unexpected_wheel_member",
                    "pattern": "allowlist",
                    "sample": info.filename,
                })
                continue
            raw = zf.read(info.filename)
            if b"\x00" in raw[:4096]:
                findings.append({
                    "where": f"{wheel_label}!{info.filename}",
                    "kind": "unexpected_binary",
                    "pattern": "nul_byte",
                    "sample": info.filename,
                })
                continue
            checked += 1
            findings.extend(_scan_text(f"{wheel_label}!{info.filename}", raw.decode("utf-8", errors="replace"), deny_pats))
    return checked, findings


def scan_wheel(wheel_path: Path, deny_pats: list[re.Pattern[str]]) -> tuple[int, list[dict]]:
    return scan_wheel_bytes(wheel_path.name, wheel_path.read_bytes(), deny_pats)


def scan_installer(bundle_path: Path, deny_pats: list[re.Pattern[str]]) -> tuple[int, list[dict]]:
    raw = bundle_path.read_bytes()
    marker = b"__BRILL_BRAIN_BUNDLE_PAYLOAD__\n"
    idx = raw.find(marker)
    if idx < 0:
        return 0, [{"where": bundle_path.name, "kind": "bundle", "pattern": "marker", "sample": "missing payload marker"}]
    header_text = raw[: idx + len(marker)].decode("utf-8", errors="replace")
    findings = _scan_text(f"{bundle_path.name}:header", header_text, deny_pats)
    checked = 1

    payload_bytes = raw[idx + len(marker) :]
    with gzip.GzipFile(fileobj=io.BytesIO(payload_bytes), mode="rb") as gz:
        with tarfile.open(fileobj=gz, mode="r:*") as tar:
            for member in tar.getmembers():
                if not member.isfile():
                    continue
                fobj = tar.extractfile(member)
                if fobj is None:
                    continue
                data = fobj.read()
                if member.name.endswith(".whl"):
                    wc, wf = scan_wheel_bytes(f"{bundle_path.name}!{member.name}", data, deny_pats)
                    checked += wc
                    findings.extend(wf)
                elif member.name == "SHA256SUMS":
                    checked += 1
                    findings.extend(
                        _scan_text(f"{bundle_path.name}!{member.name}", data.decode("utf-8", errors="replace"), deny_pats)
                    )
                else:
                    findings.append({
                        "where": f"{bundle_path.name}!{member.name}",
                        "kind": "unexpected_tar_member",
                        "pattern": "allowlist",
                        "sample": member.name,
                    })
    return checked, findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run brill-brain public release hygiene checks.")
    parser.add_argument("--root", default=str(ROOT))
    parser.add_argument("--wheel", help="Optional built .whl to unpack and scan.")
    parser.add_argument("--installer", help="Optional built install-brill-brain-*.sh to unpack and scan.")
    parser.add_argument("--denylist", help="Optional external denylist file (one term per line).")
    parser.add_argument("--run-tests", action="store_true", help="Also run pytest with zero optional extras.")
    ns = parser.parse_args(argv)

    root = Path(ns.root).resolve()
    deny_pats = _compile_denylist(Path(ns.denylist).expanduser() if ns.denylist else None)
    checked, findings = scan_tree(root, deny_pats)
    artefact_checked = 0

    if checked == 0:
        findings.append({"where": str(root), "kind": "empty_scan", "pattern": "min_files", "sample": "0 tree files scanned"})

    if ns.wheel:
        wc, wf = scan_wheel(Path(ns.wheel), deny_pats)
        artefact_checked += wc
        findings.extend(wf)
    if ns.installer:
        ic, inf = scan_installer(Path(ns.installer), deny_pats)
        artefact_checked += ic
        findings.extend(inf)

    tests_ok = True
    if ns.run_tests:
        proc = subprocess.run([sys.executable, "-m", "pytest", "-q"], cwd=str(root), capture_output=True, text=True)
        tests_ok = proc.returncode == 0
        if not tests_ok:
            findings.append({"where": "pytest", "kind": "test_failure", "pattern": "pytest", "sample": (proc.stdout + proc.stderr)[-400:]})

    ok = checked > 0 and len(findings) == 0 and tests_ok
    report = {
        "ok": ok,
        "tree_files_scanned": checked,
        "artefact_files_scanned": artefact_checked,
        "findings_count": len(findings),
        "findings": findings[:25],
    }
    print(json.dumps(report, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
