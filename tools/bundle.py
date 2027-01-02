#!/usr/bin/env python3
"""Build pinned, checksummed brill-brain release artefacts from an explicit source allowlist:
  - brill_brain-<version>-py3-none-any.whl
  - install-brill-brain-<version>.sh (self-extracting offline installer)
  - SHA256SUMS (exact checksum for install-brill-brain-<version>.sh matching AGENT-INSTALL.md)
"""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import io
import re
import sys
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "tools" / "bundle-install.sh"
MARKER = "__BRILL_BRAIN_BUNDLE_PAYLOAD__"
PLACEHOLDER = "@HEADER_BYTES@"
_WHEEL = re.compile(r"^(?P<dist>[A-Za-z0-9_]+)-(?P<version>[0-9][^-]*)-py3-none-any\.whl$")

# Explicit allowlist of source files permitted inside the release wheel.
# Untracked files (such as stray .sqlite3 files or scratch artefacts) are never packaged.
PACKAGE_ALLOWLIST = (
    "brill_brain/__init__.py",
    "brill_brain/adapter.py",
    "brill_brain/capture.py",
    "brill_brain/cli.py",
    "brill_brain/config.py",
    "brill_brain/connect.py",
    "brill_brain/doctor.py",
    "brill_brain/erasure.py",
    "brill_brain/gate.py",
    "brill_brain/http_server.py",
    "brill_brain/human_md.py",
    "brill_brain/ledger.py",
    "brill_brain/ledger_tx.py",
    "brill_brain/mcp_server.py",
    "brill_brain/migrations.py",
    "brill_brain/preview.py",
    "brill_brain/reconcile.py",
    "brill_brain/schema.sql",
    "brill_brain/search.py",
    "brill_brain/semantic.py",
    "brill_brain/setup_cmd.py",
    "brill_brain/store.py",
    "brill_brain/truth.py",
    "brill_brain/vaults.py",
    "brill_brain/wording.py",
    "brill_brain/sessions/__init__.py",
    "brill_brain/sessions/adapters.py",
    "brill_brain/sessions/db.py",
    "brill_brain/sessions/erasure.py",
    "brill_brain/sessions/guards.py",
    "brill_brain/sessions/ingest.py",
    "brill_brain/sessions/matching.py",
    "brill_brain/sessions/reconcile.py",
    "brill_brain/sessions/search.py",
    "brill_brain/sessions/store.py",
)


class BundleError(Exception):
    pass


def _read_version(engine: Path) -> str:
    init_py = engine / "src" / "brill_brain" / "__init__.py"
    m = re.search(r'^__version__\s*=\s*"([^"]+)"', init_py.read_text(encoding="utf-8"), re.M)
    if not m:
        raise BundleError(f"cannot read __version__ from {init_py}")
    return m.group(1)


def build_wheel_pure(engine: Path, dest: Path) -> Path:
    """Build a deterministic PEP 427 pure-Python wheel strictly from PACKAGE_ALLOWLIST."""
    version = _read_version(engine)
    dest.mkdir(parents=True, exist_ok=True)
    wheel_name = f"brill_brain-{version}-py3-none-any.whl"
    wheel_path = dest / wheel_name
    dist_info = f"brill_brain-{version}.dist-info"
    src_root = engine / "src"
    records: list[tuple[str, str, int]] = []

    def _add_bytes(zf: zipfile.ZipFile, arcname: str, data: bytes) -> None:
        zi = zipfile.ZipInfo(arcname, date_time=(2026, 1, 1, 0, 0, 0))
        zi.compress_type = zipfile.ZIP_DEFLATED
        zi.external_attr = 0o644 << 16
        zf.writestr(zi, data)
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
        records.append((arcname, f"sha256={digest}", len(data)))

    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel in PACKAGE_ALLOWLIST:
            file_path = src_root / rel
            if not file_path.is_file():
                raise BundleError(f"allowlisted source file missing: {file_path}")
            _add_bytes(zf, rel, file_path.read_bytes())

        readme_text = (engine / "README.md").read_text(encoding="utf-8") if (engine / "README.md").is_file() else ""
        metadata = (
            "Metadata-Version: 2.1\n"
            "Name: brill-brain\n"
            f"Version: {version}\n"
            "Summary: brill-brain: a zero-model, local SQLite memory ledger and cross-harness session archive for AI agents.\n"
            "Author: Joel Brilliant\n"
            "License: Apache-2.0\n"
            "Requires-Python: >=3.11\n"
            "Provides-Extra: potion\n"
            'Requires-Dist: tokenizers>=0.19; extra == "potion"\n'
            'Requires-Dist: numpy>=1.26; extra == "potion"\n'
            'Requires-Dist: safetensors>=0.4; extra == "potion"\n'
            "Provides-Extra: semantic\n"
            'Requires-Dist: onnxruntime>=1.18; extra == "semantic"\n'
            'Requires-Dist: tokenizers>=0.19; extra == "semantic"\n'
            'Requires-Dist: numpy>=1.26; extra == "semantic"\n'
            'Requires-Dist: safetensors>=0.4; extra == "semantic"\n'
            "Description-Content-Type: text/markdown\n\n"
            f"{readme_text}"
        ).encode("utf-8")
        wheel_meta = (
            "Wheel-Version: 1.0\n"
            "Generator: brill-brain-bundle\n"
            "Root-Is-Purelib: true\n"
            "Tag: py3-none-any\n"
        ).encode("utf-8")
        entry_points = "[console_scripts]\nbrill-brain = brill_brain.cli:main\n".encode("utf-8")

        _add_bytes(zf, f"{dist_info}/METADATA", metadata)
        _add_bytes(zf, f"{dist_info}/WHEEL", wheel_meta)
        _add_bytes(zf, f"{dist_info}/entry_points.txt", entry_points)
        for lic in ("LICENSE", "NOTICE"):
            lp = engine / lic
            if lp.is_file():
                _add_bytes(zf, f"{dist_info}/licenses/{lic}", lp.read_bytes())

        record_lines = [f"{a},{h},{s}" for a, h, s in records] + [f"{dist_info}/RECORD,,"]
        zi = zipfile.ZipInfo(f"{dist_info}/RECORD", date_time=(2026, 1, 1, 0, 0, 0))
        zi.compress_type = zipfile.ZIP_DEFLATED
        zi.external_attr = 0o644 << 16
        zf.writestr(zi, ("\n".join(record_lines) + "\n").encode("utf-8"))

    return wheel_path


def sums(files: dict[str, bytes]) -> str:
    return "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in sorted(files.items()))


def payload(files: dict[str, bytes]) -> bytes:
    raw = io.BytesIO()
    with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0, compresslevel=9) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for name in sorted(files):
                info = tarfile.TarInfo(name)
                info.size, info.mode, info.mtime, info.uid, info.gid = len(files[name]), 0o644, 0, 0, 0
                tar.addfile(info, io.BytesIO(files[name]))
    return raw.getvalue()


def header(template: str) -> bytes:
    if template.count(PLACEHOLDER) != 1 or not template.endswith(MARKER + "\n"):
        raise BundleError(f"template must contain {PLACEHOLDER} once and end with {MARKER}")
    base = len(template.replace(PLACEHOLDER, "").encode("utf-8"))
    for digits in range(1, 10):
        total = base + digits
        if len(str(total)) == digits:
            return template.replace(PLACEHOLDER, str(total)).encode("utf-8")
    raise BundleError("header length overflow")


def build(out: Path, engine: Path = ROOT) -> dict:
    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    wheel = build_wheel_pure(engine, out)
    found = _WHEEL.match(wheel.name)
    if not found or found["dist"] != "brill_brain":
        raise BundleError(f"unexpected wheel filename: {wheel.name}")
    version = found["version"]
    wheel_bytes = wheel.read_bytes()

    embedded = {wheel.name: wheel_bytes, "SHA256SUMS": sums({wheel.name: wheel_bytes}).encode("ascii")}
    bundle_bytes = header(TEMPLATE.read_text(encoding="utf-8")) + payload(embedded)

    versioned = out / f"install-brill-brain-{version}.sh"
    versioned.write_bytes(bundle_bytes)
    versioned.chmod(0o755)

    # SHA256SUMS covers the exact downloaded installer file so `shasum -a 256 -c SHA256SUMS`
    # and `sha256sum -c SHA256SUMS` pass with only the two files downloaded by AGENT-INSTALL.md.
    (out / "SHA256SUMS").write_text(sums({versioned.name: bundle_bytes}), encoding="ascii")
    (out / "SHA256SUMS.wheel").write_text(sums({wheel.name: wheel_bytes}), encoding="ascii")

    return {
        "version": version,
        "installer": str(versioned),
        "wheel": str(wheel),
        "checksums": str(out / "SHA256SUMS"),
        "wheel_checksums": str(out / "SHA256SUMS.wheel"),
        "installer_bytes": len(bundle_bytes),
        "installer_sha256": hashlib.sha256(bundle_bytes).hexdigest(),
        "wheel_sha256": hashlib.sha256(wheel_bytes).hexdigest(),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build brill-brain release wheel, offline installer, and SHA256SUMS.")
    parser.add_argument("--out", required=True, help="Output directory for release artefacts.")
    ns = parser.parse_args(argv)
    try:
        res = build(Path(ns.out))
    except BundleError as exc:
        print(f"bundle.py: {exc}", file=sys.stderr)
        return 1
    for k, v in res.items():
        print(f"{k}: {v}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
