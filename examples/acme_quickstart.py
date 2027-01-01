#!/usr/bin/env python3
"""Fictional Acme Corp quickstart demonstrating zero-model brill-brain end to end."""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

_SRC = Path(__file__).resolve().parents[1] / "src"
if _SRC.is_dir() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from brill_brain import doctor, human_md, ledger, preview, search, store  # noqa: E402


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="brill-brain-acme-") as td:
        inst = Path(td) / "acme"
        store.init_instance(inst, name="acme", principal="Alex Rivera", timezone_name="UTC")

        print("=== 1. Day-1 Empty TOC ===")
        print(search.build_toc(inst))

        # Record sourced preferences, facts, actions, and checkpoints
        ledger.remember(
            inst,
            "Always run unit tests before opening a pull request.",
            kind="preference",
            project="personal",
            confirmed=True,
            agent="codex",
        )
        ledger.remember(
            inst,
            key="cloud.dashboard_2fa",
            value="Authenticator app enabled for all admins",
            project="work",
            confirmed=True,
            agent="antigravity",
        )
        ledger.remember(
            inst,
            key="cloud.primary_region",
            value="ap-southeast-2 (Sydney)",
            project="work",
            confirmed=True,
            agent="antigravity",
        )
        ledger.checkpoint(
            inst,
            project="work",
            summary="Migrated staging database to PostgreSQL 17 with nightly checksummed snapshots.",
            next_step="Promote migration script to production after load test.",
            where="~/Projects/acme-infra",
            agent="codex",
        )

        print("=== 2. Verifiable Silence vs Anchored Recall (auto_turn) ===")
        silent = preview.preview_instance(inst, "Write a Python regex to parse ISO timestamps", mode="auto_turn", scope="work")
        print("Utility prompt:", preview.preview_text(silent))
        hit = preview.preview_instance(inst, "What is our dashboard 2FA setup?", mode="auto_turn", scope="work")
        print("Memory prompt: ", preview.preview_text(hit))

        print("=== 3. Zero-Model Synonym Search ('dashboard MFA' -> finds 'cloud.dashboard_2fa') ===")
        res = search.search(inst, "dashboard MFA", space="work")
        print(json.dumps(res, indent=2))

        print("=== 4. Compact Wildcard Fact Lookup ('cloud.*') ===")
        print(json.dumps(search.fact_get(inst, "cloud.*", space="work"), indent=2))

        print("=== 5. Supersede Fact with History & Generated OVERVIEW.md ===")
        corr = ledger.correct(
            inst,
            "cloud.dashboard_2fa",
            "Hardware FIDO2 key required for admins",
            space="work",
            reason="Q1 security upgrade",
            confirmed=True,
        )
        print(json.dumps(corr, indent=2))
        print(human_md.render_overview_md(inst))

        print("=== 6. Doctor Smoke Check ===")
        # Use a temporary CLI shim pointing strictly at this checkout so older installed binaries on PATH never interfere.
        shim = Path(td) / "brill-brain"
        shim.write_text(
            f"#!/bin/sh\nPYTHONPATH={str(_SRC)!r} exec {sys.executable!r} -m brill_brain.cli \"$@\"\n",
            encoding="utf-8",
        )
        shim.chmod(0o755)
        doc = doctor.run_doctor(inst, smoke=True, command=str(shim))
        print(json.dumps(doc, indent=2))
        if not doc.get("ok"):
            raise SystemExit(1)


if __name__ == "__main__":
    main()
