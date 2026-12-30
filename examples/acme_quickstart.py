#!/usr/bin/env python3
"""Fictional Acme Corp quickstart demonstrating zero-model brill-brain end to end."""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

from brill_brain import doctor, ledger, search, store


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
            project="security",
            confirmed=True,
            agent="antigravity",
        )
        ledger.remember(
            inst,
            key="cloud.primary_region",
            value="ap-southeast-2 (Sydney)",
            project="infra",
            confirmed=True,
            agent="antigravity",
        )
        ledger.checkpoint(
            inst,
            project="infra",
            summary="Migrated staging database to PostgreSQL 17 with nightly checksummed snapshots.",
            next_step="Promote migration script to production after load test.",
            where="~/Projects/acme-infra",
            agent="codex",
        )

        print("=== 2. Populated Deterministic TOC ===")
        print(search.build_toc(inst))

        print("=== 3. Zero-Model Synonym Search ('dashboard MFA' -> finds 'cloud.dashboard_2fa') ===")
        res = search.search(inst, "dashboard MFA")
        print(json.dumps(res, indent=2))

        print("=== 4. Compact Wildcard Fact Lookup ('cloud.*') ===")
        print(json.dumps(search.fact_get(inst, "cloud.*"), indent=2))

        print("=== 5. Supersede Fact with History ===")
        corr = ledger.correct(
            inst,
            "cloud.dashboard_2fa",
            "Hardware FIDO2 key required for admins",
            reason="Q1 security upgrade",
            confirmed=True,
        )
        print(json.dumps(corr, indent=2))

        print("=== 6. Doctor Smoke Check ===")
        print(json.dumps(doctor.run_doctor(inst, smoke=True), indent=2))


if __name__ == "__main__":
    main()
