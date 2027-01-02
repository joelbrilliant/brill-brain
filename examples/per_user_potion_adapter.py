#!/usr/bin/env python3
"""Self-contained demo: per-user 256 KiB potion-base-8M adapter for brill-brain.

Demonstrates how a power user can adapt a frozen local `potion-base-8M` model
(static Model2Vec lookup table, ~30.9 MB) to their own recurring codenames,
acronyms, and shorthand in ~60 ms on CPU using pure NumPy (zero PyTorch, zero
GPU, zero network calls), while preserving full erasure safety.

Requirements:
    pip install ".[potion]"
    # plus a local copy of minishlab/potion-base-8M on disk or in your HF cache

Usage:
    python3 examples/per_user_potion_adapter.py --model ~/Brains/models/potion-base-8M
"""
from __future__ import annotations

import argparse
import json
import math
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

# 20 fictional single-user concepts: (session_id, codename, session_body, train_queries, heldout_queries)
CONCEPTS = [
    ("c01", "Kestrel", "Kestrel migration notes: moved the billing queue to NATS JetStream on Friday with Priya.",
     ["check kestrel notes", "where did the message queue move for our payment pipeline", "who helped move the payment queue"],
     ["what broker handles our payment pipeline now", "who assisted with the payment queue move"]),
    ("c02", "Bramble", "Bramble checklist: renew council rates and inspect the rainwater tank pump every October.",
     ["bramble property maintenance", "when do we check the rainwater pump at the rental house", "rental house council rates schedule"],
     ["annual maintenance schedule for the investment house", "water tank pump inspection month for the rental"]),
    ("c03", "Tangerine", "Tangerine spec: keep sidebar width at 240px and use warm stone background #F6F5F1.",
     ["tangerine layout specs", "what background hex colour do we use in the new client portal", "client portal sidebar width"],
     ["hex code for the client portal backdrop", "how wide is the navigation panel on the client portal"]),
    ("c04", "Osprey", "Osprey status: latency dropped from 420ms to 85ms after switching to SQLite WAL mode.",
     ["osprey perf update", "how fast did the local cache daemon get after WAL", "local cache daemon latency improvement"],
     ["latency benchmark for the local cache daemon", "what sped up the local cache daemon"]),
    ("c05", "Mulberry", "Mulberry lunch spot: corner Vietnamese bakery on Boundary St does crispy pork rolls before 1pm.",
     ["mulberry food note", "best quick lunch near the west end workshop", "pork roll bakery on boundary st"],
     ["where to grab a fast sandwich near the west end workshop", "what time does the west end bakery run out"]),
    ("c06", "Quartz", "Quartz policy: rotate all staging signing keys every 90 days and log the ticket in Jira.",
     ["quartz rotation rule", "how often do staging signing keys get rotated for the auth gateway", "auth gateway key rotation ticket"],
     ["credential rotation cadence on the auth gateway", "where are auth gateway key rotations tracked"]),
    ("c07", "Pebble", "Pebble dog vet: Dr Hannah at Paddington Clinic gave yearly booster and heartworm chews.",
     ["pebble vet visit", "which vet looks after our golden retriever", "golden retriever yearly vaccine clinic"],
     ["name of our dog's veterinarian", "which clinic handles the retriever's shots"]),
    ("c08", "Lantern", "Lantern podcast rig: Shure MV7 on boom arm with -18 LUFS target and high-pass filter at 80Hz.",
     ["lantern audio setup", "what microphone and loudness target do we use for weekly recordings", "weekly recording mic settings"],
     ["loudness standard for our weekly audio show", "which mic is mounted on the studio arm"]),
    ("c09", "Cobalt", "Cobalt server rack: NAS runs TrueNAS Scale with 4x12TB IronWolf drives in RAIDZ1.",
     ["cobalt storage specs", "what drives are inside the home backup box", "home backup box RAID layout"],
     ["hard drive model inside the home NAS", "what operating system runs the home backup box"]),
    ("c10", "Wattle", "Wattle school pickup: Tuesday and Thursday music club finishes at 4:15pm at the south gate.",
     ["wattle afternoon pickup", "what time does after-school violin finish on Thursdays", "which gate for music club pickup"],
     ["pickup gate for Tuesday music practice", "end time for Thursday afternoon music lessons"]),
    ("c11", "Fennel", "Fennel espresso recipe: 18g dose in, 38g yield out in 29 seconds at 93C on Niche Zero grind 14.",
     ["fennel dial-in notes", "what grind setting and brew ratio for our morning espresso beans", "espresso shot temperature and yield"],
     ["grinder dial number for morning coffee", "target shot weight and brew time for coffee"]),
    ("c12", "Albatross", "Albatross tax prep: accountant Mei Ling needs dividend statements and home office logbook by 15 Aug.",
     ["albatross tax deadline", "who is our tax accountant and what does she need in August", "August deadline for dividend statements"],
     ["accountant's name for end of financial year filing", "when is the home office logbook due"]),
    ("c13", "Saffron", "Saffron camping kit: keep spare gas canisters, headtorch batteries, and tyre deflator in green crate.",
     ["saffron gear box", "which box holds the 4WD tyre deflator and camp stove fuel", "camping spares storage crate"],
     ["where are the extra stove gas cans packed", "what colour crate holds the offroad tyre gauge"]),
    ("c14", "Bonsai", "Bonsai CI rule: never run integration tests against live Stripe; always point STRIPE_MOCK_PORT=12111.",
     ["bonsai test rule", "which mock port replaces live payment gateway calls in automated tests", "automated payment test safety rule"],
     ["port number for the local payment simulator in CI", "rule for running checkout tests safely"]),
    ("c15", "Marigold", "Marigold bike service: 99 Bikes Newstead replaced rear cassette and waxed chain at 2,400km.",
     ["marigold maintenance log", "where did we get the gravel bicycle drivetrain serviced", "gravel bicycle chain wax mileage"],
     ["shop that replaced the gravel bike gears", "odometer reading at the last bicycle chain wax"]),
    ("c16", "Cinder", "Cinder release cadence: freeze feature PRs Wednesday noon AEST and cut production tag Thursday 9am.",
     ["cinder shipping schedule", "when is code freeze for our weekly app deployment", "weekly app production release day"],
     ["cutoff time for weekly merge freeze", "what morning do we push the production build"]),
    ("c17", "Thistle", "Thistle insurance: house and contents policy renewed with AAMI, excess set to $1,000, due 12 Nov.",
     ["thistle policy details", "who insures our home and what is the claim excess", "home insurance renewal date"],
     ["insurer name for house and contents cover", "deductible amount on our home cover"]),
    ("c18", "Beryl", "Beryl solar stats: 8.2kW Fronius inverter paired with Amber Electric wholesale tariff exports.",
     ["beryl electricity plan", "which power retailer do we use for wholesale solar feed-in", "rooftop inverter capacity"],
     ["electricity provider for our rooftop panels", "inverter brand and kilowatt rating"]),
    ("c19", "Juniper", "Juniper backup drill: quarterly restore test unpacks encrypted Borg archive onto spare SSD.",
     ["juniper recovery process", "how often do we test unpacking the encrypted offsite backups", "tool used for encrypted offsite archives"],
     ["backup software used for quarterly restore drills", "storage target for our quarterly disaster test"]),
    ("c20", "Zephyr", "Zephyr onboarding doc: new engineers request GitHub org seat, 1Password vault, and Tailscale ACL tag.",
     ["zephyr starter checklist", "what three accounts do new developers need on day one", "VPN tag for new developer laptops"],
     ["day-one access checklist for fresh engineering hires", "password manager and VPN setup for new hires"]),
]

DISTRACTORS = [
    f"General discussion #{i}: reviewed sprint velocity, updated markdown formatting, checked browser console logs, discussed weekend weather forecast, and tidy-up checklist item {i}."
    for i in range(80)
]


def _mcnemar_exact(cand_flags: list[bool], base_flags: list[bool]) -> dict:
    cand_only = sum(1 for c, b in zip(cand_flags, base_flags) if c and not b)
    base_only = sum(1 for c, b in zip(cand_flags, base_flags) if b and not c)
    total = cand_only + base_only
    p = 1.0 if total == 0 else min(
        1.0,
        2.0 * sum(math.comb(total, i) for i in range(min(cand_only, base_only) + 1)) / (2**total),
    )
    return {"n": len(cand_flags), "adapted_only": cand_only, "base_only": base_only, "p": round(p, 5)}


def main() -> int:
    parser = argparse.ArgumentParser(description="Demo per-user 256 KiB potion-base-8M query adapter for brill-brain.")
    parser.add_argument(
        "--model",
        default="minishlab/potion-base-8M",
        help="Local directory path or local HuggingFace cache repo id for potion-base-8M.",
    )
    parser.add_argument("--l2", type=float, default=0.05, help="L2 pull toward identity (default: 0.05; try 0.02 or 0.10).")
    args = parser.parse_args()

    from brill_brain import adapter, ledger
    from brill_brain.semantic import (
        ConfiguredSemanticHook,
        PotionEmbedder,
        SemanticPluginError,
        _resolve_local_model_dir,
    )
    from brill_brain.sessions.store import import_sessions_jsonl, search_sessions
    from brill_brain.vaults import VaultRouter

    try:
        model_dir = _resolve_local_model_dir(args.model)
        base_embedder = PotionEmbedder(str(model_dir))
    except SemanticPluginError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        vault_dir = VaultRouter(tmp / "brain").vault_dir("personal", create=True)
        jsonl_path = tmp / "sessions.jsonl"
        lines: list[str] = []
        for sid, _code, body, _, _ in CONCEPTS:
            lines.append(json.dumps({
                "session_id": sid,
                "started_at": "2027-01-01T10:00:00Z",
                "messages": [{"id": f"{sid}-1", "role": "user", "content": body}],
            }))
        for i, body in enumerate(DISTRACTORS):
            sid = f"d{i:02d}"
            lines.append(json.dumps({
                "session_id": sid,
                "started_at": "2027-01-01T09:00:00Z",
                "messages": [{"id": f"{sid}-1", "role": "user", "content": body}],
            }))
        jsonl_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        import_sessions_jsonl(vault_dir, jsonl_path)

        base_hook = ConfiguredSemanticHook(embedder=base_embedder)
        test_cases = [(sid, q) for sid, _, _, _, te_qs in CONCEPTS for q in te_qs]

        # Measure FTS5-only and frozen base potion-base-8M before adapting.
        fts_r1, fts_r5 = [], []
        base_r1, base_r5 = [], []
        for gold_sid, query in test_cases:
            expected = f"import:{gold_sid}"
            h_fts = [h["session_id"] for h in search_sessions(vault_dir, query, limit=5)]
            h_base = [h["session_id"] for h in search_sessions(vault_dir, query, limit=5, semantic_hook=base_hook)]
            fts_r1.append(bool(h_fts and h_fts[0] == expected))
            fts_r5.append(expected in h_fts[:5])
            base_r1.append(bool(h_base and h_base[0] == expected))
            base_r5.append(expected in h_base[:5])

        # Record live feedback pairs and train using the shipped brill-brain adapter API.
        for sid, _code, _body, train_qs, _heldout_qs in CONCEPTS:
            for query in train_qs:
                adapter.record_session_feedback(vault_dir, query, f"import:{sid}")

        train_res = adapter.train_vault_potion_adapter(vault_dir, model_spec=str(model_dir), l2=args.l2)
        adapted_hook = ConfiguredSemanticHook(embedder=PotionEmbedder(str(model_dir)))

        ft_r1, ft_r5 = [], []
        for gold_sid, query in test_cases:
            expected = f"import:{gold_sid}"
            h_ft = [h["session_id"] for h in search_sessions(vault_dir, query, limit=5, semantic_hook=adapted_hook)]
            ft_r1.append(bool(h_ft and h_ft[0] == expected))
            ft_r5.append(expected in h_ft[:5])

        # Real erasure lifecycle: forget import:c01 ("Kestrel") via ledger.forget(), confirm adapter is wiped,
        # then rebuild strictly from the 99 remaining live sessions and 57 live feedback pairs.
        fgt_res = ledger.forget(vault_dir, "import:c01", reason="demo_forget")
        adapter_wiped_on_forget = not (vault_dir / adapter.ADAPTER_FILENAME).exists()
        rebuild_res = adapter.train_vault_potion_adapter(vault_dir, model_spec=str(model_dir), l2=args.l2)

        report = {
            "sessions": train_res["sessions_indexed"],
            "train_queries": train_res["pairs_used"],
            "heldout_queries": len(test_cases),
            "l2": args.l2,
            "train_ms": train_res["train_ms"],
            "adapter_bytes": train_res["adapter_bytes"],
            "erasure_verified_zero_bytes": bool(fgt_res["erasure_proof"]["verified_zero_bytes"]),
            "adapter_wiped_on_forget": adapter_wiped_on_forget,
            "rebuilt_sessions_indexed": rebuild_res["sessions_indexed"],
            "rebuilt_pairs_used": rebuild_res["pairs_used"],
            "erasure_rebuild_ms": rebuild_res["train_ms"],
            "fts5_only": {"hit@1": f"{sum(fts_r1)}/40 ({100 * sum(fts_r1) / 40:.1f}%)", "hit@5": f"{sum(fts_r5)}/40 ({100 * sum(fts_r5) / 40:.1f}%)"},
            "base_potion_v1": {"hit@1": f"{sum(base_r1)}/40 ({100 * sum(base_r1) / 40:.1f}%)", "hit@5": f"{sum(base_r5)}/40 ({100 * sum(base_r5) / 40:.1f}%)"},
            "per_user_adapted_256kib": {"hit@1": f"{sum(ft_r1)}/40 ({100 * sum(ft_r1) / 40:.1f}%)", "hit@5": f"{sum(ft_r5)}/40 ({100 * sum(ft_r5) / 40:.1f}%)"},
            "mcnemar_hit1_vs_base": _mcnemar_exact(ft_r1, base_r1),
        }
        print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
