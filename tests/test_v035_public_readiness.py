"""v0.3.5 public-readiness regression tests:
- Bound personal default vault in `setup`, fail-closed opposite-space project writes (no silent collapse),
  and dedicated `--scope work` physical vault separation.
- Step 7 Day-1 two-process MCP preference recall (`communication preferences`, `my preferences`,
  `coding preferences`), qualified decoy silence (`travel preferences`, generic macOS question, `auto_turn`).
- Standing constraint trigger validation (`ERR_STANDING_TRIGGERS_REQUIRED`) on `remember` and `note`,
  plus idempotency fix when upgrading identical text to `--standing --triggers`.
- `note --project work` routing fix on shared ledgers.
- Explicit `scope=general` in CLI and MCP `recall`/`preview`.
- `brill-brain snippet` output for bound and shared vaults.
"""
from __future__ import annotations

import json
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from brill_brain import connect, doctor, ledger, search, setup_cmd, store
from brill_brain.config import load_config
from brill_brain.truth import MemoryEvent


def _make_cli_wrapper(tmp_path: Path) -> Path:
    wrapper = tmp_path / "brill-brain"
    src_dir = Path(__file__).resolve().parents[1] / "src"
    wrapper.write_text(
        f"#!/bin/sh\nPYTHONPATH={shlex.quote(str(src_dir))} exec {shlex.quote(sys.executable)} -m brill_brain.cli \"$@\"\n",
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    return wrapper


def test_v035_day1_step7_two_process_mcp_recall_and_decoy_silence(tmp_path: Path):
    """Exact Step 7 stranger onboarding flow over real CLI + stdio MCP subprocesses."""
    wrapper = _make_cli_wrapper(tmp_path)
    res = setup_cmd.run_setup(
        base_dir=tmp_path,
        principal="Alex Rivera",
        connect=False,
        yes=True,
        command=str(wrapper),
    )
    assert res["status"] == "verified"
    inst = Path(res["brain"]["instance"])
    assert load_config(inst).scope == "personal"

    # Agent A saves two preferences via CLI (no manual --space required on bound personal vault)
    p1 = subprocess.run(
        [
            str(wrapper), "remember",
            "Prefer concise replies with runnable commands.",
            "--kind", "preference", "--confirmed",
            "--instance", str(inst),
        ],
        capture_output=True, text=True, check=True,
    )
    p1_data = json.loads(p1.stdout)
    assert p1_data["space"] == "personal"

    subprocess.run(
        [
            str(wrapper), "remember",
            "Always use pnpm, not npm, and TypeScript strict mode.",
            "--kind", "preference", "--confirmed",
            "--instance", str(inst),
        ],
        capture_output=True, text=True, check=True,
    )

    # Silent collapse MUST be blocked: --project work cannot silently enter a personal vault
    bad = subprocess.run(
        [str(wrapper), "remember", "Work secret", "--project", "work", "--instance", str(inst)],
        capture_output=True, text=True,
    )
    assert bad.returncode == 1
    assert "ERR_SCOPE_MISMATCH" in bad.stderr

    # Agent B queries over real stdio MCP WITHOUT passing scope
    entry = connect.make_entry(inst, command=str(wrapper))
    mcp = connect.call_mcp_stdio(
        entry,
        [
            ("recall", {"query": "What are my communication preferences?", "mode": "explicit_recall"}),
            ("recall", {"query": "What are my preferences?", "mode": "explicit_recall"}),
            ("recall", {"query": "What are my coding preferences?", "mode": "explicit_recall"}),
            ("recall", {"query": "What are my travel preferences?", "mode": "explicit_recall"}),
            ("recall", {"query": "How do preferences work in macOS?", "mode": "explicit_recall"}),
            ("recall", {"query": "What are my preferences?", "mode": "auto_turn"}),
            ("get", {"entity": "record", "id": p1_data["id"]}),
        ],
    )
    assert mcp["ok"] is True
    r_comm = json.loads(mcp["results"][0]["text"])
    r_all = json.loads(mcp["results"][1]["text"])
    r_code = json.loads(mcp["results"][2]["text"])
    r_travel = json.loads(mcp["results"][3]["text"])
    r_macos = json.loads(mcp["results"][4]["text"])
    r_auto = json.loads(mcp["results"][5]["text"])
    r_get = json.loads(mcp["results"][6]["text"])

    assert r_comm["abstained"] is False
    assert "concise replies" in r_comm["injected_text"]
    assert "pnpm" not in r_comm["injected_text"]

    assert r_all["abstained"] is False
    assert "concise replies" in r_all["injected_text"]
    assert "pnpm" in r_all["injected_text"]

    assert r_code["abstained"] is False
    assert "pnpm" in r_code["injected_text"]
    assert "concise replies" not in r_code["injected_text"]

    # Unrelated qualifiers, generic questions, and auto_turn MUST stay silent
    assert r_travel["abstained"] is True and r_travel["tokens_injected"] == 0
    assert r_macos["abstained"] is True and r_macos["tokens_injected"] == 0
    assert r_auto["abstained"] is True and r_auto["tokens_injected"] == 0

    # Provenance lookup via get returns owner author
    assert r_get["found"] is True
    assert r_get["item"]["source_author"] == "Alex Rivera"


def test_v035_standing_triggers_required_and_idempotency_update(tmp_path: Path):
    """Dead standing rules fail closed on remember() and note(); upgrading identical text persists triggers."""
    inst = tmp_path / "vault"
    store.init_instance(inst, name="vault", scope="personal", principal="Alex")

    # Empty or stopword-only triggers MUST fail closed
    with pytest.raises(ledger.LedgerError, match="ERR_STANDING_TRIGGERS_REQUIRED"):
        ledger.remember(inst, "Never force-push to main.", kind="constraint", standing=True, confirmed=True)
    with pytest.raises(ledger.LedgerError, match="ERR_STANDING_TRIGGERS_REQUIRED"):
        ledger.remember(
            inst,
            "Never force-push to main.",
            kind="constraint",
            standing=True,
            triggers=["the", "and", "a"],
            confirmed=True,
        )

    ev_bad = MemoryEvent(
        event_id="st-no-trig",
        timestamp="2027-01-01T00:00:00Z",
        space="personal",
        kind="constraint",
        content="Never drop production tables.",
        standing=True,
        triggers=(),
    )
    res_bad = ledger.note(inst, ev_bad)
    assert res_bad["stored"] is False
    assert res_bad["action"] == "reject_standing_triggers"

    # Save non-standing constraint first, then retry identical text with --standing --triggers
    r1 = ledger.remember(
        inst,
        "Never force-push to main or run database migrations without asking.",
        kind="constraint",
        confirmed=True,
    )
    assert r1["action"] == "created"
    r2 = ledger.remember(
        inst,
        "Never force-push to main or run database migrations without asking.",
        kind="constraint",
        standing=True,
        triggers=["force-push", "database migrations"],
        confirmed=True,
    )
    assert r2["action"] == "created"
    assert r2["idempotent_replay"] is False

    # Re-running identical standing call IS idempotent
    r3 = ledger.remember(
        inst,
        "Never force-push to main or run database migrations without asking.",
        kind="constraint",
        standing=True,
        triggers=["force-push", "database migrations"],
        confirmed=True,
    )
    assert r3["action"] == "unchanged"
    assert r3["idempotent_replay"] is True

    # Standing rule actually interrupts on auto_turn
    hit = search.recall(inst, "Can you force-push this branch to main?", mode="auto_turn")
    assert hit["abstained"] is False
    assert "Never force-push" in hit["injected_text"]


def test_v035_note_project_work_routing_general_scope_and_snippet(tmp_path: Path):
    """CLI `note --project work` routes to work; `recall --scope general` works; `snippet` adapts per scope."""
    wrapper = _make_cli_wrapper(tmp_path)
    shared = tmp_path / "shared-ledger"
    subprocess.run(
        [str(wrapper), "setup", "--name", "shared-ledger", "--scope", "shared", "--yes", "--no-connect", "--dir", str(tmp_path)],
        check=True, capture_output=True, text=True,
    )
    assert load_config(shared).scope == "shared"

    # `note --project work` MUST store in space='work', never personal!
    rn = subprocess.run(
        [str(wrapper), "note", "Work deploy window is Tuesday 09:00 UTC.", "--project", "work", "--instance", str(shared)],
        check=True, capture_output=True, text=True,
    )
    assert json.loads(rn.stdout)["space"] == "work"
    assert search.recall(shared, "When is the work deploy window?", scope="personal")["abstained"] is True
    work_hit = search.recall(shared, "When is the work deploy window?", scope="work")
    assert work_hit["abstained"] is False and "Tuesday" in work_hit["injected_text"]

    # Explicit `--scope general` works on CLI and MCP
    subprocess.run(
        [str(wrapper), "remember", "--key", "shared.note", "--value", "General value", "--project", "general", "--confirmed", "--instance", str(shared)],
        check=True, capture_output=True, text=True,
    )
    rg = subprocess.run(
        [str(wrapper), "recall", "What is shared.note?", "--scope", "general", "--instance", str(shared), "--json"],
        check=True, capture_output=True, text=True,
    )
    assert "General value" in json.loads(rg.stdout)["injected_text"]

    # Snippet renders scope-appropriate instructions
    snip_shared = subprocess.run(
        [str(wrapper), "snippet", "--instance", str(shared)],
        check=True, capture_output=True, text=True,
    ).stdout
    assert "shared 3-space ledger" in snip_shared
    assert "--triggers" in snip_shared

    work_vault = tmp_path / "work-ledger"
    subprocess.run(
        [str(wrapper), "setup", "--name", "work-ledger", "--scope", "work", "--yes", "--no-connect", "--dir", str(tmp_path)],
        check=True, capture_output=True, text=True,
    )
    assert load_config(work_vault).scope == "work"
    snip_work = subprocess.run(
        [str(wrapper), "snippet", "--instance", str(work_vault)],
        check=True, capture_output=True, text=True,
    ).stdout
    assert "physically bound to `work` memory" in snip_work

    # doctor --smoke verifies recall + utility silence cleanly on a dedicated work vault
    doc = doctor.run_doctor(work_vault, smoke=True, command=str(wrapper))
    assert doc["ok"] is True
    sm = next(c for c in doc["checks"] if c["name"] == "round_trip_smoke")
    assert sm["status"] == "pass"
    assert "recall/silence" in sm["detail"]


def test_v035_pass2_review_regressions(tmp_path: Path):
    """Regressions for Chad Pass 1 (#1-#7) and Opus 5.6 Pass 1 (#1-#6 + key P2s)."""
    from brill_brain import human_md
    from brill_brain.truth import TruthValidationError

    wrapper = _make_cli_wrapper(tmp_path)
    inst = tmp_path / "alex-ledger"
    setup_cmd.run_setup(name="alex-ledger", base_dir=tmp_path, principal="Alex Rivera", connect=False, yes=True, command=str(wrapper))

    # Chad #1: Generic "What are preferences?" MUST stay silent!
    ledger.remember(inst, "Prefer concise replies with runnable commands.", kind="preference", confirmed=True)
    ledger.remember(inst, "I prefer tabs over spaces.", kind="preference", confirmed=True)
    ledger.remember(inst, "I'm vegetarian, no peanuts.", kind="preference", confirmed=True)
    r_generic = search.recall(inst, "What are preferences?", mode="explicit_recall")
    assert r_generic["abstained"] is True and r_generic["tokens_injected"] == 0

    # Chad #2: "What is the preferred format?" MUST NOT crash with AttributeError!
    r_fmt = search.recall(inst, "What is the preferred format?", mode="explicit_recall")
    assert isinstance(r_fmt["abstained"], bool)

    # Opus #1 & P2s: Adding a plain note containing "prefer" MUST NOT hide saved preferences;
    # "List my preferences", "What are my prefs?", "What are my diet preferences?" work;
    # "What are my work preferences?" stays silent on diet!
    ledger.remember(inst, "Remember I prefer Postgres over MySQL", kind="note", confirmed=True)
    r_all = search.recall(inst, "What are my preferences?", mode="explicit_recall")
    assert "concise replies" in r_all["injected_text"]
    assert "tabs over spaces" in r_all["injected_text"]
    assert "vegetarian" in r_all["injected_text"]
    r_list = search.recall(inst, "List my preferences", mode="explicit_recall")
    assert "concise replies" in r_list["injected_text"] and "tabs over spaces" in r_list["injected_text"]
    r_prefs = search.recall(inst, "What are my prefs?", mode="explicit_recall")
    assert "concise replies" in r_prefs["injected_text"]
    r_diet = search.recall(inst, "What are my diet preferences?", mode="explicit_recall")
    assert "vegetarian" in r_diet["injected_text"] and "tabs over spaces" not in r_diet["injected_text"]
    r_work_pref = search.recall(inst, "What are my work preferences?", mode="explicit_recall")
    assert r_work_pref["abstained"] is True and r_work_pref["tokens_injected"] == 0

    # Chad #3 + Pass 2 #1: Auto-turn MUST NOT hijack on "What are my Acme travel preferences?"
    # (even when the saved Acme preference literally contains the word "preferences"!)
    ledger.remember(inst, "Prefer concise replies with runnable commands.", kind="preference", project="acme", confirmed=True)
    ledger.remember(inst, "My communication preferences are short emails.", kind="preference", project="acme", confirmed=True)
    r_auto_hijack = search.recall(inst, "What are my Acme travel preferences?", mode="auto_turn")
    assert r_auto_hijack["abstained"] is True and r_auto_hijack["tokens_injected"] == 0

    # Opus #5: Unconfirmed remember --key MUST NOT overwrite a confirmed fact!
    ledger.remember(inst, key="app.region", value="us-east-1", project="app", confirmed=True)
    with pytest.raises(ledger.LedgerError, match="ERR_AUTHORITY_BLOCKED"):
        ledger.remember(inst, key="app.region", value="eu-west-1", project="app", confirmed=False)
    assert search.fact_get(inst, "app.region")["facts"][0]["value"] == "us-east-1"

    # Chad #6b: Replaying confirmed remember --id WITHOUT standing flags MUST preserve existing standing rule!
    st_res = ledger.remember(
        inst,
        "Never deploy on Fridays.",
        kind="constraint",
        standing=True,
        triggers=["deploy"],
        confirmed=True,
        record_id="rec-friday-rule",
    )
    assert st_res["action"] == "created"
    replay = ledger.remember(
        inst,
        "Never deploy on Fridays.",
        kind="constraint",
        confirmed=True,
        record_id="rec-friday-rule",
    )
    assert replay["action"] == "unchanged"
    # Chad Pass 2 #2: Omitting kind (defaults to 'note') or omitting confirmed MUST fail closed & keep rule firing!
    with pytest.raises(ledger.LedgerError, match="ERR_STANDING_INVALID"):
        ledger.remember(inst, "Never deploy on Fridays.", confirmed=True, record_id="rec-friday-rule")
    with pytest.raises(ledger.LedgerError, match="ERR_STANDING_PROVENANCE"):
        ledger.remember(inst, "Never deploy on Fridays.", kind="constraint", confirmed=False, record_id="rec-friday-rule")
    assert search.recall(inst, "Can we deploy tonight?", mode="auto_turn")["abstained"] is False

    # Chad Pass 2 #3: Repeating identical mixed-case standing triggers on note() MUST deduplicate, never hit cap!
    for i in range(6):
        rn_mix = ledger.note(
            inst,
            MemoryEvent(
                event_id=f"ev-weekly-{i}",
                timestamp=f"2027-01-01T00:0{i}:00Z",
                space="personal",
                kind="constraint",
                content="Never send the Weekly Report before finance sign-off.",
                standing=True,
                triggers=("Weekly Report",),
            ),
        )
        if i == 0:
            assert rn_mix["stored"] is True
        else:
            assert rn_mix["action"] == "dedup"
    assert search.recall(inst, "Send the weekly report now", mode="auto_turn")["abstained"] is False

    # Chad #6a: note() upgrading identical text to standing=True + triggers MUST NOT silently dedup!
    n1 = ledger.note(
        inst,
        MemoryEvent(
            event_id="ev-upgrade-1",
            timestamp="2027-01-01T00:00:00Z",
            space="personal",
            kind="constraint",
            content="Never drop staging schemas.",
            standing=False,
        ),
    )
    assert n1["stored"] is True
    n2 = ledger.note(
        inst,
        MemoryEvent(
            event_id="ev-upgrade-2",
            timestamp="2027-01-01T00:01:00Z",
            space="personal",
            kind="constraint",
            content="Never drop staging schemas.",
            standing=True,
            triggers=("staging schemas",),
        ),
    )
    assert n2["stored"] is True and n2["action"] != "dedup"
    assert search.recall(inst, "Should I reset staging schemas?", mode="auto_turn")["abstained"] is False

    # Chad #4, Chad #5, Opus #2, Opus #3: Markdown edit-apply checks
    ed_path = tmp_path / "edits.md"
    human_md.export_markdown(inst, ed_path)
    orig_md = ed_path.read_text(encoding="utf-8")

    # Chad #4: Changing project_id = "general" -> "work" in a personal vault MUST be rejected!
    bad_proj_path = tmp_path / "bad_proj.md"
    bad_proj_path.write_text(orig_md.replace('project_id = "general"', 'project_id = "work"', 1), encoding="utf-8")
    with pytest.raises(TruthValidationError, match="ERR_SCOPE_MISMATCH"):
        human_md.plan_edit_apply(inst, bad_proj_path)

    # Chad #5: Clearing triggers = [] on a standing rule MUST be rejected!
    bad_trig_path = tmp_path / "bad_trig.md"
    bad_trig_path.write_text(orig_md.replace('triggers = ["deploy"]', "triggers = []", 1), encoding="utf-8")
    with pytest.raises(TruthValidationError, match="ERR_STANDING_TRIGGERS_REQUIRED"):
        human_md.plan_edit_apply(inst, bad_trig_path)

    # Opus #2 & #3: Editing body regenerates auto-title (no stale old claim prefix) & CLI dry-run prints notice!
    body_edit_path = tmp_path / "body_edit.md"
    body_edit_path.write_text(
        orig_md.replace("I prefer tabs over spaces.", "I prefer 2-space indentation.", 1),
        encoding="utf-8",
    )
    # Only replace the body occurrence (keep title as old body to simulate user editing body only!)
    lines = orig_md.splitlines()
    for i, ln in enumerate(lines):
        if ln == "I prefer tabs over spaces.":
            lines[i] = "I prefer 2-space indentation."
            break
    body_edit_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    dry_cli = subprocess.run(
        [str(wrapper), "edit-apply", str(body_edit_path), "--instance", str(inst)],
        check=True, capture_output=True, text=True,
    )
    assert "not applied" in dry_cli.stdout.lower()
    subprocess.run(
        [str(wrapper), "edit-apply", str(body_edit_path), "--yes", "--instance", str(inst)],
        check=True, capture_output=True, text=True,
    )
    rec_after = search.recall(inst, "What are my coding preferences?", mode="explicit_recall")
    assert "2-space indentation" in rec_after["injected_text"]
    assert "tabs over spaces" not in rec_after["injected_text"]

    # Repeat export-md with --overwrite works cleanly via CLI
    subprocess.run(
        [str(wrapper), "export-md", "--instance", str(inst), "--out", str(ed_path), "--overwrite"],
        check=True, capture_output=True, text=True,
    )

    # Chad #7: Healthy vault with 25 existing concise communication preferences STILL passes doctor --smoke!
    for i in range(25):
        ledger.remember(
            inst,
            f"Prefer concise communication replies with example {i}.",
            kind="preference",
            subject="communication",
            confirmed=True,
        )
    doc = doctor.run_doctor(inst, smoke=True, command=str(wrapper))
    assert doc["ok"] is True
    sm = next(c for c in doc["checks"] if c["name"] == "round_trip_smoke")
    assert sm["status"] == "pass"

