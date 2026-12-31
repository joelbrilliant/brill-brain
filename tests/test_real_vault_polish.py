"""Regression tests for real-world multi-paragraph vaults (headline titles, excerpting, duration, ambient entities)."""
from __future__ import annotations

from pathlib import Path

import pytest

from brill_brain import ledger, preview, search, store
from brill_brain.truth import estimate_tokens


def test_distinct_record_title_is_preserved_in_recall_and_preview(tmp_path: Path) -> None:
    d = tmp_path / "vault"
    store.init_instance(d, name="headline-test", scope="work")
    ledger.remember(
        d,
        title="Never run LegacyOffice on the build Mac; use WebKit or python-docx",
        text=(
            "On 12 November the audit session launched an automated check at 9.15am to verify policy "
            "exports and the converter hung for forty minutes while filling temporary disk space."
        ),
        kind="constraint",
        project="ops",
        space="work",
        confirmed=True,
        source_type="user_direct",
        record_id="rec-no-legacyoffice",
    )
    res = search.recall(d, "Should I run LegacyOffice on the build Mac to inspect docx files?", scope="work")
    assert res["abstained"] is False
    assert "Never run LegacyOffice" in res["injected_text"]
    assert "WebKit" in res["injected_text"]

    prev = preview.preview_instance(d, "Should I run LegacyOffice on the build Mac to inspect docx files?", scope="work")
    assert prev["would_load"] is True
    assert "Never run LegacyOffice" in prev["lines"][0]["text"]


def test_verbose_record_is_compacted_instead_of_dropped_by_budget(tmp_path: Path) -> None:
    d = tmp_path / "vault"
    store.init_instance(d, name="verbose-test", scope="work")
    filler = " ".join(f"background detail sentence number {i} covering quarterly rollout milestones." for i in range(95))
    ledger.remember(
        d,
        title="Atlas portal redesign uses Direction D1, The Path",
        text=f"Decision recorded 15 December. {filler} Final pick confirmed as Direction D1.",
        kind="decision",
        project="atlas",
        space="work",
        confirmed=True,
        source_type="user_direct",
        record_id="rec-atlas-redesign",
    )
    res = search.recall(d, "Which redesign direction did we pick for Atlas?", scope="work", max_tokens=200)
    assert res["abstained"] is False
    assert "Direction D1" in res["injected_text"]
    assert estimate_tokens(res["injected_text"]) <= 200
    assert res["tokens_injected"] <= 200


def test_how_long_matches_duration_and_alnum_ident_splits_cleanly(tmp_path: Path) -> None:
    d = tmp_path / "vault"
    store.init_instance(d, name="duration-test", scope="work")
    ledger.remember(
        d,
        key="acme.data_deletion_after_termination",
        value="Customer accounts and data are deleted within sixty (60) days of contract termination.",
        project="compliance",
        space="work",
        confirmed=True,
        source_type="user_direct",
    )
    ledger.remember(
        d,
        key="company.soc2_type1_report_timing",
        value="Expected January 2027 after initial audit window.",
        project="compliance",
        space="work",
        confirmed=True,
        source_type="user_direct",
    )
    r_dur = search.recall(d, "How long after contract termination does Acme delete customer data?", scope="work")
    assert r_dur["abstained"] is False
    assert "sixty (60) days" in r_dur["injected_text"]

    r_soc = search.recall(d, "When is the SOC 2 Type 1 report expected?", scope="work")
    assert r_soc["abstained"] is False
    assert "January 2027" in r_soc["injected_text"]


def test_ambient_vault_company_name_does_not_block_or_outrank_higher_coverage_facts(tmp_path: Path) -> None:
    d = tmp_path / "vault"
    store.init_instance(d, name="ambient-test", scope="work")
    # Seed 28 routine company-wide entries so "Kestrel" is an ambient vault-wide entity (>=18% df on >=25 docs)
    for i in range(28):
        ledger.remember(
            d,
            key=f"kestrel.routine_log_{i:02d}",
            value=f"Kestrel routine backup database check item {i} passed.",
            project="kestrel",
            space="work",
            confirmed=True,
            source_type="user_direct",
        )
    ledger.remember(
        d,
        key="oss.github_stars",
        value="9,703 stars on GitHub",
        project="oss",
        space="work",
        confirmed=True,
        source_type="user_direct",
    )
    ledger.remember(
        d,
        key="model_api.hosting_infrastructure",
        value="No part of inference or customer databases runs in AWS.",
        project="model-api",
        space="work",
        confirmed=True,
        source_type="user_direct",
    )

    r_stars = search.recall(d, "How many GitHub stars does open-source Kestrel have?", scope="work")
    assert r_stars["abstained"] is False
    assert "9,703" in r_stars["injected_text"]

    r_aws = search.recall(d, "Does Kestrel Model API inference or customer database run in AWS?", scope="work")
    assert r_aws["abstained"] is False
    assert "No part of inference" in r_aws["injected_text"]
    assert r_aws["items"][0]["id"] == "model_api.hosting_infrastructure"


def test_utility_convert_into_a_json_array_and_git_rebase_stay_silent(tmp_path: Path) -> None:
    d = tmp_path / "vault"
    store.init_instance(d, name="util-test", scope="work")
    ledger.remember(
        d,
        title="Quarterly GTM notes on array pipelines and merge reviews",
        text="Review array batch sizing and git merge gates before Q3 release.",
        kind="note",
        project="ops",
        space="work",
        confirmed=True,
        source_type="user_direct",
    )
    assert search.recall(d, "Convert these three bullet points into a JSON array.", scope="work")["abstained"] is True
    assert search.recall(d, "Why did my git rebase stop with a merge conflict?", scope="work")["abstained"] is True


def test_forgotten_fact_repeated_in_another_record_title_is_suppressed_everywhere(tmp_path: Path) -> None:
    """Chad P1 #1: forgotten fact value repeated in another record's title never leaks to recall, preview, or ML."""
    from brill_brain import semantic

    d = tmp_path / "vault"
    store.init_instance(d, name="title-tombstone", scope="work")
    ledger.remember(
        d,
        key="secret.token",
        value="RedactedSecretPhrase99",
        project="ops",
        space="work",
        confirmed=True,
        source_type="user_direct",
    )
    ledger.remember(
        d,
        title="RedactedSecretPhrase99",
        text="Atlas backup schedule runs every Sunday at 02:00 UTC.",
        kind="note",
        project="atlas",
        space="work",
        confirmed=True,
        source_type="user_direct",
        record_id="rec-atlas-backup",
    )
    ledger.forget(d, "secret.token", space="work", reason="user_forget")

    seen_docs: list[str] = []

    class SpyHook:
        tau_veto = -0.5
        tau_rescue = 3.5
        top_k = 8

        def has_embedder(self) -> bool:
            return True

        def has_verifier(self) -> bool:
            return True

        def rank_candidates(self, vault_key, write_seq, query, items, top_k):
            seen_docs.extend(doc for _, doc in items)
            return [cid for cid, _ in items[:top_k]]

        def verify_candidates(self, query, docs):
            seen_docs.extend(docs)
            return [semantic.SemanticCandidateScore(score=5.0, span="ok") for _ in docs]

    r = search.recall(d, "What is the Atlas backup schedule?", scope="work", semantic_hook=SpyHook())
    assert "RedactedSecretPhrase99" not in r["injected_text"]
    p = preview.preview_instance(d, "What is the Atlas backup schedule?", scope="work")
    assert all("RedactedSecretPhrase99" not in ln["text"] for ln in p["lines"])
    assert all("RedactedSecretPhrase99" not in doc for doc in seen_docs)


def test_standing_rule_falls_back_to_intact_body_when_distinct_title_exceeds_budget(tmp_path: Path) -> None:
    """Chad P1 #2: distinct title must not push a valid standing safety rule past MAX_STANDING_TOKENS."""
    d = tmp_path / "vault"
    store.init_instance(d, name="standing-budget", scope="work")
    # ~86-token body + ~22-token distinct title = ~108 tokens (> 100 standing ceiling)
    body = (
        "Never export customer telemetry or raw billing rows to external spreadsheets without written "
        "approval from the operations lead, security officer, and account owner during any quarterly "
        "audit review cycle or partner onboarding check across production environments, staging mirrors, "
        "or local developer exports."
    )
    title = "Strict compliance export prohibition across external partner spreadsheets and audit dumps"
    assert estimate_tokens(f"- {body}") <= 95
    assert estimate_tokens(f"- {title}: {body}") > 100
    ledger.remember(
        d,
        title=title,
        text=body,
        kind="constraint",
        project="compliance",
        space="work",
        standing=True,
        triggers=("external spreadsheets",),
        confirmed=True,
        source_type="user_direct",
        record_id="rec-standing-export",
    )
    res = search.recall(
        d,
        "Can I copy these rows into external spreadsheets?",
        scope="work",
        project="compliance",
        mode="auto_turn",
    )
    assert res["abstained"] is False
    assert "Never export customer telemetry" in res["injected_text"]
    assert res["tokens_injected"] <= 100


def test_unspaced_cjk_compaction_preserves_prefix_text_and_preview_parity(tmp_path: Path) -> None:
    """Chad P1 #3: unspaced Japanese text compacts cleanly with UTF-8 cut and keeps preview parity."""
    d = tmp_path / "vault"
    store.init_instance(d, name="cjk-compact", scope="work")
    jp_body = "Atlas" + ("日本語の長文記録テストデータ確認用テキスト" * 16)
    ledger.remember(
        d,
        title="Atlas日本語設計メモ",
        text=jp_body,
        kind="note",
        project="atlas",
        space="work",
        confirmed=True,
        source_type="user_direct",
        record_id="rec-jp-atlas",
    )
    res = search.recall(d, "Tell me about Atlas", scope="work", max_tokens=80)
    assert res["abstained"] is False
    assert res["tokens_injected"] <= 80
    assert res["injected_text"].startswith("- ")
    assert "日本語" in res["injected_text"]
    assert res["injected_text"].strip() != "..."

    prev = preview.preview_instance(d, "Tell me about Atlas", scope="work", max_tokens=80)
    assert prev["would_load"] is True
    assert prev["lines"][0]["text"] == res["injected_text"][2:].strip()


def test_standing_rule_fires_for_dominant_workspace_project_without_repeating_name(tmp_path: Path) -> None:
    """Workspace-wide standing safety constraints must fire on trigger without repeating company name,
    while narrow sub-projects and 50/50 multi-project vaults stay project-scoped."""
    d = tmp_path / "vault-dom"
    store.init_instance(d, name="dom-ws", scope="work")
    for i in range(28):
        ledger.remember(
            d,
            title=f"Northstar routine update {i}",
            text=f"Northstar internal operations log entry number {i} recorded for quarterly planning.",
            kind="note",
            project="northstar",
            space="work",
            confirmed=True,
            source_type="user_direct",
            record_id=f"rec-ns-{i}",
        )
    for i in range(4):
        ledger.remember(
            d,
            title=f"Subproj alpha note {i}",
            text=f"Alpha team ticket item {i} for local testing.",
            kind="note",
            project="alpha",
            space="work",
            confirmed=True,
            source_type="user_direct",
            record_id=f"rec-alpha-{i}",
        )
    ledger.remember(
        d,
        title="Do not use fax for customer notices; stick to portal",
        text="Never send customer security notices over fax; always use the verified portal.",
        kind="constraint",
        project="northstar",
        space="work",
        standing=True,
        triggers=("fax",),
        confirmed=True,
        source_type="user_direct",
        record_id="rec-standing-no-fax",
    )
    ledger.remember(
        d,
        title="Alpha freeze window",
        text="Never deploy Alpha on Mondays during maintenance.",
        kind="constraint",
        project="alpha",
        space="work",
        standing=True,
        triggers=("monday",),
        confirmed=True,
        source_type="user_direct",
        record_id="rec-standing-alpha-mon",
    )

    # Dominant workspace rule fires on trigger without repeating 'northstar' when no conflicting project is specified.
    r_dom = search.recall(d, "I'll just send the client notice on fax now", scope="work", mode="auto_turn")
    assert r_dom["abstained"] is False
    assert "Never send customer security notices over fax" in r_dom["injected_text"]

    # Explicit unrelated project= MUST NOT be overridden by another project's document dominance (Chad P1 #3).
    r_sub = search.recall(d, "Send it on fax", scope="work", project="alpha", mode="auto_turn")
    assert "fax" not in r_sub["injected_text"].lower()
    r_q_other = search.recall(d, "Send the alpha client notice on fax", scope="work", mode="auto_turn")
    assert "fax" not in r_q_other["injected_text"].lower()

    # Narrow sub-project standing rule ('alpha', 4/34 docs) still stays scoped when 'alpha' is omitted.
    r_narrow = search.recall(d, "Can we ship our routine update on Monday?", scope="work", mode="auto_turn")
    assert "Never deploy Alpha on Mondays" not in r_narrow["injected_text"]

    # Equal 50/50 multi-project vault must NOT treat either project as dominant workspace.
    d2 = tmp_path / "vault-split"
    store.init_instance(d2, name="split-ws", scope="work")
    for i in range(18):
        ledger.remember(
            d2,
            title=f"Orion log {i}",
            text=f"Orion service entry {i}.",
            kind="note",
            project="orion",
            space="work",
            confirmed=True,
            source_type="user_direct",
            record_id=f"rec-orion-{i}",
        )
        ledger.remember(
            d2,
            title=f"Vega log {i}",
            text=f"Vega service entry {i}.",
            kind="note",
            project="vega",
            space="work",
            confirmed=True,
            source_type="user_direct",
            record_id=f"rec-vega-{i}",
        )
    ledger.remember(
        d2,
        title="Orion pager prohibition",
        text="Never page Orion contractors on Sundays.",
        kind="constraint",
        project="orion",
        space="work",
        standing=True,
        triggers=("pager",),
        confirmed=True,
        source_type="user_direct",
        record_id="rec-orion-pager",
    )
    r_split = search.recall(d2, "Should I test the pager for Vega?", scope="work", project="vega", mode="auto_turn")
    assert "Orion" not in r_split["injected_text"]


def test_verbose_standing_rule_compacts_within_100_token_ceiling_with_preview_parity(tmp_path: Path) -> None:
    """Long real-world standing safety constraints (>100 tokens) compact cleanly inside the 100-token ceiling."""
    d = tmp_path / "vault-verbose-standing"
    store.init_instance(d, name="verbose-standing", scope="work")
    long_body = (
        "Applies to every outbound message and attachment sent to external partners, prospects, and sister entities. "
        + ("Include only confirmed public outcomes and remove internal architecture diagrams, hostnames, and tool logs. " * 6)
        + "Never attach raw penetration test findings or full pentest reports; share the signed attestation letter only."
    )
    title = "External messages: answer only what was asked and cut internal detail"
    assert estimate_tokens(f"- {long_body}") > 150
    ledger.remember(
        d,
        title=title,
        text=long_body,
        kind="constraint",
        project="work",
        space="work",
        standing=True,
        triggers=("pen test", "pentest"),
        confirmed=True,
        source_type="user_direct",
        record_id="rec-standing-verbose-pentest",
    )

    res = search.recall(
        d,
        "Are we sharing too much information with our partner about our pen test?",
        scope="work",
        mode="auto_turn",
    )
    assert res["abstained"] is False
    assert res["tokens_injected"] <= 100
    assert "External messages" in res["injected_text"]
    assert "penetration test" in res["injected_text"].lower() or "pentest" in res["injected_text"].lower()

    prev = preview.preview_instance(
        d,
        "Are we sharing too much information with our partner about our pen test?",
        scope="work",
        mode="auto_turn",
    )
    assert prev["would_load"] is True
    assert prev["lines"][0]["text"] == res["injected_text"][2:].strip()
    assert estimate_tokens(f"- {prev['lines'][0]['text']}") <= 100

    # Tiny max_tokens (<36) must still respect the strict ceiling and abstain cleanly rather than emit a broken stub.
    r_tiny = search.recall(d, "Check our pen test policy", scope="work", mode="auto_turn", max_tokens=20)
    assert r_tiny["abstained"] is True
    assert r_tiny["tokens_injected"] == 0


def test_standing_compaction_never_reverses_prohibition_or_displaces_intact_rule(tmp_path: Path) -> None:
    """Chad P1 #1, #2, #4 + VaultRouter scope='both' query_terms regressions."""
    from brill_brain.vaults import VaultRouter

    # 1. P1 #1: Compaction must never strip sentence-initial 'Never' from a trailing prohibition!
    d = tmp_path / "vault-prohib"
    store.init_instance(d, name="prohib", scope="work")
    ledger.remember(
        d,
        title="Payroll handling rule",
        text=("Log all events. " * 24) + "Never send payroll records to outside partners or their representatives.",
        kind="constraint",
        project="work",
        space="work",
        standing=True,
        triggers=("payroll",),
        confirmed=True,
        source_type="user_direct",
        record_id="rec-standing-payroll-long",
        observed_at="2026-12-30T12:00:00Z",
    )
    r1 = search.recall(d, "Can I send payroll?", scope="work", mode="auto_turn")
    assert r1["abstained"] is False
    assert r1["tokens_injected"] <= 100
    assert "Never send payroll records" in r1["injected_text"]
    assert "... send payroll records" not in r1["injected_text"]

    # 2. P1 #2: A newer verbose standing rule must NOT displace an older intact safety rule sharing the trigger!
    ledger.remember(
        d,
        title="Payroll short ban",
        text="Never share payroll spreadsheets.",
        kind="constraint",
        project="work",
        space="work",
        standing=True,
        triggers=("payroll",),
        confirmed=True,
        source_type="user_direct",
        record_id="rec-standing-payroll-short",
        observed_at="2026-12-29T12:00:00Z",
    )
    r2 = search.recall(d, "Can I send payroll?", scope="work", mode="auto_turn")
    assert r2["abstained"] is False
    assert r2["tokens_injected"] <= 100
    assert "Never share payroll spreadsheets." in r2["injected_text"]
    assert "Never send payroll records" in r2["injected_text"]

    # 3. P1 #4: Tombstoned duplicates must NOT inflate n_docs / project_doc_counts past dominance threshold (14/24 -> 15/25).
    d_tomb = tmp_path / "vault-tomb-dom"
    store.init_instance(d_tomb, name="tomb-dom", scope="work")
    for i in range(13):
        ledger.remember(
            d_tomb,
            title=f"Orion entry {i}",
            text=f"Orion routine operational record {i} logged.",
            kind="note",
            project="orion",
            space="work",
            confirmed=True,
            source_type="user_direct",
            record_id=f"rec-orion-{i}",
        )
    for i in range(10):
        ledger.remember(
            d_tomb,
            title=f"Other entry {i}",
            text=f"Separate project {i} operational entry.",
            kind="note",
            project=f"sub{i}",
            space="work",
            confirmed=True,
            source_type="user_direct",
            record_id=f"rec-sub-{i}",
        )
    ledger.remember(
        d_tomb,
        title="Orion pager rule",
        text="Never page contractors on Sundays.",
        kind="constraint",
        project="orion",
        space="work",
        standing=True,
        triggers=("pager",),
        confirmed=True,
        source_type="user_direct",
        record_id="rec-orion-pager",
    )
    # Currently 14 orion / 24 total (< 25). Add a record + identical duplicate, then forget the first so the duplicate is tombstoned!
    ledger.remember(
        d_tomb,
        title="Dup A",
        text="DuplicateOrionPayload999",
        kind="note",
        project="orion",
        space="work",
        confirmed=True,
        source_type="user_direct",
        record_id="rec-dup-a",
    )
    ledger.remember(
        d_tomb,
        title="Dup B",
        text="DuplicateOrionPayload999",
        kind="note",
        project="orion",
        space="work",
        confirmed=True,
        source_type="user_direct",
        record_id="rec-dup-b",
    )
    ledger.forget(d_tomb, "rec-dup-a", space="work")
    # Live eligible count is still 14 orion / 24 total (Dup B is suppressed by content tombstone); rule must NOT activate!
    r_tomb = search.recall(d_tomb, "Should I test the pager?", scope="work", mode="auto_turn")
    assert "Never page contractors" not in r_tomb["injected_text"]

    # 4. VaultRouter(scope="both") passes query_terms to pack_admitted_units so trailing prohibitions survive compaction!
    router = VaultRouter(tmp_path / "ws-both")
    wdir = router.vault_dir("work", create=True)
    router.vault_dir("personal", create=True)
    ledger.remember(
        wdir,
        title="External rule",
        text=("Log all outbound mail. " * 22) + "Never attach raw penetration test findings to partner messages.",
        kind="constraint",
        project="work",
        space="work",
        standing=True,
        triggers=("pen test",),
        confirmed=True,
        source_type="user_direct",
        record_id="rec-both-pentest",
    )
    r_both = router.recall("Are we sharing too much with our pen test?", scope="both", mode="auto_turn")
    assert r_both["abstained"] is False
    assert r_both["tokens_injected"] <= 100
    assert "Never attach raw penetration test findings" in r_both["injected_text"]

    # 5. Chad Pass 2 P1 #1: Markdown bullets under a governing negation ('Do not:\n- Send payroll...') stay glued!
    d_md = tmp_path / "vault-md-neg"
    store.init_instance(d_md, name="md-neg", scope="work")
    ledger.remember(
        d_md,
        title="Payroll list rule",
        text=("Log all events. " * 24) + "Do not:\n- Share passwords.\n- Send payroll records to outside partners.",
        kind="constraint",
        project="work",
        space="work",
        standing=True,
        triggers=("payroll",),
        confirmed=True,
        source_type="user_direct",
        record_id="rec-md-neg",
    )
    r_md = search.recall(d_md, "Can I send payroll?", scope="work", mode="auto_turn")
    assert r_md["abstained"] is False
    assert r_md["tokens_injected"] <= 100
    assert "Do not:" in r_md["injected_text"]
    assert "Send payroll records" in r_md["injected_text"]
    assert "... Send payroll records" not in r_md["injected_text"]

    # 6. Chad Pass 2 P1 #2: Long prohibition sentence (348 chars = 88 tokens) fits intact instead of returning filler!
    d_long = tmp_path / "vault-long-prohib"
    store.init_instance(d_long, name="long-prohib", scope="work")
    long_prohib = (
        "Never send raw payroll ledger exports, employee compensation spreadsheets, bank routing tables, "
        "tax withholding schedules, superannuation transfer files, bonus approval memos, or unredacted "
        "contractor invoices to external partners, auditors, or third-party vendors without signed "
        "written approval from both finance leadership and security operations."
    )
    assert len(long_prohib) > 330 and estimate_tokens(f"- {long_prohib}") <= 95
    ledger.remember(
        d_long,
        title="Extended payroll ban",
        text=("Log all routine operational events carefully. " * 14) + long_prohib,
        kind="constraint",
        project="work",
        space="work",
        standing=True,
        triggers=("payroll",),
        confirmed=True,
        source_type="user_direct",
        record_id="rec-long-prohib",
    )
    r_long = search.recall(d_long, "Can I send payroll?", scope="work", mode="auto_turn")
    assert r_long["abstained"] is False
    assert r_long["tokens_injected"] <= 100
    assert "Never send raw payroll ledger exports" in r_long["injected_text"]
    assert "security operations." in r_long["injected_text"]

    # 7. Chad Pass 2 P2 #3: VaultRouter(scope="both") receipts record compacted rendered-line tokens, not raw text!
    router2 = VaultRouter(tmp_path / "ws-receipts")
    w2 = router2.vault_dir("work", create=True)
    p2 = router2.vault_dir("personal", create=True)
    ledger.remember(
        w2,
        title="Work verbose rule",
        text=("Work operational filler line. " * 18) + "Never transmit payroll bundles externally.",
        kind="constraint",
        project="work",
        space="work",
        standing=True,
        triggers=("payroll",),
        confirmed=True,
        source_type="user_direct",
        record_id="rec-w-rec",
    )
    ledger.remember(
        p2,
        title="Personal verbose rule",
        text=("Personal archival filler line. " * 18) + "Never share personal payroll slips online.",
        kind="constraint",
        project="personal",
        space="personal",
        standing=True,
        triggers=("payroll",),
        confirmed=True,
        source_type="user_direct",
        record_id="rec-p-rec",
    )
    r_rec = router2.recall("Can I share payroll?", scope="both", mode="auto_turn", persist_receipt=True)
    assert r_rec["abstained"] is False
    assert r_rec["tokens_injected"] <= 100
    for sc, vd in (("work", w2), ("personal", p2)):
        sc_lines = [it["line"] for it in r_rec["items"] if it["scope"] == sc]
        expected_toks = estimate_tokens("\n".join(sc_lines))
        with store.connect_ro(vd) as con:
            row = con.execute("SELECT tokens_injected FROM recall_receipts ORDER BY rowid DESC LIMIT 1").fetchone()
            assert row is not None
            assert int(row[0]) == expected_toks

    # 8. Chad Pass 3/4 P1 #1: Multi-sentence earlier bullets (both multiline and single-line) keep 'Do not:' header!
    for tag, body_tail in (
        ("hyphen", "Do not:\n- Share passwords. Rotate credentials immediately.\n- Send payroll records to outside partners."),
        ("plus", "Do not:\n+ Share passwords. Rotate credentials immediately.\n+ Send payroll records to outside partners."),
        ("numbered", "Do not:\n1. Share passwords. Rotate credentials immediately.\n2. Send payroll records to outside partners."),
        ("sl-hyphen", "Do not: - Share passwords. Rotate credentials immediately. - Send payroll records to outside partners."),
        ("sl-plus", "Do not: + Share passwords. Rotate credentials immediately. + Send payroll records to outside partners."),
        ("sl-star", "Do not: * Share passwords. Rotate credentials immediately. * Send payroll records to outside partners."),
        ("sl-bullet", "Do not: • Share passwords. Rotate credentials immediately. • Send payroll records to outside partners."),
        ("sl-num-dot", "Do not: 1. Share passwords. Rotate credentials immediately. 2. Send payroll records to outside partners."),
        ("sl-num-par", "Do not: 1) Share passwords. Rotate credentials immediately. 2) Send payroll records to outside partners."),
    ):
        d_ms = tmp_path / f"vault-ms-{tag}"
        store.init_instance(d_ms, name=f"ms-{tag}", scope="work")
        ledger.remember(
            d_ms,
            title=f"Payroll {tag} rule",
            text=("Log all events. " * 24) + body_tail,
            kind="constraint",
            project="work",
            space="work",
            standing=True,
            triggers=("payroll",),
            confirmed=True,
            source_type="user_direct",
            record_id=f"rec-ms-{tag}",
        )
        r_ms = search.recall(d_ms, "Can I send payroll?", scope="work", mode="auto_turn")
        assert r_ms["abstained"] is False
        assert r_ms["tokens_injected"] <= 100
        assert "Do not:" in r_ms["injected_text"], f"{tag}: {r_ms['injected_text']}"
        assert "Send payroll records" in r_ms["injected_text"], f"{tag}: {r_ms['injected_text']}"
        assert "... Send payroll records" not in r_ms["injected_text"], f"{tag}: {r_ms['injected_text']}"

    # 9. Chad Pass 3 P2 #2: Exact-fit prohibitions (88 tokens at budget 88; 100 tokens at budget 100) must NOT truncate!
    r_exact_88 = search.recall(d_long, "Can I send payroll?", scope="work", mode="auto_turn", max_tokens=88)
    assert r_exact_88["abstained"] is False
    assert r_exact_88["tokens_injected"] <= 88
    assert "Never send raw payroll ledger exports" in r_exact_88["injected_text"]
    assert "security operations." in r_exact_88["injected_text"]
    assert not r_exact_88["injected_text"].endswith("...")

    d_exact100 = tmp_path / "vault-exact-100"
    store.init_instance(d_exact100, name="exact-100", scope="work")
    exact_396 = (
        "Never send raw payroll ledger exports, employee compensation spreadsheets, bank routing tables, "
        "tax withholding schedules, superannuation transfer files, bonus approval memos, equity grants, "
        "or unredacted contractor invoices to external partners, auditors, or third-party vendors without "
        "signed written approval from both finance leadership, legal counsel, and security operations director today."
    )
    assert len(exact_396) == 396 and estimate_tokens(f"- {exact_396}") == 100
    ledger.remember(
        d_exact100,
        title="Exact 100 rule",
        text=("Log all routine operational events carefully. " * 14) + exact_396,
        kind="constraint",
        project="work",
        space="work",
        standing=True,
        triggers=("payroll",),
        confirmed=True,
        source_type="user_direct",
        record_id="rec-exact-100",
    )
    r_exact_100 = search.recall(d_exact100, "Can I send payroll?", scope="work", mode="auto_turn")
    assert r_exact_100["abstained"] is False
    assert r_exact_100["tokens_injected"] == 100
    assert r_exact_100["injected_text"] == f"- {exact_396}"


def test_typical_day_real_world_hardening_regressions(tmp_path: Path) -> None:
    """Regressions found by 300-turn + Typical Day walk-forward simulation:
    1. Multi-word key prefix ('model_api') not broken by compound joining ('modelapi' in vault).
    2. Compound query words ('pen test' -> 'pentest') still match split tokens during standing compaction.
    3. Pure coding utility ('Write a Python regex to parse ISO timestamps') + single sub-word of multi-word
       dotted leaf ('partner_role' / 'iso27001_status') must NOT fire A3_unique_slot in auto_turn.
    4. Auto-ID remember(text=...) must block forgotten content replay with ERR_TOMBSTONED_REPLAY unless explicitly allowed.
    """
    d = tmp_path / "vault-day"
    store.init_instance(d, name="day-hardening", scope="work")

    # 1. Compound word in an unrelated note ('modelapi') must not break 'Model API hosting regions' lookup!
    ledger.remember(
        d,
        title="Legacy typo note",
        text="Old migration memo referenced modelapi once during early testing.",
        kind="note",
        project="work",
        space="work",
        confirmed=True,
        source_type="user_direct",
        record_id="rec-typo-modelapi",
    )
    ledger.remember(
        d,
        key="model_api.hosting_regions",
        value="Sydney primary; Singapore failover active",
        project="model-api",
        space="work",
        confirmed=True,
        source_type="user_direct",
    )
    r_ma = search.recall(d, "What are the current Model API hosting regions?", scope="work", mode="explicit_recall")
    assert r_ma["abstained"] is False
    assert "Singapore failover active" in r_ma["injected_text"]

    # 2. Compound query ('pen test' when vault contains 'pentest') still selects the pen-test prohibition in compaction!
    ledger.remember(
        d,
        title="External emails: answer only what was asked",
        text=(
            "Applies to every outbound partner message and attachment across all external regions.\n\n"
            "1. Answer only what was asked. Cut internal tooling, staging mechanics, internal timelines, and side threads.\n"
            "2. Never attach raw technical pen test reports, unpatched exploit PoCs, or internal audit workbooks to external drafts without approval.\n"
            "3. Enforce automatically via standing reminders and pentest review gates."
        ),
        kind="constraint",
        project="work",
        space="work",
        standing=True,
        triggers=("pen test", "pentest"),
        confirmed=True,
        source_type="user_direct",
        record_id="rec-ext-pentest",
    )
    r_pt = search.recall(d, "Are we sharing too much with our partner about our pen test?", scope="work", mode="auto_turn")
    assert r_pt["abstained"] is False
    assert r_pt["tokens_injected"] <= 100
    assert "Never attach raw technical pen test reports" in r_pt["injected_text"]

    # 3. Coding regex utility + single sub-word of multi-word dotted leaf must stay silent in auto_turn!
    ledger.remember(
        d,
        key="company.iso27001_status",
        value="ISO internal audit scheduled for January",
        project="company",
        space="work",
        confirmed=True,
        source_type="user_direct",
    )
    ledger.remember(
        d,
        key="org.acme.partner_role",
        value="reseller-partner",
        project="org",
        space="work",
        confirmed=True,
        source_type="user_direct",
    )
    r_regex = search.recall(d, "Write a Python regex to parse ISO timestamps", scope="work", mode="auto_turn")
    assert r_regex["abstained"] is True and r_regex["tokens_injected"] == 0
    r_role = search.recall(d, "Split it per role, me being technical and Sam handling commercial.", scope="work", mode="auto_turn")
    assert r_role["abstained"] is True and r_role["tokens_injected"] == 0
    r_bare_iso = search.recall(d, "What is ISO?", scope="work", mode="auto_turn")
    assert r_bare_iso["abstained"] is True and r_bare_iso["tokens_injected"] == 0
    # Positive full-slot direct questions MUST still admit in auto_turn (Grok Build review catch)!
    for q_iso in ("What is the ISO 27001 status?", "ISO 27001 status?", "What is the current ISO 27001 status?"):
        r_iso_ok = search.recall(d, q_iso, scope="work", mode="auto_turn")
        assert r_iso_ok["abstained"] is False, f"expected admit for {q_iso!r}"
        assert "ISO internal audit" in r_iso_ok["injected_text"]

    # 4. Inferred/external and cross-entity replay of forgotten content must fail with ERR_TOMBSTONED_REPLAY!
    ledger.remember(
        d,
        title="Private errand",
        text="Evening reservation at Riverfront Bistro at 7:30pm.",
        kind="note",
        project="work",
        space="work",
        confirmed=True,
        source_type="user_direct",
        record_id="rec-bistro",
    )
    ledger.forget(d, "rec-bistro", space="work")
    with pytest.raises(ledger.LedgerError, match="ERR_TOMBSTONED_REPLAY"):
        ledger.remember(
            d,
            title="Private errand inferred replay",
            text="Evening reservation at Riverfront Bistro at 7:30pm.",
            kind="note",
            project="work",
            space="work",
            confirmed=False,
            source_type="assistant_inferred",
        )
    with pytest.raises(ledger.LedgerError, match="ERR_TOMBSTONED_REPLAY"):
        ledger.remember(
            d,
            key="personal.dinner",
            value="Evening reservation at Riverfront Bistro at 7:30pm.",
            project="work",
            space="work",
            confirmed=True,
            source_type="user_direct",
        )






