"""Regression tests for real-world multi-paragraph vaults (headline titles, excerpting, duration, ambient entities)."""
from __future__ import annotations

from pathlib import Path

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

