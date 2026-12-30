"""Phase 2 retrieval tests: empty TOC, MFA->2FA replay, source search, full content & history disclosure, UTF-8 byte cap."""
from __future__ import annotations

import json
from pathlib import Path

from brill_brain import ledger, search, store


def test_empty_brain_toc_contains_day_one_quickstart(tmp_path: Path):
    inst = tmp_path / "fresh"
    store.init_instance(inst, name="fresh", principal="Taylor Kim")

    toc = search.build_toc(inst)
    assert "empty brain" in toc.lower()
    assert "brill-brain remember" in toc
    assert len(toc.encode("utf-8")) < 2048


def test_mfa_synonym_finds_2fa_fact_on_extracted_core(tmp_path: Path):
    inst = tmp_path / "acme"
    store.init_instance(inst, name="acme", principal="Alex Rivera")

    ledger.remember(
        inst,
        key="cloud.dashboard_2fa_status",
        value="Authenticator app enabled for all admin accounts",
        project="security",
        confirmed=True,
    )
    ledger.remember(inst, key="cloud.region", value="Sydney ap-southeast-2", project="infra", confirmed=True)

    res = search.search(inst, "Does the dashboard support MFA?")
    ids = [h["id"] for h in res["hits"]]
    assert "cloud.dashboard_2fa_status" in ids
    fact_hit = next(h for h in res["hits"] if h["id"] == "cloud.dashboard_2fa_status")
    assert fact_hit["value"] == "Authenticator app enabled for all admin accounts"
    assert fact_hit["source_id"].startswith("src-")


def test_spelling_synonym_source_search_and_explicit_empty(tmp_path: Path):
    """M4 regression: source-only text must be searchable via default search and entities=['source']."""
    inst = tmp_path / "acme2"
    store.init_instance(inst, name="acme2")

    ledger.remember(inst, "Keep team headphones charged on the studio desk.", kind="note", project="office")
    ledger.remember(inst, "Organised quarterly rollout schedule.", kind="note", project="ops")
    ledger.remember(
        inst,
        key="infra.db_engine",
        value="PostgreSQL 17",
        source_text="Architecture memo from Priya noted unique_citation_token_7788 in section 4.",
        confirmed=True,
    )

    assert len(search.search(inst, "headset studio", entities=["record"])["hits"]) == 1
    assert len(search.search(inst, "organized launch", entities=["record"])["hits"]) == 1

    # Source-only text is discoverable!
    src_hits = search.search(inst, "unique_citation_token_7788", entities=["source"])["hits"]
    assert len(src_hits) == 1
    assert src_hits[0]["entity"] == "source"

    # Unrelated coding prompt returns explicit empty results
    empty = search.search(inst, "python fibonacci recursion benchmark")
    assert empty["hits"] == []
    assert empty["sessions"] == []


def test_compact_fact_get_and_full_source_plus_history_truncation_disclosure(tmp_path: Path):
    """M4 regression: detailed lookup returns unclipped >480 char source_content and discloses history truncation."""
    inst = tmp_path / "compact"
    store.init_instance(inst, name="compact")

    long_source = "A" * 520 + " END_MARKER_520"
    ledger.remember(inst, key="cloud.service_00", value="v0", source_text=long_source, confirmed=True)
    for i in range(1, 13):
        ledger.correct(inst, "cloud.service_00", f"v{i}", reason=f"step {i}", source_text=long_source, confirmed=True)

    # Full unclipped source + history truncation disclosure when history_limit=5
    det = search.fact_get(inst, "cloud.service_00", detail=True, history_limit=5)
    item = det["facts"][0]
    assert "END_MARKER_520" in item["source_content"]
    assert item["history_total"] == 12
    assert len(item["history"]) == 5
    assert item["history_truncated"] is True
    assert det["truncated"] is True

    # Compact wildcard omits provenance blobs
    for i in range(1, 15):
        ledger.remember(inst, key=f"cloud.service_{i:02d}", value=f"enabled-v{i}", source_text=long_source, confirmed=True)
    compact_res = search.fact_get(inst, "cloud.*")
    detail_res = search.fact_get(inst, "cloud.*", detail=True)
    assert compact_res["compact"] is True
    assert "source_content" not in compact_res["facts"][0]
    assert len(json.dumps(compact_res)) * 2 < len(json.dumps(detail_res))


def test_multilingual_toc_strictly_bounded_in_utf8_bytes(tmp_path: Path):
    """L1 regression: TOC enforces <= 4096 UTF-8 bytes even with multi-byte Unicode text."""
    inst = tmp_path / "utf8toc"
    store.init_instance(inst, name="utf8toc")
    for i in range(35):
        ledger.remember(
            inst,
            f"プロジェクト設定と検証ルール番号 {i} 🚀 日本語テキスト",
            kind="preference" if i < 10 else "action",
            project=f"proj-{i % 10}",
            title=f"設定項目 {i} 🚀 日本語タイトル長め",
        )
        ledger.remember(inst, key=f"ns{i % 12}.item_{i:02d}", value="データ", project=f"proj-{i % 10}")

    toc = search.build_toc(inst)
    assert len(toc.encode("utf-8")) <= 4096
