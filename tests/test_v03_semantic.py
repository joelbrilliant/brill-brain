"""Regression and security tests for the optional brill-brain[semantic] plugin hook."""
from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

import pytest

from brill_brain import config, gate, ledger, preview, search, semantic, store
from brill_brain.truth import MemoryEvent
from brill_brain.vaults import VaultRouter


class SpySemanticHook:
    """Deterministic test spy capturing every document ever passed to embedder or verifier."""

    def __init__(
        self,
        *,
        scores: dict[str, float] | None = None,
        default_score: float = 5.0,
        tau_veto: float = -0.5,
        tau_rescue: float = 3.5,
        top_k: int = 8,
        enable_embedder: bool = True,
    ) -> None:
        self.scores = dict(scores or {})
        self.default_score = default_score
        self.tau_veto = tau_veto
        self.tau_rescue = tau_rescue
        self.top_k = top_k
        self._enable_embedder = enable_embedder
        self.seen_embed_docs: list[str] = []
        self.seen_verify_docs: list[str] = []
        self.verify_calls = 0

    def has_embedder(self) -> bool:
        return self._enable_embedder

    def has_verifier(self) -> bool:
        return True

    def rank_candidates(
        self,
        vault_key: str,
        write_seq: int,
        query: str,
        items: list[tuple[str, str]],
        top_k: int,
    ) -> list[str]:
        self.seen_embed_docs.extend(doc for _, doc in items)
        return [cid for cid, _ in items[:top_k]]

    def verify_candidates(self, query: str, docs: list[str]) -> list[semantic.SemanticCandidateScore]:
        self.verify_calls += 1
        self.seen_verify_docs.extend(docs)
        out: list[semantic.SemanticCandidateScore] = []
        for d in docs:
            sc = self.default_score
            for needle, val in self.scores.items():
                if needle.lower() in d.lower():
                    sc = val
                    break
            out.append(semantic.SemanticCandidateScore(score=sc, span="matched-span"))
        return out


def test_default_config_is_zero_ml_and_rejects_remote_ollama(tmp_path: Path) -> None:
    d = tmp_path / "vault"
    store.init_instance(d, name="zero-ml", scope="work")
    cfg = config.load_config(d)
    assert cfg.semantic.enabled is False
    assert semantic.load_semantic_hook(cfg.semantic) is None

    # Non-loopback ollama_url must be rejected to keep memory strictly local
    toml_path = d / "brain.toml"
    toml_path.write_text(
        toml_path.read_text(encoding="utf-8")
        + '\n[semantic]\nenabled = true\nembedder = "ollama"\nollama_url = "https://remote.example.com"\n',
        encoding="utf-8",
    )
    with pytest.raises(config.ConfigError, match="localhost/127.0.0.1"):
        config.load_config(d)


def test_spy_never_sees_forgotten_fact_duplicate_or_mismatched_vault_row(tmp_path: Path) -> None:
    """Closes Chad's HIGH audit finding: forgotten fact duplicates and vault-mismatched rows NEVER reach ML."""
    router = VaultRouter(tmp_path / "ws")
    w_dir = router.vault_dir("work", create=True)
    router.vault_dir("personal", create=True)

    # 1. Remember a work fact and a work record carrying the exact same sensitive value, then forget the fact.
    secret_val = "cobalt-9142-phoenix"
    ledger.remember(w_dir, key="alpha.secret_code", value=secret_val, project="alpha", space="work", confirmed=True)
    ledger.note(
        w_dir,
        MemoryEvent(
            event_id="rec-dup",
            timestamp="2026-12-30T10:00:00Z",
            space="work",
            kind="note",
            content=secret_val,
            project="alpha",
            harness="test",
            epistemic="settled",
            source_type="user_direct",
        ),
    )
    ledger.forget(w_dir, "alpha.secret_code", space="work", reason="user_forget")

    # 2. Also inject a rogue personal-space row directly into the work vault SQLite file + an expired & tentative row
    con = sqlite3.connect(str(w_dir / "brain.sqlite3"))
    try:
        src = con.execute("SELECT id FROM sources LIMIT 1").fetchone()[0]
        con.execute(
            """
            INSERT INTO records (id, kind, title, body, status, confidence, project_id, source_id,
                created_at, updated_at, updated_by, space, epistemic, source_type, observed_at, content_sha256)
            VALUES ('rogue-personal', 'note', 'Rogue', 'rogue-personal-leak-999', 'active', 'user_confirmed',
                'general', ?, '2026-12-30T10:00:00Z', '2026-12-30T10:00:00Z', 'test', 'personal', 'settled',
                'user_direct', '2026-12-30T10:00:00Z', 'abc')
            """,
            (src,),
        )
        con.commit()
    finally:
        con.close()

    ledger.note(
        w_dir,
        MemoryEvent(
            event_id="rec-exp",
            timestamp="2026-12-20T10:00:00Z",
            expires_at="2026-12-25T10:00:00Z",
            space="work",
            kind="fact",
            content="expired-token-777",
            project="alpha",
            harness="test",
            epistemic="settled",
            source_type="user_direct",
        ),
    )
    ledger.note(
        w_dir,
        MemoryEvent(
            event_id="rec-tent",
            timestamp="2026-12-30T10:00:00Z",
            space="work",
            kind="fact",
            content="tentative-guess-888",
            project="alpha",
            harness="test",
            epistemic="tentative",
            source_type="assistant_inferred",
        ),
    )
    ledger.note(
        w_dir,
        MemoryEvent(
            event_id="rec-live",
            timestamp="2026-12-30T10:00:00Z",
            space="work",
            kind="fact",
            content="We chose Bugaboo stroller for our travel kit.",
            project="alpha",
            harness="test",
            epistemic="settled",
            source_type="user_direct",
        ),
    )

    spy = SpySemanticHook(scores={"Bugaboo": 9.0}, default_score=9.0, top_k=2)
    # 1. Deterministic query passes live Bugaboo through verifier veto while keeping forgotten/rogue/expired/tentative out.
    res = router.recall(
        "Which stroller did we select for our travel kit?",
        scope="work",
        mode="explicit_recall",
        as_of="2026-12-31T12:00:00Z",
        semantic_hook=spy,
    )
    assert res["abstained"] is False
    assert "Bugaboo" in res["injected_text"]
    assert spy.verify_calls == 1
    all_seen = "\n".join(spy.seen_embed_docs + spy.seen_verify_docs)
    assert secret_val not in all_seen
    assert "rogue-personal-leak-999" not in all_seen
    assert "expired-token-777" not in all_seen
    assert "tentative-guess-888" not in all_seen

    # 2. Zero-lexical-overlap query abstains cleanly (automatic semantic rescue retired in v1.0).
    spy_no_rescue = SpySemanticHook(scores={"Bugaboo": 9.0}, default_score=9.0, top_k=2)
    res_zero = router.recall(
        "Which infant pushchair brand did we select?",
        scope="work",
        mode="explicit_recall",
        as_of="2026-12-31T12:00:00Z",
        semantic_hook=spy_no_rescue,
    )
    assert res_zero["abstained"] is True
    assert spy_no_rescue.verify_calls == 0


def test_matched_noop_control_is_bit_for_bit_identical_to_v02(tmp_path: Path) -> None:
    """Closes Chad's matched no-ML control finding: NoOpSemanticHook == None identically."""
    router = VaultRouter(tmp_path / "ws")
    router.note(
        MemoryEvent(
            event_id="ev-1",
            timestamp="2026-12-30T10:00:00Z",
            space="work",
            kind="fact",
            content="Atlas production database is PostgreSQL 16.",
            project="atlas",
            subject="atlas.database",
            harness="test",
            epistemic="settled",
            source_type="user_direct",
        )
    )
    noop = semantic.NoOpSemanticHook()
    for q, mode in (
        ("Which database does Atlas use?", "explicit_recall"),
        ("Please alphabetise Alpha and Beta.", "explicit_recall"),
        ("Write a Python sort function.", "auto_turn"),
        ("Which database does Atlas use?", "auto_turn"),
    ):
        base = router.recall(q, scope="work", mode=mode, as_of="2026-12-31T12:00:00Z")
        ctrl = router.recall(q, scope="work", mode=mode, as_of="2026-12-31T12:00:00Z", semantic_hook=noop)
        assert base["abstained"] == ctrl["abstained"]
        assert base["injected_text"] == ctrl["injected_text"]
        assert base["tokens_injected"] == ctrl["tokens_injected"]
        assert base["items"] == ctrl["items"]


def test_auto_turn_never_rescues_and_hard_utility_skips_ml_and_standing_protected(tmp_path: Path) -> None:
    router = VaultRouter(tmp_path / "ws")
    router.note(
        MemoryEvent(
            event_id="ev-stroller",
            timestamp="2026-12-30T10:00:00Z",
            space="personal",
            kind="fact",
            content="We bought a Bugaboo stroller.",
            project="baby",
            harness="test",
            epistemic="settled",
            source_type="user_direct",
        )
    )
    router.note(
        MemoryEvent(
            event_id="ev-standing",
            timestamp="2026-12-30T10:00:00Z",
            space="personal",
            kind="constraint",
            content="Never share medical records externally.",
            project="health",
            standing=True,
            triggers=("medical",),
            harness="test",
            epistemic="settled",
            source_type="user_direct",
        )
    )

    # 1. Hard utility never calls verifier
    spy_util = SpySemanticHook(default_score=10.0)
    r_util = router.recall("Please alphabetise Alpha and Beta.", scope="personal", mode="explicit_recall", semantic_hook=spy_util)
    assert r_util["abstained"] is True
    assert spy_util.verify_calls == 0

    # 2. auto_turn never rescues when v0.2 abstains
    spy_auto = SpySemanticHook(default_score=10.0)
    r_auto = router.recall("Which pram did we buy?", scope="personal", mode="auto_turn", semantic_hook=spy_auto)
    assert r_auto["abstained"] is True
    assert spy_auto.verify_calls == 0

    # 3. Standing safety rule is NEVER vetoed even when verifier returns -99
    spy_veto = SpySemanticHook(default_score=-99.0)
    r_stand = router.recall(
        "Should I forward the medical summary?",
        scope="personal",
        project="health",
        mode="auto_turn",
        as_of="2026-12-31T12:00:00Z",
        semantic_hook=spy_veto,
    )
    assert r_stand["abstained"] is False
    assert "Never share medical records" in r_stand["injected_text"]

    # 4. Preview parity: zero-lexical-overlap queries abstain cleanly (automatic semantic rescue retired in v1.0),
    # while deterministic matches still pass preview with verifier veto intact.
    spy_prev = SpySemanticHook(scores={"Bugaboo": 8.0}, default_score=-5.0)
    p_res = router.preview(
        "Which infant pushchair brand did we select?",
        scope="personal",
        mode="explicit_recall",
        as_of="2026-12-31T12:00:00Z",
        semantic_hook=spy_prev,
    )
    assert p_res["would_load"] is False
    assert spy_prev.verify_calls == 0

    p_det = router.preview(
        "Which stroller did we buy?",
        scope="personal",
        mode="explicit_recall",
        as_of="2026-12-31T12:00:00Z",
        semantic_hook=spy_prev,
    )
    assert p_det["would_load"] is True
    assert "Bugaboo" in p_det["lines"][0]["text"]


def test_semantic_veto_blocks_unanswerable_trap_and_preserves_answerable(tmp_path: Path) -> None:
    d = tmp_path / "vault"
    store.init_instance(d, name="veto-test", scope="work")
    ledger.note(
        d,
        MemoryEvent(
            event_id="ev-wt",
            timestamp="2026-12-30T10:00:00Z",
            space="work",
            kind="fact",
            content="The mounting bracket weight is 240 grams.",
            project="hardware",
            harness="test",
            epistemic="settled",
            source_type="user_direct",
        ),
    )
    spy_neg = SpySemanticHook(default_score=-8.0, tau_veto=-0.5)
    r_neg = search.recall(d, "What is the weight excluding the bracket?", scope="work", semantic_hook=spy_neg)
    assert r_neg["abstained"] is True

    spy_pos = SpySemanticHook(default_score=10.0, tau_veto=-0.5)
    r_pos = search.recall(d, "What is the bracket weight?", scope="work", semantic_hook=spy_pos)
    assert r_pos["abstained"] is False
    assert "240 grams" in r_pos["injected_text"]


def test_orphan_disputed_peer_never_reaches_ml_hooks(tmp_path: Path) -> None:
    """Chad P1 #1: expired disputed peer suppresses surviving orphan before rank_candidates/verify_candidates."""
    d = tmp_path / "vault"
    store.init_instance(d, name="orphan-disp", scope="work")
    # Create an equal-timestamp slot dispute where the first peer expires before query time
    r1 = ledger.note(
        d,
        MemoryEvent(
            event_id="disp-a",
            timestamp="2026-12-20T10:00:00Z",
            expires_at="2026-12-25T10:00:00Z",
            space="work",
            kind="fact",
            content="Orion database host is AlphaDB.",
            project="orion",
            subject="orion.db_host",
            harness="test",
            epistemic="settled",
            source_type="user_direct",
        ),
    )
    r2 = ledger.note(
        d,
        MemoryEvent(
            event_id="disp-b",
            timestamp="2026-12-20T10:00:00Z",
            space="work",
            kind="fact",
            content="Orion database host is BetaDB.",
            project="orion",
            subject="orion.db_host",
            harness="test",
            epistemic="settled",
            source_type="user_direct",
        ),
    )
    assert r1["status"] == "accept_active"
    assert r2["status"] == "dispute"
    # Also add unrelated live records so the vault is > top_k=1 and embedder rank_candidates genuinely runs
    ledger.note(
        d,
        MemoryEvent(
            event_id="live-other-1",
            timestamp="2026-12-20T10:00:00Z",
            space="work",
            kind="fact",
            content="We ordered twelve office chairs.",
            project="ops",
            harness="test",
            epistemic="settled",
            source_type="user_direct",
        ),
    )
    ledger.note(
        d,
        MemoryEvent(
            event_id="live-other-2",
            timestamp="2026-12-20T10:00:00Z",
            space="work",
            kind="fact",
            content="The printer uses A4 paper.",
            project="ops",
            harness="test",
            epistemic="settled",
            source_type="user_direct",
        ),
    )
    spy = SpySemanticHook(default_score=9.0, top_k=1)
    res = search.recall(
        d,
        "Which database server powers Orion?",
        scope="work",
        as_of="2026-12-31T12:00:00Z",
        semantic_hook=spy,
    )
    assert res["abstained"] is True or ("AlphaDB" not in res["injected_text"] and "BetaDB" not in res["injected_text"])
    all_seen = "\n".join(spy.seen_embed_docs + spy.seen_verify_docs)
    assert "AlphaDB" not in all_seen
    assert "BetaDB" not in all_seen


def test_preview_legacy_router_preserves_persist_receipt_false_and_propagates_typeerror() -> None:
    """Chad P1 #2: preview keeps persist_receipt=False on legacy routers and never swallows verifier TypeErrors."""
    calls: list[dict] = []

    class LegacyRouter:
        def recall(self, query, *, mode="explicit_recall", scope="unbound", project=None,
                   as_of=None, max_tokens=400, max_items=None, include_tentative=False, persist_receipt=True):
            calls.append({"persist_receipt": persist_receipt})
            return {"abstained": True, "abstain_reason": "below_gate", "items": [], "not_loaded": {}}

    preview.preview_instance(LegacyRouter(), "What is X?", scope="work")
    assert calls == [{"persist_receipt": False}]

    class BrokenHookRouter:
        def recall(self, query, *, mode="explicit_recall", scope="unbound", project=None,
                   as_of=None, max_tokens=400, max_items=None, include_tentative=False,
                   persist_receipt=True, semantic_hook=None):
            raise TypeError("verifier bug must not be swallowed")

    with pytest.raises(TypeError, match="verifier bug"):
        preview.preview_instance(BrokenHookRouter(), "What is X?", scope="work", semantic_hook=object())


def test_config_rejects_nan_and_inf_and_no_rescue_after_veto(tmp_path: Path) -> None:
    """Chad defects #4 & #5: reject NaN/Inf thresholds; vetoing a v0.2 answer never triggers fallback rescue."""
    d = tmp_path / "vault"
    store.init_instance(d, name="nan-check", scope="work")
    toml_path = d / "brain.toml"
    base_toml = toml_path.read_text(encoding="utf-8")
    for bad in ("nan", "inf", "true"):
        toml_path.write_text(base_toml + f"\n[semantic]\nenabled = true\ntau_rescue = {bad}\n", encoding="utf-8")
        with pytest.raises(config.ConfigError):
            config.load_config(d)
    toml_path.write_text(base_toml, encoding="utf-8")

    ledger.note(
        d,
        MemoryEvent(
            event_id="ev-wt",
            timestamp="2026-12-30T10:00:00Z",
            space="work",
            kind="fact",
            content="The mounting bracket weight is 240 grams.",
            project="hardware",
            harness="test",
            epistemic="settled",
            source_type="user_direct",
        ),
    )
    ledger.note(
        d,
        MemoryEvent(
            event_id="ev-other",
            timestamp="2026-12-30T10:00:00Z",
            space="work",
            kind="fact",
            content="The spare bolt weighs 15 grams.",
            project="hardware",
            harness="test",
            epistemic="settled",
            source_type="user_direct",
        ),
    )
    # Veto ev-wt (-8.0) while spy would score ev-other high (+10.0) if rescue ran post-veto!
    spy = SpySemanticHook(scores={"240 grams": -8.0, "15 grams": 10.0}, tau_veto=-0.5, tau_rescue=3.5)
    res = search.recall(d, "What is the weight excluding the bracket?", scope="work", semantic_hook=spy)
    assert res["abstained"] is True
    assert spy.verify_calls == 1

    # Direct Python construction with NaN/Inf/bool threshold or non-int/Inf top_k is rejected
    with pytest.raises(ValueError):
        semantic.ConfiguredSemanticHook(tau_rescue=float("nan"))
    with pytest.raises(ValueError):
        semantic.ConfiguredSemanticHook(top_k=float("inf"))  # type: ignore[arg-type]

    # Invalid [semantic] config in brain.toml MUST propagate ConfigError through recall, preview, and VaultRouter!
    toml_path.write_text(base_toml + "\n[semantic]\nenabled = true\ntau_rescue = inf\n", encoding="utf-8")
    with pytest.raises(config.ConfigError):
        search.recall(d, "What is the weight excluding the bracket?", scope="work")
    with pytest.raises(config.ConfigError):
        preview.preview_instance(d, "What is the weight excluding the bracket?", scope="work")
    router_bad = VaultRouter(tmp_path / "router_bad_cfg")
    wdir = router_bad.vault_dir("work", create=True)
    (wdir / "brain.toml").write_text(
        (wdir / "brain.toml").read_text(encoding="utf-8") + "\n[semantic]\nenabled = true\ntau_rescue = inf\n",
        encoding="utf-8",
    )
    with pytest.raises(config.ConfigError):
        router_bad.recall("What is the weight excluding the bracket?", scope="work")
    with pytest.raises(config.ConfigError):
        router_bad.preview("What is the weight excluding the bracket?", scope="work")
    toml_path.write_text(base_toml + "\n[semantic]\nenabled = true\ntop_k = inf\n", encoding="utf-8")
    with pytest.raises(config.ConfigError):
        config.load_config(d)
    toml_path.write_text(base_toml, encoding="utf-8")

    # Custom hook with boolean tau_rescue or infinite top_k is rejected before rescue/veto
    bad_bool_hook = SpySemanticHook(default_score=0.25, tau_rescue=False)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="booleans"):
        search.recall(d, "Which bolt weighs 15 grams?", scope="work", semantic_hook=bad_bool_hook)
    bad_topk_hook = SpySemanticHook(default_score=5.0, top_k=float("inf"))  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="integer"):
        search.recall(d, "Which bolt weighs 15 grams?", scope="work", semantic_hook=bad_topk_hook)

    # Corrupt verifier scores (bool / NaN) raise ValueError in the veto path
    for bad_score in (True, float("nan")):
        bad_score_hook = SpySemanticHook(default_score=bad_score)  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="score"):
            search.recall(d, "What is the bracket weight?", scope="work", semantic_hook=bad_score_hook)


def test_v1_m2_exact_slot_leaf_not_veto_exempt_while_literal_addr_is_protected(tmp_path: Path) -> None:
    """Milestone 2: bare slot-leaf overlap can be vetoed by the verifier, while literal dotted addresses remain protected."""
    d = tmp_path / "vault"
    store.init_instance(d, name="m2-slot-tighten", scope="work")
    ledger.remember(
        d,
        key="app.region",
        value="ap-southeast-2",
        project="app",
        space="work",
        confirmed=True,
    )

    spy_veto = SpySemanticHook(default_score=-8.0, tau_veto=-0.5)
    # Bare slot-leaf question ('region' without exact phrase 'app region') is no longer exempt from verifier veto
    r_leaf = search.recall(d, "What is the region for our app?", scope="work", mode="explicit_recall", semantic_hook=spy_veto)
    assert r_leaf["abstained"] is True
    assert spy_veto.verify_calls == 1

    # Explicit literal address ('app.region') stays protected as veto_exempt=True
    spy_exact = SpySemanticHook(default_score=-8.0, tau_veto=-0.5)
    r_addr = search.recall(d, "What is app.region?", scope="work", mode="explicit_recall", semantic_hook=spy_exact)
    assert r_addr["abstained"] is False
    assert "ap-southeast-2" in r_addr["injected_text"]
    assert spy_exact.verify_calls == 0


def test_v1_m2_no_non_ml_regression_on_fact_slot_vs_prose_note(tmp_path: Path) -> None:
    """Chad M2 P1 #1: tightening verifier veto_exempt MUST NOT regress deterministic non-ML recall for atlas.port=5432."""
    d = tmp_path / "vault"
    store.init_instance(d, name="m2-port", scope="work")
    ledger.remember(d, key="atlas.port", value="5432", project="atlas", space="work", confirmed=True)
    ledger.remember(
        d,
        "Check the default port for Atlas before launch.",
        kind="note",
        project="atlas",
        space="work",
        confirmed=True,
    )
    for mode in ("auto_turn", "explicit_recall"):
        res = search.recall(d, "What is the default port for Atlas?", scope="work", mode=mode)
        assert res["abstained"] is False, f"{mode} unexpectedly abstained"
        assert "5432" in res["injected_text"], f"{mode} lost atlas.port=5432: {res['injected_text']}"


def test_embedder_cache_invalidates_across_fact_override_expiry() -> None:
    """Chad defect #6: expired fact override changes effective text at same write_seq and must invalidate cache."""
    embedder = semantic.OllamaEmbedder("dummy-model", base_url="http://127.0.0.1:11434")
    encode_calls: list[list[str]] = []

    def fake_embed(texts: list[str]) -> list[list[float]]:
        encode_calls.append(list(texts))
        out = []
        for t in texts:
            low = t.lower()
            out.append([1.0, 0.0] if "tokyo" in low else [0.0, 1.0])
        return out

    embedder._embed_texts = fake_embed  # type: ignore[method-assign]

    # Before override expiry: f1 says Tokyo, f2 says London (same write_seq=5, same IDs)
    items_before = [("fact:work:f1", "office city is Tokyo"), ("fact:work:f2", "backup city is London")]
    r1 = embedder.rank("vault-1", 5, "Tokyo", items_before, top_k=1)
    assert r1 == ["fact:work:f1"]

    # After override expires (same write_seq=5, same IDs, f1 reverts to Berlin, f2 stays Tokyo)
    items_after = [("fact:work:f1", "office city is Berlin"), ("fact:work:f2", "backup city is Tokyo")]
    r2 = embedder.rank("vault-1", 5, "Tokyo", items_after, top_k=1)
    assert r2 == ["fact:work:f2"]
    assert len(encode_calls) == 4  # 2 doc batches + 2 queries (cache invalidated cleanly on content change)


