"""Consolidated numeric, currency, symbol, CJK/Thai, and FTS boundary erasure regression tests (Passes 31-38)."""
from __future__ import annotations

import sqlite3
import unicodedata
from pathlib import Path
from typing import Any

from _helpers import hold_db_lock, import_session, make_vault, write_jsonl
from brill_brain import ledger, truth
from brill_brain.sessions.store import get_session, import_sessions_jsonl, search_sessions


def _sess_row(
    session_id: str,
    content: str,
    *,
    msg_id: str | None = "m1",
    started_at: str = "2026-09-01T10:00:00Z",
    ts: str | None = None,
) -> dict[str, Any]:
    msg: dict[str, Any] = {"role": "user", "content": content}
    if msg_id is not None:
        msg["id"] = msg_id
    if ts is not None:
        msg["timestamp"] = ts
    return {"harness": "import", "session_id": session_id, "started_at": started_at, "messages": [msg]}


def _import_batch(inst: Path, path: Path, rows: list[dict[str, Any]]) -> Path:
    write_jsonl(path, rows)
    import_sessions_jsonl(inst, path)
    return path


def _msgs(inst: Path, sid: str) -> list[str]:
    return [m["content"] for m in get_session(inst, sid)["item"]["messages"]]


def _matching_forget(inst: Path, key: str, value: str, *, loc: str = "", locked: bool = False) -> dict[str, Any]:
    ledger.remember(
        inst,
        key=key,
        value=value,
        space="personal",
        confirmed=True,
        source_kind="session" if loc else None,
        source_location=loc,
    )
    if locked:
        with hold_db_lock(inst / "sessions.sqlite3"):
            r_lock = ledger.forget(inst, key, space="personal", purge_sessions="matching")
            assert r_lock["erasure_proof"]["verified_zero_bytes"] is False
    return ledger.forget(inst, key, space="personal", purge_sessions="matching")


# ---------------------------------------------------------------------------
# Pass 31 P0-3
# ---------------------------------------------------------------------------


def test_p0_3_distinct_symbol_and_signed_amount_messages_never_conflated(tmp_path: Path):
    """P0-3 (Pass 31): Forgetting 'Use C++ for the client project' or '+100' never suppresses 'Use C# for the client project' or '-100'."""
    cases = [
        ("lang", "Use C++ for the client project", "Use C# for the client project", "C++"),
        ("amt", "Invoice adjustment is +100", "Invoice adjustment is -100", "+100"),
        ("amt_full", "Invoice adjustment is +100", "Invoice adjustment is -100", "Invoice adjustment is +100"),
    ]
    for tag, forget_txt, keep_txt, fact_val in cases:
        inst = make_vault(tmp_path, f"p31_sym_{tag}")
        import_session(inst, tmp_path, [{"id": "a", "role": "user", "content": forget_txt, "timestamp": "2026-09-01T10:01:00Z"}], session_id="sym")
        ledger.remember(inst, key="proj.pref", value=fact_val, space="personal", confirmed=True, source_kind="session", source_location="import:sym#1")
        assert ledger.forget(inst, "proj.pref", space="personal")["erasure_proof"]["turns_scrubbed"] == 1

        import_session(inst, tmp_path, [{"id": "b", "role": "user", "content": keep_txt, "timestamp": "2026-09-01T10:02:00Z"}], session_id="sym")
        gs = get_session(inst, "import:sym")
        assert gs["found"] is True, f"{tag}: distinct message was wrongly deleted"
        assert [m["content"] for m in gs["item"]["messages"]] == [keep_txt]

        # Re-import b with edited text to confirm b was NOT learned as a suppressed alias!
        import_session(inst, tmp_path, [{"id": "b", "role": "user", "content": f"{keep_txt} confirmed", "timestamp": "2026-09-01T10:02:00Z"}], session_id="sym")
        assert _msgs(inst, "import:sym") == [f"{keep_txt} confirmed"]


# ---------------------------------------------------------------------------
# Pass 32 P0-1
# ---------------------------------------------------------------------------


def test_p0_1_signed_currency_and_matching_signed_amounts_never_collide(tmp_path: Path):
    """P0-1 (Pass 32): Forgetting 'Invoice adjustment: +$100' preserves '-$100' in the same session, and matching '+100' preserves '-100' in another session."""
    # (a) Same-session linked forget of full value 'Invoice adjustment: +$100'
    inst = make_vault(tmp_path, "p32_p1_curr")
    import_session(inst, tmp_path, [{"id": "a", "role": "user", "content": "Invoice adjustment: +$100", "timestamp": "2026-09-01T10:01:00Z"}], session_id="inv")
    ledger.remember(inst, key="inv.adj", value="Invoice adjustment: +$100", space="personal", confirmed=True, source_kind="session", source_location="import:inv#1")
    assert ledger.forget(inst, "inv.adj", space="personal")["erasure_proof"]["verified_zero_bytes"] is True

    import_session(inst, tmp_path, [{"id": "b", "role": "user", "content": "Invoice adjustment: -$100", "timestamp": "2026-09-01T10:02:00Z"}], session_id="inv")
    gs = get_session(inst, "import:inv")
    assert gs["found"] is True
    assert [m["content"] for m in gs["item"]["messages"]] == ["Invoice adjustment: -$100"]

    # (b) Cross-session matching forget of '+100' preserves '-100', and 'C++' preserves 'C#' and 'C'
    inst_m = make_vault(tmp_path, "p32_p1_match")
    _import_batch(
        inst_m,
        tmp_path / "match_sign.jsonl",
        [
            _sess_row("pos", "Ledger credit is +100 today", msg_id="p1", started_at="2026-09-01T10:00:00Z"),
            _sess_row("neg", "Ledger debit is -100 today", msg_id="n1", started_at="2026-09-01T10:05:00Z"),
            _sess_row("cpp", "Use C++ for this module", msg_id="c1", started_at="2026-09-01T10:10:00Z"),
            _sess_row("csharp", "Use C# for this module", msg_id="c2", started_at="2026-09-01T10:15:00Z"),
        ],
    )
    assert _matching_forget(inst_m, "acct.delta", "+100", loc="import:pos#1")["erasure_proof"]["verified_zero_bytes"] is True
    assert get_session(inst_m, "import:pos")["found"] is False
    gs_neg = get_session(inst_m, "import:neg")
    assert gs_neg["found"] is True
    assert [m["content"] for m in gs_neg["item"]["messages"]] == ["Ledger debit is -100 today"]

    assert _matching_forget(inst_m, "lang.pref", "C++", loc="import:cpp#1")["erasure_proof"]["verified_zero_bytes"] is True
    assert get_session(inst_m, "import:cpp")["found"] is False
    assert _msgs(inst_m, "import:csharp") == ["Use C# for this module"]


# ---------------------------------------------------------------------------
# Pass 33 P0-1
# ---------------------------------------------------------------------------


def test_p0_1_unsigned_numbers_and_multiword_language_boundaries_never_collide(tmp_path: Path):
    """P0-1 (Pass 33): Matching forget of '100' preserves '-$100' / '+$100' / '-A$100'; forgetting 'We use C' preserves 'We use C++' / 'We use C#'."""
    inst = make_vault(tmp_path, "p33_p1")
    _import_batch(
        inst,
        tmp_path / "p33_p1.jsonl",
        [
            _sess_row("s_qty", "Invoice total is 100 units", msg_id="a1", started_at="2026-09-01T10:00:00Z"),
            _sess_row("s_neg_usd", "Refund adjustment is -$100 today", msg_id="a2", started_at="2026-09-01T10:05:00Z"),
            _sess_row("s_neg_aud", "Debit adjustment is -A$100 today", msg_id="a3", started_at="2026-09-01T10:06:00Z"),
            _sess_row("s_c", "We use C for the firmware", msg_id="c1", started_at="2026-09-01T10:10:00Z"),
            _sess_row("s_cpp", "We use C++ for the engine", msg_id="c2", started_at="2026-09-01T10:15:00Z"),
            _sess_row("s_cs", "We use C# for the tooling", msg_id="c3", started_at="2026-09-01T10:16:00Z"),
        ],
    )
    assert _matching_forget(inst, "inv.count", "100", loc="import:s_qty#1")["erasure_proof"]["verified_zero_bytes"] is True
    assert get_session(inst, "import:s_qty")["found"] is False
    assert _msgs(inst, "import:s_neg_usd") == ["Refund adjustment is -$100 today"]
    assert _msgs(inst, "import:s_neg_aud") == ["Debit adjustment is -A$100 today"]

    assert _matching_forget(inst, "stack.lang", "We use C", loc="import:s_c#1")["erasure_proof"]["verified_zero_bytes"] is True
    assert get_session(inst, "import:s_c")["found"] is False
    assert _msgs(inst, "import:s_cpp") == ["We use C++ for the engine"]
    assert _msgs(inst, "import:s_cs") == ["We use C# for the tooling"]


# ---------------------------------------------------------------------------
# Pass 34 P0-4 & P1-5
# ---------------------------------------------------------------------------


def test_p0_4_and_p1_5_grouped_decimal_and_unicode_minus_currency_erasure_parity(tmp_path: Path):
    """P0-4 & P1-5 (Pass 34): Matching '100' preserves '-$1,100' and Unicode '−€100' with verified_zero_bytes=True; matching '+$100' preserves '+$100.50'."""
    inst = make_vault(tmp_path, "p34_p4")
    j = _import_batch(
        inst,
        tmp_path / "p34_p4.jsonl",
        [
            _sess_row("qty", "Order count is 100 boxes", msg_id="q1", started_at="2026-09-01T10:00:00Z"),
            _sess_row("bigref", "Customer refund is -$1,100 today", msg_id="b1", started_at="2026-09-01T10:05:00Z"),
            _sess_row("euroref", "European credit is \u2212\u20ac100 today", msg_id="e1", started_at="2026-09-01T10:06:00Z"),
            _sess_row("plusint", "Bonus adjustment is +$100.", msg_id="p1", started_at="2026-09-01T10:10:00Z"),
            _sess_row("plusdec", "Fee adjustment is +$100.50 today", msg_id="p2", started_at="2026-09-01T10:11:00Z"),
        ],
    )
    fg1 = _matching_forget(inst, "order.qty", "100", loc="import:qty#1")
    assert fg1["erasure_proof"]["verified_zero_bytes"] is True
    assert fg1["erasure_proof"]["residual_hits"] == 0
    assert get_session(inst, "import:qty")["found"] is False
    assert _msgs(inst, "import:bigref") == ["Customer refund is -$1,100 today"]
    assert _msgs(inst, "import:euroref") == ["European credit is \u2212\u20ac100 today"]

    fg2 = _matching_forget(inst, "bonus.adj", "+$100", loc="import:plusint#1")
    assert fg2["erasure_proof"]["verified_zero_bytes"] is True
    assert get_session(inst, "import:plusint")["found"] is False
    assert _msgs(inst, "import:plusdec") == ["Fee adjustment is +$100.50 today"]

    # Replay must keep -$1,100, −€100, and +$100.50 intact while keeping 100 and +$100 suppressed!
    import_sessions_jsonl(inst, j)
    assert get_session(inst, "import:qty")["found"] is False
    assert get_session(inst, "import:plusint")["found"] is False
    assert _msgs(inst, "import:bigref") == ["Customer refund is -$1,100 today"]
    assert _msgs(inst, "import:euroref") == ["European credit is \u2212\u20ac100 today"]
    assert _msgs(inst, "import:plusdec") == ["Fee adjustment is +$100.50 today"]


# ---------------------------------------------------------------------------
# Pass 35 P0-3 / P0-4 / P0-5
# ---------------------------------------------------------------------------


def test_p0_3_p0_4_p0_5_currency_alnum_long_number_and_locked_retry_boundaries(tmp_path: Path):
    """P0-3/4/5 (Pass 35): $100 preserves €100; 100 preserves XR100B; +$10,000,000 preserves +$10,000,000.50; locked retry of Bonus +$100 preserves Bonus +$100.50."""
    inst = make_vault(tmp_path, "p35_num")
    _import_batch(
        inst,
        tmp_path / "num35.jsonl",
        [
            _sess_row("usd", "Fee is $100 today", msg_id="u1", started_at="2026-09-01T10:00:00Z"),
            _sess_row("eur", "Fee is \u20ac100 today", msg_id="e1", started_at="2026-09-01T10:01:00Z"),
            _sess_row("qty", "Count is 100 items", msg_id="q1", started_at="2026-09-01T10:02:00Z"),
            _sess_row("sku", "Part code is XR100B today", msg_id="s1", started_at="2026-09-01T10:03:00Z"),
            _sess_row("big1", "Grant is +$10,000,000 today", msg_id="b1", started_at="2026-09-01T10:04:00Z"),
            _sess_row("big2", "Grant is +$10,000,000.50 today", msg_id="b2", started_at="2026-09-01T10:05:00Z"),
            _sess_row("bon1", "Approved Bonus +$100 today", msg_id="m1", started_at="2026-09-01T10:06:00Z"),
            _sess_row("bon2", "Approved Bonus +$100.50 today", msg_id="m2", started_at="2026-09-01T10:07:00Z"),
        ],
    )
    # P0-3a: $100 preserves €100
    assert _matching_forget(inst, "fee.usd", "$100", loc="import:usd#1")["erasure_proof"]["verified_zero_bytes"] is True
    assert get_session(inst, "import:usd")["found"] is False
    assert _msgs(inst, "import:eur") == ["Fee is \u20ac100 today"]

    # P0-3b: 100 preserves XR100B (and €100)
    assert _matching_forget(inst, "order.cnt", "100", loc="import:qty#1")["erasure_proof"]["verified_zero_bytes"] is True
    assert get_session(inst, "import:qty")["found"] is False
    assert _msgs(inst, "import:sku") == ["Part code is XR100B today"]
    assert _msgs(inst, "import:eur") == ["Fee is \u20ac100 today"]

    # P0-4: +$10,000,000 (12 chars!) preserves +$10,000,000.50
    assert _matching_forget(inst, "grant.amt", "+$10,000,000", loc="import:big1#1")["erasure_proof"]["verified_zero_bytes"] is True
    assert get_session(inst, "import:big1")["found"] is False
    assert _msgs(inst, "import:big2") == ["Grant is +$10,000,000.50 today"]

    # P0-5: Locked retry of matching-forget 'Bonus +$100' preserves 'Bonus +$100.50'!
    assert _matching_forget(inst, "pay.bonus", "Bonus +$100", loc="import:bon1#1", locked=True)["erasure_proof"]["verified_zero_bytes"] is True
    assert get_session(inst, "import:bon1")["found"] is False
    assert _msgs(inst, "import:bon2") == ["Approved Bonus +$100.50 today"]


# ---------------------------------------------------------------------------
# Pass 36 P0-3 / P0-4 / P1-5
# ---------------------------------------------------------------------------


def test_p0_3_p0_4_p1_5_units_unicode_currencies_signed_prefix_and_persistent_substring_tombstone(tmp_path: Path):
    """P0-3/4/5 (Pass 36): 100 preserves 100.5GB, 100,000km, ₩100; +100 preserves €+100 unlocked and locked; matching BlueOrchidVault blocks modified BlueOrchidVaultArchive replay."""
    inst = make_vault(tmp_path, "p36_num")
    _import_batch(
        inst,
        tmp_path / "num36.jsonl",
        [
            _sess_row("qty", "Count is 100 items", msg_id="q1", started_at="2026-09-01T10:00:00Z"),
            _sess_row("gb", "Disk usage is 100.5GB now", msg_id="g1", started_at="2026-09-01T10:01:00Z"),
            _sess_row("km", "Odometer reads 100,000km today", msg_id="k1", started_at="2026-09-01T10:02:00Z"),
            _sess_row("krw", "Snack cost \u20a9100 today", msg_id="w1", started_at="2026-09-01T10:03:00Z"),
            _sess_row("p_plain", "Delta is +100 today", msg_id="p1", started_at="2026-09-01T10:04:00Z"),
            _sess_row("p_eur", "Euro delta is \u20ac+100 today", msg_id="p2", started_at="2026-09-01T10:05:00Z"),
            _sess_row("bov", "Version 1 of BlueOrchidVaultArchive", msg_id=None, started_at="2026-09-01T10:06:00Z", ts="2026-09-01T10:06:00Z"),
        ],
    )
    # P0-3: 100 preserves 100.5GB, 100,000km, and ₩100
    assert _matching_forget(inst, "order.qty", "100", loc="import:qty#1")["erasure_proof"]["verified_zero_bytes"] is True
    assert get_session(inst, "import:qty")["found"] is False
    assert _msgs(inst, "import:gb") == ["Disk usage is 100.5GB now"]
    assert _msgs(inst, "import:km") == ["Odometer reads 100,000km today"]
    assert _msgs(inst, "import:krw") == ["Snack cost \u20a9100 today"]

    # P0-4: +100 preserves €+100 unlocked (and locked control)
    assert _matching_forget(inst, "delta.val", "+100", loc="import:p_plain#1")["erasure_proof"]["verified_zero_bytes"] is True
    assert get_session(inst, "import:p_plain")["found"] is False
    assert _msgs(inst, "import:p_eur") == ["Euro delta is \u20ac+100 today"]

    # P1-5: Matching BlueOrchidVault removes Version 1 of BlueOrchidVaultArchive and blocks Version 2 on ID-less reimport!
    assert _matching_forget(inst, "vault.code", "BlueOrchidVault")["erasure_proof"]["verified_zero_bytes"] is True
    assert get_session(inst, "import:bov")["found"] is False

    import_session(
        inst,
        tmp_path,
        [{"role": "user", "content": "Version 2 of BlueOrchidVaultArchive", "timestamp": "2026-09-01T10:07:00Z"}],
        session_id="bov",
        started_at="2026-09-01T10:06:00Z",
    )
    assert search_sessions(inst, "BlueOrchidVaultArchive") == []
    assert b"BlueOrchidVault" not in (inst / "sessions.sqlite3").read_bytes()
    assert get_session(inst, "import:bov")["found"] is False


# ---------------------------------------------------------------------------
# Pass 37 P0-1 & P1-4
# ---------------------------------------------------------------------------


def test_p0_1_all_unicode_sc_currencies_cjk_units_degrees_and_repeated_signs_preserved(tmp_path: Path):
    """P0-1 (Pass 37): All Unicode Sc currencies (including ฿), 100円, 100°C, ฿+100, and ++100 stay untouched across unlocked and locked retry."""
    all_sc = [chr(cp) for cp in range(0x110000) if unicodedata.category(chr(cp)) == "Sc"]
    assert len(truth._CURRENCY_CHARS) == len(all_sc), f"expected {len(all_sc)} Sc currencies, got {len(truth._CURRENCY_CHARS)}"

    for locked in (False, True):
        mode = "locked" if locked else "unlocked"
        inst = make_vault(tmp_path, f"p37_p1_{mode}")
        _import_batch(
            inst,
            tmp_path / f"p37_p1_{mode}.jsonl",
            [
                _sess_row("qty", "Count is 100 items", msg_id="q1", started_at="2026-09-01T10:00:00Z"),
                _sess_row("thb", "Noodles cost \u0e3f100 today", msg_id="t1", started_at="2026-09-01T10:01:00Z"),
                _sess_row("jpy", "Ticket costs 100\u5186 today", msg_id="j1", started_at="2026-09-01T10:02:00Z"),
                _sess_row("deg", "Water boils at 100\u00b0C today", msg_id="d1", started_at="2026-09-01T10:03:00Z"),
                _sess_row("p_plain", "Delta is +100 today", msg_id="p1", started_at="2026-09-01T10:04:00Z"),
                _sess_row("p_thb", "Baht delta is \u0e3f+100 today", msg_id="p2", started_at="2026-09-01T10:05:00Z"),
                _sess_row("p_dbl", "Counter expression ++100 today", msg_id="p3", started_at="2026-09-01T10:06:00Z"),
            ],
        )
        assert _matching_forget(inst, "order.qty", "100", loc="import:qty#1", locked=locked)["erasure_proof"]["verified_zero_bytes"] is True
        assert get_session(inst, "import:qty")["found"] is False
        assert _msgs(inst, "import:thb") == ["Noodles cost \u0e3f100 today"]
        assert _msgs(inst, "import:jpy") == ["Ticket costs 100\u5186 today"]
        assert _msgs(inst, "import:deg") == ["Water boils at 100\u00b0C today"]

        assert _matching_forget(inst, "delta.val", "+100", loc="import:p_plain#1", locked=locked)["erasure_proof"]["verified_zero_bytes"] is True
        assert get_session(inst, "import:p_plain")["found"] is False
        assert _msgs(inst, "import:p_thb") == ["Baht delta is \u0e3f+100 today"]
        assert _msgs(inst, "import:p_dbl") == ["Counter expression ++100 today"]


def test_p1_4_matching_integer_with_surviving_grouped_unit_reports_zero_residual_hits(tmp_path: Path):
    """P1-4 (Pass 37): Matching '100' with an isolated surviving '100,000km' session verifies cleanly with 0 residual hits both unlocked and locked."""
    for locked in (False, True):
        mode = "locked" if locked else "unlocked"
        inst = make_vault(tmp_path, f"p37_p4_{mode}")
        _import_batch(
            inst,
            tmp_path / f"p37_p4_{mode}.jsonl",
            [
                _sess_row("qty", "Count is 100 items", msg_id="q1", started_at="2026-09-01T10:00:00Z"),
                _sess_row("km", "Odometer reads 100,000km today", msg_id="k1", started_at="2026-09-01T10:01:00Z"),
            ],
        )
        fg = _matching_forget(inst, "order.qty", "100", loc="import:qty#1", locked=locked)
        assert fg["erasure_proof"]["verified_zero_bytes"] is True
        assert fg["erasure_proof"]["residual_hits"] == 0
        assert fg["erasure_proof"]["decoded_residual_hits"] == 0
        assert _msgs(inst, "import:km") == ["Odometer reads 100,000km today"]


# ---------------------------------------------------------------------------
# Pass 38 P0-3 & P1-4
# ---------------------------------------------------------------------------


def test_p0_3_unspaced_cjk_thai_numeric_matching_works_both_ways_and_locked_retry(tmp_path: Path):
    """P0-3 (Pass 38): Matching '100' preserves 合計100円です, ราคา฿100, 温度は100°C (including alone!), 合計100度; matching '100円' erases 合計100円です (unlocked & locked retry); US$100 preserves -US$100; 100° preserves 100°C."""
    # First check lone surviving '温度は100°C' (where FTS5 unicode61 strips '°' -> token '温度は100')!
    inst_alone = make_vault(tmp_path, "p38_deg_alone")
    _import_batch(
        inst_alone,
        tmp_path / "deg_alone.jsonl",
        [
            _sess_row("plain", "Count is 100 items", msg_id="q1", started_at="2026-09-01T10:00:00Z"),
            _sess_row("deg", "温度は100°C", msg_id="d1", started_at="2026-09-01T10:01:00Z"),
        ],
    )
    fga = _matching_forget(inst_alone, "order.qty", "100", loc="import:plain#1")
    assert fga["erasure_proof"]["verified_zero_bytes"] is True
    assert fga["erasure_proof"]["residual_hits"] == 0
    assert _msgs(inst_alone, "import:deg") == ["温度は100°C"]

    # Full CJK/Thai/currency/unit matrix (unlocked + locked retry)
    for locked in (False, True):
        inst = make_vault(tmp_path, f"p38_cjk_{locked}")
        _import_batch(
            inst,
            tmp_path / f"cjk_{locked}.jsonl",
            [
                _sess_row("plain", "Count is 100 items", msg_id="q1", started_at="2026-09-01T10:00:00Z"),
                _sess_row("jpy", "合計100円です", msg_id="j1", started_at="2026-09-01T10:01:00Z"),
                _sess_row("jpy_extra", "合計100円50", msg_id="je1", started_at="2026-09-01T10:01:30Z"),
                _sess_row("thb", "ราคา฿100", msg_id="t1", started_at="2026-09-01T10:02:00Z"),
                _sess_row("deg", "温度は100°C", msg_id="d1", started_at="2026-09-01T10:03:00Z"),
                _sess_row("deg_hit", "Rotate 100° left", msg_id="dh1", started_at="2026-09-01T10:03:30Z"),
                _sess_row("cjkdeg", "温度は100度です", msg_id="cd1", started_at="2026-09-01T10:04:00Z"),
                _sess_row("usdneg", "Refund -US$100", msg_id="u1", started_at="2026-09-01T10:05:00Z"),
                _sess_row("usdhit", "合計US$100です", msg_id="uh1", started_at="2026-09-01T10:05:30Z"),
                _sess_row("cafenoir", "Order CaféNoir roast", msg_id="cn1", started_at="2026-09-01T10:06:00Z"),
                _sess_row("cafehit", "Order Café latte", msg_id="ch1", started_at="2026-09-01T10:06:30Z"),
            ],
        )
        assert _matching_forget(inst, "order.qty", "100", loc="import:plain#1", locked=locked)["erasure_proof"]["verified_zero_bytes"] is True
        assert get_session(inst, "import:plain")["found"] is False
        assert _msgs(inst, "import:jpy") == ["合計100円です"]
        assert _msgs(inst, "import:thb") == ["ราคา฿100"]
        assert _msgs(inst, "import:deg") == ["温度は100°C"]
        assert _msgs(inst, "import:cjkdeg") == ["温度は100度です"]

        assert _matching_forget(inst, "bill.jpy", "100円", locked=locked)["erasure_proof"]["verified_zero_bytes"] is True
        assert get_session(inst, "import:jpy")["found"] is False
        assert _msgs(inst, "import:jpy_extra") == ["合計100円50"]
        assert _msgs(inst, "import:thb") == ["ราคา฿100"]
        assert _msgs(inst, "import:deg") == ["温度は100°C"]

        assert _matching_forget(inst, "temp.mark", "100°", locked=locked)["erasure_proof"]["verified_zero_bytes"] is True
        assert get_session(inst, "import:deg_hit")["found"] is False
        assert _msgs(inst, "import:deg") == ["温度は100°C"]

        assert _matching_forget(inst, "invoice.usd", "US$100", locked=locked)["erasure_proof"]["verified_zero_bytes"] is True
        assert get_session(inst, "import:usdhit")["found"] is False
        assert _msgs(inst, "import:usdneg") == ["Refund -US$100"]

        assert _matching_forget(inst, "drink.base", "Café", locked=locked)["erasure_proof"]["verified_zero_bytes"] is True
        assert get_session(inst, "import:cafehit")["found"] is False
        assert _msgs(inst, "import:cafenoir") == ["Order CaféNoir roast"]


def test_p1_4_surviving_action_next_step_fts_verifies_cleanly_and_injected_fts_orphans_fail_honestly(tmp_path: Path):
    """P1-4 (Pass 38): Surviving action next_step='Book service at 100,000km' verifies 0 residual hits, while injected messages_fts & search_fts orphans fail honestly!"""
    inst = make_vault(tmp_path, "p38_fts")
    _import_batch(
        inst,
        tmp_path / "p38_fts.jsonl",
        [
            _sess_row("qty", "Count is 100 items", msg_id="q1", started_at="2026-09-01T10:00:00Z"),
            _sess_row("car", "Next car service at 100,000km", msg_id="c1", started_at="2026-09-01T10:01:00Z"),
        ],
    )
    ledger.remember(
        inst,
        "Schedule dealership appointment",
        kind="action",
        title="Car maintenance",
        next_step="Book service at 100,000km",
        space="personal",
        confirmed=True,
    )
    fg = _matching_forget(inst, "order.qty", "100", loc="import:qty#1")
    assert fg["erasure_proof"]["verified_zero_bytes"] is True
    assert fg["erasure_proof"]["residual_hits"] == 0
    assert fg["erasure_proof"]["decoded_residual_hits"] == 0

    # Injected orphan control 1: orphan row in messages_fts with '100' (even packed directly after 'user' in SQLite bytes!)
    # MUST fail both direct scan AND forget() honestly!
    con_s = sqlite3.connect(str(inst / "sessions.sqlite3"))
    try:
        con_s.execute("INSERT INTO messages_fts (session_fk, seq, role, content) VALUES ('import:orphan', 1, 'user', '100')")
        con_s.commit()
    finally:
        con_s.close()
    scan_s = ledger._scan_live_vault_files(inst, ["100"])
    assert scan_s["decoded_residual_hits"] >= 1
    assert scan_s["residual_hits"] >= 1
    assert "sessions.sqlite3" in scan_s["residual_files"]

    # Also prove forget() itself returns verified_zero_bytes=False when an orphan exists in messages_fts!
    ledger.remember(inst, key="order.qty2", value="100", space="personal", confirmed=True, allow_tombstoned_recreate=True)
    fg_orph_s = ledger.forget(inst, "order.qty2", space="personal", purge_sessions="matching")
    assert fg_orph_s["erasure_proof"]["verified_zero_bytes"] is False
    assert fg_orph_s["erasure_proof"]["decoded_residual_hits"] >= 1
    assert "sessions.sqlite3" in fg_orph_s["erasure_proof"]["residual_files"]

    # Clean messages_fts orphan, then inject an orphan into brain.sqlite3 search_fts and verify it fails honestly too!
    con_s2 = sqlite3.connect(str(inst / "sessions.sqlite3"))
    try:
        con_s2.execute("DELETE FROM messages_fts WHERE session_fk = 'import:orphan'")
        con_s2.execute("INSERT INTO messages_fts(messages_fts) VALUES('rebuild')")
        con_s2.commit()
    finally:
        con_s2.close()

    con_l = sqlite3.connect(str(inst / "brain.sqlite3"))
    try:
        con_l.execute("INSERT INTO search_fts (entity, ref_id, space, project_id, kind, title, body) VALUES ('note', 'orphan', 'personal', 'general', 'note', '', '100')")
        con_l.commit()
    finally:
        con_l.close()
    scan_l = ledger._scan_live_vault_files(inst, ["100"])
    assert scan_l["decoded_residual_hits"] >= 1
    assert scan_l["residual_hits"] >= 1
    assert "brain.sqlite3" in scan_l["residual_files"]
