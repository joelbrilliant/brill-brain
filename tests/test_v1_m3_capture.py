"""Tests for Milestone 3 opt-in zero-LLM Capture-with-Receipt."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from brill_brain import capture, config, ledger, search, store
from brill_brain.sessions.store import get_session, import_sessions_jsonl


def test_capture_config_defaults_off_and_rejects_non_bool(tmp_path: Path) -> None:
    d = tmp_path / "vault"
    store.init_instance(d, name="cap-cfg", scope="personal")
    cfg = config.load_config(d)
    assert cfg.capture.enabled is False

    # Hook mode stays strictly silent while [capture] enabled = false
    res = capture.capture_turn(d, "Remember that our staging database runs on port 5439.", require_opt_in=True)
    assert res["captured"] is False
    assert res["reason"] == "capture_disabled"
    assert res["receipt_text"] == ""

    toml_p = d / "brain.toml"
    base = toml_p.read_text(encoding="utf-8")
    toml_p.write_text(base + '\n[capture]\nenabled = "yes"\n', encoding="utf-8")
    with pytest.raises(config.ConfigError, match="capture.enabled"):
        config.load_config(d)

    toml_p.write_text(base + "\n[capture]\nenabled = true\n", encoding="utf-8")
    assert config.load_config(d).capture.enabled is True
    res_on = capture.capture_turn(d, "Remember that our staging database runs on port 5439.", require_opt_in=True)
    assert res_on["captured"] is True
    assert res_on["status"] == "inbox"
    assert res_on["epistemic"] == "tentative"
    assert "Saved to inbox (" in res_on["receipt_text"]
    assert f"brill-brain forget {res_on['id']}" in res_on["receipt_text"]

    # Unreviewed inbox capture MUST NOT surface in default settled recall (auto_turn or explicit_recall)!
    assert search.recall(d, "What port does our staging database run on?", scope="personal", mode="auto_turn")["abstained"] is True
    assert search.recall(d, "What port does our staging database run on?", scope="personal", mode="explicit_recall")["abstained"] is True


def test_capture_writes_strictly_to_inbox_not_settled_recall_and_links_session_for_forget(tmp_path: Path) -> None:
    d = tmp_path / "vault"
    store.init_instance(d, name="cap-inbox", scope="personal", record_sessions=True)
    j = tmp_path / "chat.jsonl"
    j.write_text(
        json.dumps({
            "harness": "import",
            "session_id": "s1",
            "started_at": "2027-01-01T10:00:00Z",
            "messages": [
                {"id": "m1", "role": "user", "content": "From now on, send weekly metrics in plain Markdown tables."},
                {"id": "m2", "role": "user", "content": "Also check the weather in Brisbane tomorrow."},
            ],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(d, j)

    cap = capture.capture_turn(
        d,
        "From now on, send weekly metrics in plain Markdown tables.",
        space="personal",
        project="reporting",
        source_location="import:s1#1",
    )
    assert cap["captured"] is True
    assert cap["kind"] == "preference"
    assert cap["status"] == "inbox"
    assert cap["epistemic"] == "tentative"
    assert cap["quote"] == "From now on, send weekly metrics in plain Markdown tables."

    # Idempotent replay on the same turn creates zero duplicates
    cap2 = capture.capture_turn(
        d,
        "From now on, send weekly metrics in plain Markdown tables.",
        space="personal",
        project="reporting",
        source_location="import:s1#1",
    )
    assert cap2["captured"] is True
    assert cap2["id"] == cap["id"]
    assert cap2["idempotent_replay"] is True

    # Default auto_turn recall MUST NOT inject unreviewed tentative inbox items, and explicit_recall must not inject the inbox record!
    r_auto = search.recall(d, "How should I format weekly metrics?", scope="personal", mode="auto_turn")
    assert r_auto["abstained"] is True
    r_settled = search.recall(d, "How should I format weekly metrics?", scope="personal", mode="explicit_recall")
    assert all(it.get("id") != cap["id"] for it in (r_settled.get("items") or []))

    # Forgetting the captured inbox record scrubs BOTH the inbox record AND linked session turn m1 (leaving m2 intact)!
    fg = ledger.forget(d, cap["id"], space="personal")
    assert fg["erasure_proof"]["verified_zero_bytes"] is True
    assert fg["erasure_proof"]["turns_scrubbed"] == 1
    rem_msgs = [m["content"] for m in get_session(d, "import:s1")["item"]["messages"]]
    assert rem_msgs == ["Also check the weather in Brisbane tomorrow."]

    # Attempting to re-capture tombstoned content returns cleanly with reason='tombstoned_replay'
    cap_again = capture.capture_turn(
        d,
        "From now on, send weekly metrics in plain Markdown tables.",
        space="personal",
        project="reporting",
    )
    assert cap_again["captured"] is False
    assert cap_again["reason"] == "tombstoned_replay"
    assert cap_again["receipt_text"] == ""


def test_capture_silence_on_chatter_questions_hypotheticals_code_echo_and_secrets(tmp_path: Path) -> None:
    d = tmp_path / "vault"
    store.init_instance(d, name="cap-silence", scope="personal")

    silent_cases = [
        ("ordinary chatter", "Can we refactor the parser this afternoon."),
        ("question", "Do you remember that our staging database runs on port 5439?"),
        ("cued question", "Remember that our staging database runs on port 5439?"),
        ("hypothetical", "For example, remember that users can override the default port."),
        ("code fence", "```python\n# Remember that timeout is 30 seconds\ntimeout = 30\n```"),
        ("wrapper echo", "<brill_brain_memory>Remember that we prefer concise replies.</brill_brain_memory>"),
        ("receipt echo", "Saved to inbox (rec-123, personal/general, note): Remember that we use Brisbane time."),
        ("too short", "Remember that ok."),
        ("secret", "Remember that my OpenAI key is " + "sk-proj-" + ("a1b2c3d4" * 5) + "."),
    ]
    for label, text in silent_cases:
        res = capture.capture_turn(d, text, space="personal")
        assert res["captured"] is False, f"{label} should stay silent, got {res}"
        assert res["receipt_text"] == ""
        if label == "secret":
            assert res["reason"] == "secret_rejected"

    # Anti-echo against recalled_texts blocks circular re-capture
    echo_res = capture.capture_turn(
        d,
        "Remember that we host the docs on Cloudflare Pages.",
        space="personal",
        recalled_texts=["We host the docs on Cloudflare Pages."],
    )
    assert echo_res["captured"] is False
    assert echo_res["reason"] == "memory_echo"

    # Valid explicit decision + correction cues DO capture cleanly
    dec = capture.capture_turn(d, "We decided to ship SQLite WAL checkpoints on every forget.", space="personal")
    assert dec["captured"] is True
    assert dec["kind"] == "decision"

    corr = capture.capture_turn(d, "Actually, our office moved to Milton this quarter.", space="personal")
    assert corr["captured"] is True
    assert corr["kind"] == "note"
    assert corr["claim"].lower().startswith("our office moved to milton")


def test_capture_cli_end_to_end_and_stdin_hook_mode(tmp_path: Path) -> None:
    d = tmp_path / "vault"
    store.init_instance(d, name="cap-cli", scope="personal")
    env = {"PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")}

    # Hook mode over stdin stays silent when disabled
    p_off = subprocess.run(
        [sys.executable, "-m", "brill_brain.cli", "capture", "--instance", str(d), "--hook"],
        input="Remember that we meet every Thursday morning.",
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    assert p_off.stdout.strip() == ""

    # Direct CLI --dry-run previews without writing
    p_dry = subprocess.run(
        [sys.executable, "-m", "brill_brain.cli", "capture", "Remember that we meet every Thursday morning.", "--instance", str(d), "--dry-run", "--json"],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    dry_obj = json.loads(p_dry.stdout)
    assert dry_obj["captured"] is False
    assert dry_obj["would_capture"] is True

    # Enable capture in brain.toml and run --hook via stdin -> prints concise 1-line receipt
    toml_p = d / "brain.toml"
    toml_p.write_text(toml_p.read_text(encoding="utf-8") + "\n[capture]\nenabled = true\n", encoding="utf-8")
    p_on = subprocess.run(
        [sys.executable, "-m", "brill_brain.cli", "capture", "--instance", str(d), "--hook"],
        input="Remember that we meet every Thursday morning.",
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    assert p_on.stdout.strip().startswith("Saved to inbox (")
    assert "brill-brain forget " in p_on.stdout


@pytest.mark.real_lock_timeout
def test_capture_hardening_all_m3_review_findings(tmp_path: Path) -> None:
    """Covers Chad's M3 review findings: stale source_location, erased quote re-entry, cross-session dedupe,
    post-forget idempotent retry, fact change_id reuse, trailing recalled echo, source_location secret,
    question+followup / multiline hypothetical / tilde fence, and offline wheel packaging."""
    d = tmp_path / "vault"
    store.init_instance(d, name="cap-hard", scope="personal", record_sessions=True)
    j = tmp_path / "sess.jsonl"
    j.write_text(
        "\n".join([
            json.dumps({
                "harness": "import",
                "session_id": "s1",
                "started_at": "2027-01-01T10:00:00Z",
                "messages": [
                    {"id": "u1", "role": "user", "content": "Unrelated grocery list: buy oats and apples."},
                    {"id": "u2", "role": "user", "content": "Remember that our backup server is in Sydney."},
                    {"id": "u3", "role": "user", "content": "I booked the Brisbane flight from my office."},
                ],
            }),
            json.dumps({
                "harness": "import",
                "session_id": "s2",
                "started_at": "2027-01-01T11:00:00Z",
                "messages": [
                    {"id": "v1", "role": "user", "content": "Remember that our backup server is in Sydney."},
                ],
            }),
        ]) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(d, j)

    # P0-1: Stale source_location (including bag-of-words overlap!) MUST be rejected (require contiguous quote/claim match!)
    stale = capture.capture_turn(
        d,
        "Remember that our backup server is in Sydney.",
        space="personal",
        source_location="import:s1#1",
    )
    assert stale["captured"] is False
    assert stale["reason"] == "source_mismatch"

    bag_overlap = capture.capture_turn(
        d,
        "Remember that our office is in Brisbane.",
        space="personal",
        source_location="import:s1#3",
    )
    assert bag_overlap["captured"] is False
    assert bag_overlap["reason"] == "source_mismatch"

    # P1-2: Capturing identical text from two distinct sessions creates TWO distinct records with independent links!
    c_s1 = capture.capture_turn(
        d,
        "Remember that our backup server is in Sydney.",
        space="personal",
        source_location="import:s1#2",
    )
    c_s2 = capture.capture_turn(
        d,
        "Remember that our backup server is in Sydney.",
        space="personal",
        source_location="import:s2#1",
    )
    assert c_s1["captured"] is True and c_s2["captured"] is True
    assert c_s1["id"] != c_s2["id"]
    fg_s2 = ledger.forget(d, c_s2["id"], space="personal")
    assert fg_s2["erasure_proof"]["turns_scrubbed"] == 1
    assert get_session(d, "import:s2")["found"] is False
    # Session s1's turn #2 MUST remain untouched!
    s1_msgs = [m["content"] for m in get_session(d, "import:s1")["item"]["messages"]]
    assert "Remember that our backup server is in Sydney." in s1_msgs

    # P1-3a: Retrying a forgotten capture (both linked and explicit change_id) MUST return tombstoned/stale (never success!)
    retry_s2 = capture.capture_turn(
        d,
        "Remember that our backup server is in Sydney.",
        space="personal",
        source_location="import:s2#1",
    )
    assert retry_s2["captured"] is False
    assert retry_s2["reason"] in ("stale_source_location", "tombstoned_replay")
    assert retry_s2["receipt_text"] == ""

    c_cid = capture.capture_turn(
        d,
        "Remember that our print vendor is Snap Brisbane.",
        space="personal",
        change_id="cap-cid-forget-1",
    )
    assert c_cid["captured"] is True
    ledger.forget(d, c_cid["id"], space="personal")
    retry_cid = capture.capture_turn(
        d,
        "Remember that our print vendor is Snap Brisbane!",
        space="personal",
        change_id="cap-cid-forget-1",
    )
    assert retry_cid["captured"] is False
    assert retry_cid["reason"] == "tombstoned_replay"
    assert retry_cid["receipt_text"] == ""

    # P1-3b: Reusing a fact's OR a settled note's --change-id MUST return change_id_conflict (never instruct deleting it!)
    ledger.remember(d, key="ops.region", value="ap-southeast-2", space="personal", confirmed=True, change_id="fact-cid-99")
    reuse = capture.capture_turn(
        d,
        "Remember that we archive invoices every Friday.",
        space="personal",
        change_id="fact-cid-99",
    )
    assert reuse["captured"] is False
    assert reuse["reason"] == "change_id_conflict"
    assert "ops.region" not in reuse["receipt_text"]

    settled_note = ledger.remember(
        d,
        "Always confirm deploy windows with operations.",
        kind="note",
        space="personal",
        confirmed=True,
        change_id="settled-note-cid-99",
    )
    reuse_settled = capture.capture_turn(
        d,
        "Remember that we archive invoices every Friday.",
        space="personal",
        change_id="settled-note-cid-99",
    )
    assert reuse_settled["captured"] is False
    assert reuse_settled["reason"] == "change_id_conflict"
    assert settled_note["id"] not in reuse_settled["receipt_text"]

    # Concurrent distinct claims sharing one explicit change_id -> strictly one succeeds and the loser returns change_id_conflict!
    import threading

    barrier = threading.Barrier(2)
    conc_results: list[dict] = []

    def _run_conc(txt: str) -> None:
        barrier.wait()
        conc_results.append(capture.capture_turn(d, txt, space="personal", change_id="conc-cid-77"))

    t1 = threading.Thread(target=_run_conc, args=("Remember that our staging host is alpha-01.",))
    t2 = threading.Thread(target=_run_conc, args=("Remember that our staging host is beta-02.",))
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    winners = [r for r in conc_results if r["captured"] is True]
    losers = [r for r in conc_results if r["captured"] is False]
    assert len(winners) == 1 and len(losers) == 1
    assert losers[0]["reason"] == "change_id_conflict"
    assert losers[0]["receipt_text"] == ""

    # P0-2: Forget with --everywhere, then append erased sentence after a fresh cue -> erased text MUST NOT be stored!
    c_er = capture.capture_turn(d, "Remember that our secret cabin road is Wattlebridge.", space="personal")
    assert c_er["captured"] is True
    fg_er = ledger.forget(d, c_er["id"], space="personal", purge_sessions="matching")
    assert fg_er["erasure_proof"]["verified_zero_bytes"] is True

    c_mix = capture.capture_turn(
        d,
        "Remember that we deploy on Thursdays. Remember that our secret cabin road is Wattlebridge.",
        space="personal",
    )
    assert c_mix["captured"] is True
    assert "Wattlebridge" not in c_mix["quote"]
    assert b"Wattlebridge" not in (d / "brain.sqlite3").read_bytes()

    # Same-sentence erased note phrase is blocked completely!
    c_same = capture.capture_turn(
        d,
        "Remember that we deploy on Thursdays and our secret cabin road is Wattlebridge.",
        space="personal",
    )
    assert c_same["captured"] is False
    assert c_same["reason"] == "tombstoned_replay"

    # Erased single-value fact with --everywhere also blocks re-entry inside any new capture sentence!
    ledger.remember(d, key="depot.name", value="KestrelRidge", space="personal", confirmed=True)
    assert ledger.forget(d, "depot.name", space="personal", purge_sessions="matching")["erasure_proof"]["verified_zero_bytes"] is True
    c_fact_er = capture.capture_turn(
        d,
        "Remember that KestrelRidge is our fallback depot.",
        space="personal",
    )
    assert c_fact_er["captured"] is False
    assert c_fact_er["reason"] == "tombstoned_replay"

    # P1-4: Appended recalled text after fresh cue MUST NOT persist in quote (and same-sentence echo is blocked)!
    c_echo_split = capture.capture_turn(
        d,
        "Remember that we use Valkey for caching. We host docs on Cloudflare Pages.",
        space="personal",
        recalled_texts=["We host docs on Cloudflare Pages."],
    )
    assert c_echo_split["captured"] is True
    assert "Cloudflare Pages" not in c_echo_split["quote"]

    c_echo_same = capture.capture_turn(
        d,
        "Remember that we use Valkey because we host docs on Cloudflare Pages.",
        space="personal",
        recalled_texts=["We host docs on Cloudflare Pages."],
    )
    assert c_echo_same["captured"] is False
    assert c_echo_same["reason"] == "memory_echo"

    # P1-5: Secret inside --source-location is rejected!
    sec_loc = capture.capture_turn(
        d,
        "Remember that our build runner is Buildkite.",
        space="personal",
        source_location="https://example.com/?token=" + "sk-proj-" + ("z9y8x7w6" * 5),
    )
    assert sec_loc["captured"] is False
    assert sec_loc["reason"] == "secret_rejected"

    # P1-6: Question + trailing sentence, multiline hypothetical, and tilde-fenced code stay silent!
    for tricky in (
        "Remember that we meet Thursday morning? Thanks.",
        "For example:\nRemember that we meet Thursday morning.",
        "~~~markdown\nRemember that we meet Thursday morning.\n~~~",
    ):
        r_tr = capture.capture_turn(d, tricky, space="personal")
        assert r_tr["captured"] is False, f"unexpectedly captured {tricky!r}: {r_tr}"

    # P1-7: Offline release wheel includes capture.py and passes hygiene_check.scan_wheel!
    repo_root = Path(__file__).resolve().parents[1]
    tools_dir = repo_root / "tools"
    sys.path.insert(0, str(tools_dir))
    try:
        import bundle  # type: ignore[import-not-found]
        import hygiene_check  # type: ignore[import-not-found]

        whl = bundle.build_wheel_pure(repo_root, tmp_path / "dist")
        checked, findings = hygiene_check.scan_wheel(whl, [])
        assert checked > 0
        assert findings == [], f"wheel hygiene findings: {findings}"
        proc = subprocess.run(
            [sys.executable, "-m", "brill_brain.cli", "capture", "Remember that offline wheels include capture.", "--instance", str(d), "--dry-run", "--json"],
            capture_output=True,
            text=True,
            env={"PYTHONPATH": str(whl)},
            check=True,
        )
        assert json.loads(proc.stdout)["would_capture"] is True
    finally:
        if str(tools_dir) in sys.path:
            sys.path.remove(str(tools_dir))
