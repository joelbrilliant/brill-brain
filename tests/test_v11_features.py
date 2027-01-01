"""Tests for brill-brain v1.1.0:
1. Hardened Streamable HTTP MCP server (`brill-brain serve-http`).
2. Vault-local per-user `potion-base-8M` adapter (`sessions feedback`, `sessions adapt`, vault isolation, erasure wipe).
3. Pass 39 turn-identity corner cases (duplicate & missing IDs at identical/shifted timestamps).
"""
from __future__ import annotations

import http.client
import json
import os
import stat
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from brill_brain import adapter, cli, http_server, ledger, semantic
from brill_brain.sessions.store import get_session, import_sessions_jsonl, search_sessions, sessions_query
from brill_brain.store import init_instance
from brill_brain.vaults import VaultRouter


def _start_test_server(
    vault_dir: Path,
    *,
    auth_file: Path | None = None,
    no_auth_loopback_only: bool = False,
    allow_origins: tuple[str, ...] = (),
    auth_fail_limit: tuple[int, float] = (5, 300.0),
    call_limit: tuple[int, float] = (50, 60.0),
    max_body_bytes: int = 4096,
):
    srv = http_server.create_http_server(
        vault_dir,
        host="127.0.0.1",
        port=0,
        auth_file=auth_file,
        no_auth_loopback_only=no_auth_loopback_only,
        allow_origins=allow_origins,
        auth_fail_limit=auth_fail_limit,
        call_limit=call_limit,
        max_body_bytes=max_body_bytes,
    )
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port, t


def _http_req(
    port: int,
    method: str,
    path: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, data
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 1. Hardened Streamable HTTP MCP (`serve-http`)
# ---------------------------------------------------------------------------


def test_serve_http_security_guards_and_mcp_roundtrip(tmp_path: Path):
    vault = tmp_path / "personal"
    init_instance(vault, name="personal", principal="Alex Rivera", scope="personal")
    ledger.remember(
        vault,
        "Staging deploys run every Thursday at 9am AEST.",
        key="deploy.schedule",
        value="Thursday 9am AEST",
        confirmed=True,
    )

    auth_file = tmp_path / "auth.json"
    tok_info = http_server.init_client_token(auth_file, "remote-bot")
    token = tok_info["token"]
    # Plaintext token must NEVER be written to disk, and file mode must be 0600.
    raw_auth = auth_file.read_text(encoding="utf-8")
    assert token not in raw_auth
    assert tok_info["sha256"] in raw_auth
    assert stat.S_IMODE(auth_file.stat().st_mode) == 0o600

    # Fail-closed startup checks
    with pytest.raises(http_server.HttpServerError):
        http_server.create_http_server(vault, host="0.0.0.0", port=0, auth_file=auth_file)
    with pytest.raises(http_server.HttpServerError):
        http_server.create_http_server(
            vault, host="0.0.0.0", port=0, allow_non_loopback=True, no_auth_loopback_only=True
        )
    with pytest.raises(http_server.HttpServerError):
        http_server.create_http_server(vault, host="127.0.0.1", port=0)

    srv, port, thread = _start_test_server(
        vault,
        auth_file=auth_file,
        allow_origins=("https://app.example.com",),
        auth_fail_limit=(3, 300.0),
        max_body_bytes=1024,
    )
    try:
        # Unauthenticated /healthz leaks zero vault path
        st, _hdrs, data = _http_req(port, "GET", "/healthz")
        assert st == 200
        h_obj = json.loads(data)
        assert h_obj["ok"] is True
        assert h_obj["service"] == "brill-brain"
        assert str(vault) not in data.decode("utf-8")

        # DNS rebinding Host rejection
        st, _, _ = _http_req(port, "GET", "/healthz", headers={"Host": "evil.example:8768"})
        assert st == 403

        # Unlisted browser Origin rejection
        st, _, _ = _http_req(
            port,
            "POST",
            "/mcp",
            body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {token}",
                "Origin": "https://evil.example",
            },
        )
        assert st == 403

        # Allowlisted Origin works
        st, hdrs, data = _http_req(
            port,
            "POST",
            "/mcp",
            body=b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}',
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {token}",
                "Origin": "https://app.example.com",
            },
        )
        assert st == 200
        assert hdrs.get("mcp-protocol-version") == "2025-11-25"
        init_res = json.loads(data)
        assert init_res["result"]["serverInfo"]["name"] == "brill-brain"

        # Notification without id -> 202 Accepted
        st, _, data = _http_req(
            port,
            "POST",
            "/mcp",
            body=b'{"jsonrpc":"2.0","method":"notifications/initialized"}',
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        )
        assert st == 202
        assert data == b""

        # tools/list + live fact_get read via HTTP MCP
        st, _, data = _http_req(
            port,
            "POST",
            "/mcp",
            body=b'{"jsonrpc":"2.0","id":2,"method":"tools/list"}',
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        )
        assert st == 200
        tools = json.loads(data)["result"]["tools"]
        assert len(tools) == 9

        call_body = json.dumps({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "fact_get", "arguments": {"key": "deploy.schedule"}},
        }).encode("utf-8")
        st, _, data = _http_req(
            port,
            "POST",
            "/mcp",
            body=call_body,
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        )
        assert st == 200
        rpc = json.loads(data)
        assert rpc["result"]["isError"] is False
        assert "Thursday 9am AEST" in rpc["result"]["content"][0]["text"]

        # Dynamic token reload without restart
        tok2 = http_server.init_client_token(auth_file, "second-client")["token"]
        st, _, _ = _http_req(
            port,
            "POST",
            "/mcp",
            body=b'{"jsonrpc":"2.0","id":4,"method":"ping"}',
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok2}"},
        )
        assert st == 200

        # Content-Type & body-size guards
        st, _, _ = _http_req(
            port,
            "POST",
            "/mcp",
            body=b"{}",
            headers={"Content-Type": "text/plain", "Authorization": f"Bearer {token}"},
        )
        assert st == 415

        st, _, _ = _http_req(
            port,
            "POST",
            "/mcp",
            body=b" " * 2048,
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        )
        assert st == 413

        # DELETE /mcp -> 204
        st, _, _ = _http_req(port, "DELETE", "/mcp", headers={"Authorization": f"Bearer {token}"})
        assert st == 204

        # Deleting auth file fails closed immediately (no stale token acceptance)
        saved_auth = auth_file.read_text(encoding="utf-8")
        auth_file.unlink()
        st, _, _ = _http_req(
            port,
            "POST",
            "/mcp",
            body=b'{"jsonrpc":"2.0","id":7,"method":"ping"}',
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        )
        assert st == 401
        auth_file.write_text(saved_auth, encoding="utf-8")

        # Auth failure rate limit (1 fail already above + 2 more -> 4th gets 429)
        for idx in range(2):
            st, _, _ = _http_req(
                port,
                "POST",
                "/mcp",
                body=b'{"jsonrpc":"2.0","id":8,"method":"ping"}',
                headers={"Content-Type": "application/json", "Authorization": "Bearer wrong-token"},
            )
            assert st == 401
        st, hdrs, _ = _http_req(
            port,
            "POST",
            "/mcp",
            body=b'{"jsonrpc":"2.0","id":9,"method":"ping"}',
            headers={"Content-Type": "application/json", "Authorization": "Bearer wrong-token"},
        )
        assert st == 429
        assert "retry-after" in hdrs
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)


def test_serve_http_cli_init_token(tmp_path: Path, capsys):
    auth_file = tmp_path / "cli-auth.json"
    rc = cli.main(["serve-http", "--init-token", "mobile-agent", "--auth-file", str(auth_file)])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["client"] == "mobile-agent"
    assert len(out["token"]) >= 32
    assert out["token"] not in auth_file.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# 2. Per-User Potion Adapter (`sessions feedback`, `sessions adapt`, Isolation & Erasure)
# ---------------------------------------------------------------------------


def _make_tiny_potion_model(model_dir: Path, vocab_words: list[str], dim: int = 16) -> Path:
    np = pytest.importorskip("numpy")
    safetensors_np = pytest.importorskip("safetensors.numpy")
    tokenizers = pytest.importorskip("tokenizers")
    from tokenizers import Tokenizer, models, pre_tokenizers

    model_dir.mkdir(parents=True, exist_ok=True)
    vocab = {"[UNK]": 0}
    for w in vocab_words:
        wl = w.lower()
        if wl not in vocab:
            vocab[wl] = len(vocab)
    tok = Tokenizer(models.WordLevel(vocab=vocab, unk_token="[UNK]"))
    tok.pre_tokenizer = pre_tokenizers.Whitespace()
    tok.save(str(model_dir / "tokenizer.json"))

    rng = np.random.default_rng(12345)
    emb = rng.normal(0.0, 1.0, size=(len(vocab), dim)).astype(np.float32)
    norms = np.linalg.norm(emb, axis=1, keepdims=True)
    emb = emb / np.maximum(norms, 1e-12)
    safetensors_np.save_file({"embeddings": emb}, str(model_dir / "model.safetensors"))
    return model_dir


def test_per_user_adapter_trains_isolates_vaults_and_wipes_on_forget(tmp_path: Path, capsys):
    np = pytest.importorskip("numpy")
    pytest.importorskip("safetensors")
    pytest.importorskip("tokenizers")

    vocab = [
        "kestrel", "nats", "jetstream", "billing", "queue", "payment", "broker", "pipeline",
        "bramble", "rainwater", "pump", "october", "council", "rates", "rental", "property",
        "quartz", "signing", "keys", "ninety", "days", "rotation", "gateway", "auth",
        "tangerine", "sidebar", "portal", "backdrop", "stone", "layout", "secret", "zebra",
    ]
    model_dir = _make_tiny_potion_model(tmp_path / "tiny-potion", vocab, dim=16)

    router = VaultRouter(tmp_path / "brain")
    personal = router.vault_dir("personal", create=True)
    work = router.vault_dir("work", create=True)

    sessions_jsonl = tmp_path / "sessions.jsonl"
    sessions_jsonl.write_text(
        "\n".join([
            json.dumps({
                "session_id": "s_kestrel",
                "started_at": "2027-01-01T10:00:00Z",
                "messages": [{"id": "m1", "role": "user", "content": "kestrel billing queue nats jetstream"}],
            }),
            json.dumps({
                "session_id": "s_bramble",
                "started_at": "2027-01-01T10:05:00Z",
                "messages": [{"id": "m2", "role": "user", "content": "bramble rainwater pump october council rates"}],
            }),
            json.dumps({
                "session_id": "s_quartz",
                "started_at": "2027-01-01T10:10:00Z",
                "messages": [{"id": "m3", "role": "user", "content": "quartz signing keys ninety days rotation"}],
            }),
        ]) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(personal, sessions_jsonl)
    import_sessions_jsonl(work, sessions_jsonl)

    # Secret feedback rejected
    fake_secret = "sk-proj-" + ("a" * 36)
    with pytest.raises(ValueError, match="ERR_SECRET_REJECTED"):
        adapter.record_session_feedback(personal, f"token {fake_secret}", "import:s_kestrel")

    # Record live feedback pairs via CLI + API
    rc = cli.main(["sessions", "feedback", "payment broker pipeline", "import:s_kestrel", "--instance", str(personal)])
    assert rc == 0
    _ = capsys.readouterr()
    adapter.record_session_feedback(personal, "rental property rainwater", "import:s_bramble")
    adapter.record_session_feedback(personal, "auth gateway rotation", "import:s_quartz")

    # Train 16x16 adapter strictly inside `personal`
    res = adapter.train_vault_potion_adapter(personal, model_spec=str(model_dir), l2=0.02, epochs=40)
    assert res["adapted"] is True
    assert res["pairs_used"] == 3
    ap = personal / adapter.ADAPTER_FILENAME
    assert ap.is_file()
    assert stat.S_IMODE(ap.stat().st_mode) == 0o600
    assert not (work / adapter.ADAPTER_FILENAME).exists()

    # Shared PotionEmbedder applies `personal`'s adapter ONLY to `personal`, never to `work`!
    emb = semantic.PotionEmbedder(str(model_dir))
    hook = semantic.ConfiguredSemanticHook(embedder=emb)
    items = [
        ("import:s_kestrel#1", "kestrel billing queue nats jetstream"),
        ("import:s_bramble#1", "bramble rainwater pump october council rates"),
        ("import:s_quartz#1", "quartz signing keys ninety days rotation"),
    ]
    personal_scores = hook.rank_candidates_scored(f"sessions:{personal.resolve()}", 1, "payment broker pipeline", items, 3)
    work_scores = hook.rank_candidates_scored(f"sessions:{work.resolve()}", 1, "payment broker pipeline", items, 3)
    # Personal vault should rank s_kestrel #1 after adaptation, and its scores must differ from untouched work vault.
    assert personal_scores[0][0] == "import:s_kestrel#1"
    assert personal_scores != work_scores

    # Corrupt adapter safely falls back to base without crashing
    (work / adapter.ADAPTER_FILENAME).write_bytes(b"not a valid npy file")
    fallback_scores = hook.rank_candidates_scored(f"sessions:{work.resolve()}", 2, "payment broker pipeline", items, 3)
    assert fallback_scores == work_scores
    (work / adapter.ADAPTER_FILENAME).unlink()

    # Hard erasure invariant: promote + forget a fact containing `kestrel` -> adapter file MUST be physically deleted,
    # matching feedback row scrubbed, and erasure proof verified with zero residual bytes!
    ledger.remember(
        personal,
        "Kestrel uses NATS JetStream.",
        key="kestrel.broker",
        value="NATS JetStream",
        source_text="kestrel billing queue nats jetstream",
        source_location="import:s_kestrel#1",
        confirmed=True,
    )
    adapter.record_session_feedback(personal, "NATS JetStream broker", "import:s_bramble")
    fgt = ledger.forget(personal, "kestrel.broker", purge_sessions="matching", reason="user_forget")
    assert not ap.exists(), "potion_adapter.npy must be physically deleted on forget()"
    assert fgt["erasure_proof"]["verified_zero_bytes"] is True
    assert fgt["erasure_proof"]["residual_hits"] == 0
    assert fgt["erasure_proof"]["decoded_residual_hits"] == 0
    assert b"NATS JetStream" not in (personal / "sessions.sqlite3").read_bytes()

    # Re-adapting after forget trains strictly from the remaining live pairs (bramble + quartz) cleanly!
    res2 = adapter.train_vault_potion_adapter(personal, model_spec=str(model_dir), l2=0.05, epochs=20)
    assert res2["adapted"] is True
    assert res2["pairs_used"] == 2
    assert ap.is_file()

    # CLI `--reset` removes adapter cleanly
    rc_reset = cli.main(["sessions", "adapt", "--reset", "--instance", str(personal)])
    assert rc_reset == 0
    reset_out = json.loads(capsys.readouterr().out)
    assert reset_out["removed"] is True
    assert not ap.exists()


# ---------------------------------------------------------------------------
# 3. Pass 39 Turn-Identity Corner Cases (Duplicate & Missing IDs)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("use_dup_id", [True, False])
def test_pass39_case1_shifted_replay_suppresses_returning_original(tmp_path: Path, use_dup_id: bool):
    """Forget X@t1 -> replay [X@t1, X.@t2] -> replay [X.@t2, X@t3] -> lone [X@t3]: X must never return."""
    vault = tmp_path / "personal"
    init_instance(vault, name="personal", principal="Alex Rivera", scope="personal")
    x = "Our cabin address is Wattlebridge42"
    x_dot = x + "."
    t1, t2, t3 = "2027-01-01T10:00:00Z", "2027-01-01T10:05:00Z", "2027-01-01T10:10:00Z"

    def _msg(content: str, ts: str) -> dict:
        m = {"role": "user", "content": content, "timestamp": ts}
        if use_dup_id:
            m["id"] = "dup"
        return m

    def _imp(msgs: list[dict]) -> None:
        p = tmp_path / "s.jsonl"
        p.write_text(json.dumps({"session_id": "s1", "started_at": t1, "messages": msgs}) + "\n", encoding="utf-8")
        import_sessions_jsonl(vault, p)

    _imp([_msg(x, t1)])
    ledger.remember(
        vault,
        "Cabin address is Wattlebridge42",
        key="cabin.address",
        value="Wattlebridge42",
        source_text=x,
        source_location="import:s1#1",
        confirmed=True,
    )
    fgt = ledger.forget(vault, "cabin.address", reason="user_forget")
    assert fgt["erasure_proof"]["verified_zero_bytes"] is True

    _imp([_msg(x, t1), _msg(x_dot, t2)])
    assert search_sessions(vault, "Wattlebridge42") == []

    _imp([_msg(x_dot, t2), _msg(x, t3)])
    assert search_sessions(vault, "Wattlebridge42") == []
    assert b"Wattlebridge42" not in (vault / "sessions.sqlite3").read_bytes()

    _imp([_msg(x, t3)])
    assert search_sessions(vault, "Wattlebridge42") == []
    assert b"Wattlebridge42" not in (vault / "sessions.sqlite3").read_bytes()


@pytest.mark.parametrize("use_dup_id", [True, False])
def test_pass39_case2_protected_punctuated_sibling_still_suppresses_edited_forgotten_turn(
    tmp_path: Path, use_dup_id: bool
):
    """[X@t1, X.@t1] -> forget #1 -> [X!@t1, X.@t1]: X!@t1 is suppressed and protected sibling X.@t1 survives."""
    vault = tmp_path / "personal"
    init_instance(vault, name="personal", principal="Alex Rivera", scope="personal")
    x = "The cottage gate code is AmberFern91"
    x_dot = x + "."
    x_bang = x + "!"
    t1 = "2027-01-01T10:00:00Z"

    def _msg(content: str) -> dict:
        m = {"role": "user", "content": content, "timestamp": t1}
        if use_dup_id:
            m["id"] = "dup"
        return m

    def _imp(msgs: list[dict]) -> None:
        p = tmp_path / "s.jsonl"
        p.write_text(json.dumps({"session_id": "s1", "started_at": t1, "messages": msgs}) + "\n", encoding="utf-8")
        import_sessions_jsonl(vault, p)

    _imp([_msg(x), _msg(x_dot)])
    ledger.remember(
        vault,
        "Gate entry note",
        key="cottage.gate",
        value="Entry note",
        source_text=x,
        source_location="import:s1#1",
        confirmed=True,
    )
    ledger.forget(vault, "cottage.gate", reason="user_forget")

    _imp([_msg(x_bang), _msg(x_dot)])
    sess = get_session(vault, "import:s1")
    assert sess["found"] is True
    contents = [m["content"] for m in sess["item"]["messages"]]
    assert contents == [x_dot]
    assert b"AmberFern91!" not in (vault / "sessions.sqlite3").read_bytes()
    q = sessions_query(vault, "SELECT content FROM messages ORDER BY seq")
    assert [r["content"] for r in q["rows"]] == [x_dot]


@pytest.mark.parametrize("use_dup_id", [True, False])
def test_pass39_case3_exact_twin_slot_swap_preserves_unchanged_twin(tmp_path: Path, use_dup_id: bool):
    """[X@t1, X@t1] -> forget #1 -> [X.@t1, X@t1]: edited first turn X.@t1 is suppressed and unchanged X@t1 survives."""
    vault = tmp_path / "personal"
    init_instance(vault, name="personal", principal="Alex Rivera", scope="personal")
    x = "The studio locker code is SilverPine73"
    x_dot = x + "."
    t1 = "2027-01-01T10:00:00Z"

    def _msg(content: str) -> dict:
        m = {"role": "user", "content": content, "timestamp": t1}
        if use_dup_id:
            m["id"] = "dup"
        return m

    def _imp(msgs: list[dict]) -> None:
        p = tmp_path / "s.jsonl"
        p.write_text(json.dumps({"session_id": "s1", "started_at": t1, "messages": msgs}) + "\n", encoding="utf-8")
        import_sessions_jsonl(vault, p)

    _imp([_msg(x), _msg(x)])
    ledger.remember(
        vault,
        "Studio locker memo",
        key="studio.locker",
        value="Locker memo",
        source_text=x,
        source_location="import:s1#1",
        confirmed=True,
    )
    ledger.forget(vault, "studio.locker", reason="user_forget")

    _imp([_msg(x_dot), _msg(x)])
    sess = get_session(vault, "import:s1")
    assert sess["found"] is True
    contents = [m["content"] for m in sess["item"]["messages"]]
    assert contents == [x]
    assert b"SilverPine73." not in (vault / "sessions.sqlite3").read_bytes()
    q = sessions_query(vault, "SELECT content FROM messages ORDER BY seq")
    assert [r["content"] for r in q["rows"]] == [x]

    # P0-2 regression: subsequent [X, X] must keep ONLY the surviving twin (1 copy, never both)!
    _imp([_msg(x), _msg(x)])
    sess2 = get_session(vault, "import:s1")
    assert sess2["found"] is True
    assert [m["content"] for m in sess2["item"]["messages"]] == [x]
    q2 = sessions_query(vault, "SELECT content FROM messages ORDER BY seq")
    assert [r["content"] for r in q2["rows"]] == [x]


@pytest.mark.parametrize("use_dup_id", [True, False])
def test_v11_pass2_multiple_same_ts_edited_copies_with_protected_sibling(tmp_path: Path, use_dup_id: bool):
    """[X, X.] -> forget #1 -> [X!, X?, X.]: both X! and X? clear cleanly and sessions_query stays unblocked."""
    vault = tmp_path / "personal"
    init_instance(vault, name="personal", principal="Alex Rivera", scope="personal")
    x = "The harbor key is CopperGull58"
    x_dot, x_bang, x_q = x + ".", x + "!", x + "?"
    t1 = "2027-01-01T10:00:00Z"

    def _msg(content: str) -> dict:
        m = {"role": "user", "content": content, "timestamp": t1}
        if use_dup_id:
            m["id"] = "dup"
        return m

    def _imp(msgs: list[dict]) -> None:
        p = tmp_path / "s.jsonl"
        p.write_text(json.dumps({"session_id": "s1", "started_at": t1, "messages": msgs}) + "\n", encoding="utf-8")
        import_sessions_jsonl(vault, p)

    _imp([_msg(x), _msg(x_dot)])
    ledger.remember(
        vault,
        "Harbor memo",
        key="harbor.key",
        value="Harbor memo",
        source_text=x,
        source_location="import:s1#1",
        confirmed=True,
    )
    ledger.forget(vault, "harbor.key", reason="user_forget")

    _imp([_msg(x_bang), _msg(x_q), _msg(x_dot)])
    q = sessions_query(vault, "SELECT content FROM messages ORDER BY seq")
    assert q.get("blocked") is not True
    assert [r["content"] for r in q["rows"]] == [x_dot]
    raw = (vault / "sessions.sqlite3").read_bytes()
    assert b"CopperGull58!" not in raw
    assert b"CopperGull58?" not in raw


def test_v11_pass2_auth_symlink_and_parent_dir_mode(tmp_path: Path):
    """P1: Auth-file symlinks are rejected before .resolve(), and existing parent dir permissions stay unchanged."""
    vault = tmp_path / "personal"
    init_instance(vault, name="personal", principal="Alex Rivera", scope="personal")

    existing_dir = tmp_path / "shared_dir"
    existing_dir.mkdir(mode=0o755)
    os.chmod(existing_dir, 0o755)

    real_auth = existing_dir / "real-auth.json"
    info = http_server.init_client_token(real_auth, "client-a")
    assert stat.S_IMODE(existing_dir.stat().st_mode) == 0o755
    assert stat.S_IMODE(real_auth.stat().st_mode) == 0o600
    before_text = real_auth.read_text(encoding="utf-8")

    link_auth = existing_dir / "link-auth.json"
    link_auth.symlink_to(real_auth)

    with pytest.raises(http_server.HttpServerError, match="symlink"):
        http_server.init_client_token(link_auth, "client-b")
    assert real_auth.read_text(encoding="utf-8") == before_text

    with pytest.raises(http_server.HttpServerError, match="symlink"):
        http_server.create_http_server(vault, host="127.0.0.1", port=0, auth_file=link_auth)
    assert info["sha256"] in before_text


def test_v11_pass2_feedback_update_persistence_and_session_forget_cross_scrub(tmp_path: Path):
    """P1: Appending turns keeps session_feedback; forgetting session A scrubs A's text from session B's feedback."""
    vault = tmp_path / "personal"
    init_instance(vault, name="personal", principal="Alex Rivera", scope="personal")
    jl = tmp_path / "s.jsonl"
    a_text = "Alpha vault passphrase SapphireWren881"
    b_text = "Ordinary weekend gardening notes"
    jl.write_text(
        "\n".join([
            json.dumps({"session_id": "sA", "started_at": "2027-01-01T10:00:00Z", "messages": [{"id": "a1", "role": "user", "content": a_text}]}),
            json.dumps({"session_id": "sB", "started_at": "2027-01-01T10:05:00Z", "messages": [{"id": "b1", "role": "user", "content": b_text}]}),
        ]) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(vault, jl)

    r1 = adapter.record_session_feedback(vault, "gardening weekend notes", "import:sB")
    assert r1["recorded"] is True
    r2 = adapter.record_session_feedback(vault, a_text, "import:sB")
    assert r2["recorded"] is True

    # Appending a new turn to sB triggers INSERT OR REPLACE on sessions; feedback MUST survive!
    jl.write_text(
        "\n".join([
            json.dumps({"session_id": "sA", "started_at": "2027-01-01T10:00:00Z", "messages": [{"id": "a1", "role": "user", "content": a_text}]}),
            json.dumps({"session_id": "sB", "started_at": "2027-01-01T10:05:00Z", "messages": [
                {"id": "b1", "role": "user", "content": b_text},
                {"id": "b2", "role": "assistant", "content": "Added tomato trellis checklist."},
            ]}),
        ]) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(vault, jl)
    con_check = adapter._connect_ro(vault)
    try:
        cnt = int(con_check.execute("SELECT count(*) FROM session_feedback WHERE session_fk = 'import:sB'").fetchone()[0])
    finally:
        con_check.close()
    assert cnt == 2

    # Forgetting session A must also scrub session B's feedback containing A's text -> verified_zero_bytes=True!
    fgt = ledger.forget(vault, "import:sA", reason="user_forget")
    assert fgt["erasure_proof"]["verified_zero_bytes"] is True
    assert fgt["erasure_proof"]["decoded_residual_hits"] == 0
    assert fgt["erasure_proof"]["residual_hits"] == 0
    assert b"SapphireWren881" not in (vault / "sessions.sqlite3").read_bytes()
    con_after = adapter._connect_ro(vault)
    try:
        rem = [str(r[0]) for r in con_after.execute("SELECT query_text FROM session_feedback").fetchall()]
    finally:
        con_after.close()
    assert rem == ["gardening weekend notes"]

    # Also test linked-mode paraphrased fact forget scrubbing session_feedback on another session!
    jl2 = tmp_path / "s2.jsonl"
    jl2.write_text(
        json.dumps({
            "session_id": "sC",
            "started_at": "2027-01-01T10:20:00Z",
            "messages": [{"id": "c1", "role": "user", "content": "Cabin lockbox phrase CopperLark994"}],
        }) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(vault, jl2)
    ledger.remember(
        vault,
        "Stored cabin lockbox phrase.",
        key="cabin.lockbox",
        value="Backup lockbox entry",
        source_text="Cabin lockbox phrase CopperLark994",
        source_location="import:sC#1",
        confirmed=True,
    )
    adapter.record_session_feedback(vault, "Cabin lockbox phrase CopperLark994", "import:sB")
    fgt_linked = ledger.forget(vault, "cabin.lockbox", purge_sessions="linked", reason="user_forget")
    assert fgt_linked["erasure_proof"]["verified_zero_bytes"] is True
    assert fgt_linked["erasure_proof"]["decoded_residual_hits"] == 0
    assert b"CopperLark994" not in (vault / "sessions.sqlite3").read_bytes()


def test_v11_pass2_adapter_race_exclusions_trailing_space_and_int32(tmp_path: Path, monkeypatch):
    """Covers P0 erasure race during training, P1 workspace exclusion, P1 trailing-space path, and strict float32."""
    np = pytest.importorskip("numpy")
    pytest.importorskip("safetensors")
    pytest.importorskip("tokenizers")

    vocab = [
        "kestrel", "nats", "jetstream", "billing", "queue", "payment", "broker", "pipeline",
        "bramble", "rainwater", "pump", "october", "council", "rates", "rental", "property",
        "quartz", "signing", "keys", "secret", "work", "private", "project", "garden",
    ]
    model_dir = _make_tiny_potion_model(tmp_path / "tiny-potion", vocab, dim=16)

    # 1. Trailing-space vault paths `"mem"` vs `"mem "` must NEVER collide!
    v_plain = tmp_path / "mem"
    v_space = tmp_path / "mem "
    init_instance(v_plain, name="mem", principal="Alex Rivera", scope="personal")
    init_instance(v_space, name="memspace", principal="Alex Rivera", scope="personal")
    jl = tmp_path / "s.jsonl"
    jl.write_text(
        "\n".join([
            json.dumps({"session_id": "s1", "cwd": "/Personal/home", "started_at": "2027-01-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "kestrel billing queue nats jetstream"}]}),
            json.dumps({"session_id": "s2", "cwd": "/Personal/home", "started_at": "2027-01-01T10:05:00Z", "messages": [{"id": "m2", "role": "user", "content": "bramble rainwater pump october council rates"}]}),
            json.dumps({"session_id": "s3", "cwd": "/Work/secret", "started_at": "2027-01-01T10:10:00Z", "messages": [{"id": "m3", "role": "user", "content": "quartz signing keys secret work project"}]}),
        ]) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(v_plain, jl)
    import_sessions_jsonl(v_space, jl)

    adapter.record_session_feedback(v_plain, "payment broker pipeline", "import:s1")
    adapter.record_session_feedback(v_plain, "rental property rainwater", "import:s2")
    adapter.train_vault_potion_adapter(v_plain, model_spec=str(model_dir), l2=0.02, epochs=35)

    emb = semantic.PotionEmbedder(str(model_dir))
    hook = semantic.ConfiguredSemanticHook(embedder=emb)
    items = [
        ("import:s1#1", "kestrel billing queue nats jetstream"),
        ("import:s2#1", "bramble rainwater pump october council rates"),
    ]
    sc_plain = hook.rank_candidates_scored(f"sessions:{v_plain.resolve()}", 1, "payment broker pipeline", items, 2)
    sc_space = hook.rank_candidates_scored(f"sessions:{v_space.resolve()}", 1, "payment broker pipeline", items, 2)
    assert sc_plain != sc_space

    # 2. Strict float32 check: int32 adapter in `v_space` must be ignored (scores equal frozen base!)
    np.save(v_space / adapter.ADAPTER_FILENAME, np.ones((16, 16), dtype=np.int32), allow_pickle=False)
    sc_int32 = hook.rank_candidates_scored(f"sessions:{v_space.resolve()}", 2, "payment broker pipeline", items, 2)
    assert sc_int32 == sc_space
    (v_space / adapter.ADAPTER_FILENAME).unlink()

    # 3. Excluded workspace sessions must be rejected by feedback and training, and sync must delete stale adapter!
    toml_path = v_plain / "brain.toml"
    toml_path.write_text(
        toml_path.read_text(encoding="utf-8") + '\nexclude_cwd_prefixes = ["/Work"]\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="excluded|not found"):
        adapter.record_session_feedback(v_plain, "secret work project", "import:s3")
    res_ex = adapter.train_vault_potion_adapter(v_plain, model_spec=str(model_dir), l2=0.05, epochs=15)
    assert res_ex["sessions_indexed"] == 2  # s3 excluded!

    # Running sync_sessions purges excluded s3 AND unlinks pre-existing potion_adapter.npy!
    assert (v_plain / adapter.ADAPTER_FILENAME).is_file()
    from brill_brain.sessions.adapters import SessionRoots
    from brill_brain.sessions.store import sync_sessions
    empty_dir = tmp_path / "empty_roots"
    empty_dir.mkdir()
    sync_sessions(
        v_plain,
        roots=SessionRoots(
            claude_root=empty_dir,
            codex_root=empty_dir,
            grok_root=empty_dir,
            hermes_db=empty_dir / "none.db",
            antigravity_root=empty_dir,
        ),
        force=True,
    )
    assert not (v_plain / adapter.ADAPTER_FILENAME).exists()

    # 4. P0 erasure race: if forget() completes AFTER Phase 1 snapshot and BEFORE Phase 3 publish,
    # train_vault_potion_adapter MUST abort with StoreError and NEVER write potion_adapter.npy!
    ledger.remember(
        v_plain,
        "Kestrel uses NATS JetStream.",
        key="kestrel.broker",
        value="NATS JetStream",
        source_text="kestrel billing queue nats jetstream",
        source_location="import:s1#1",
        confirmed=True,
    )
    # Inject forget right after Phase 2 training finishes, BEFORE Phase 3 locks & file creation!
    orig_perf = adapter.time.perf_counter
    perf_calls = {"n": 0}
    raced = {"done": False}

    def _perf_then_forget():
        val = orig_perf()
        perf_calls["n"] += 1
        if perf_calls["n"] == 2 and not raced["done"]:
            raced["done"] = True
            fgt = ledger.forget(v_plain, "kestrel.broker", purge_sessions="matching", reason="user_forget")
            assert fgt["erasure_proof"]["verified_zero_bytes"] is True
        return val

    monkeypatch.setattr(adapter.time, "perf_counter", _perf_then_forget)
    with pytest.raises(adapter.StoreError, match="changed during adapter training"):
        adapter.train_vault_potion_adapter(v_plain, model_spec=str(model_dir), l2=0.05, epochs=15)
    assert raced["done"] is True
    assert not (v_plain / adapter.ADAPTER_FILENAME).exists()
    assert not list(v_plain.glob(".potion-adapter-*"))

