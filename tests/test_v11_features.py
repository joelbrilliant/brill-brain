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
        "#7", "@q", "@Q", "🔥",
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


def test_v11_pass3_archive_swap_same_counts_and_mid_op_exclusion(tmp_path: Path, monkeypatch):
    """P0: Same-vault archive swap with identical counts/max IDs aborts publish; P1: mid-op brain.toml exclusion aborts both feedback and adapt."""
    import shutil

    pytest.importorskip("numpy")
    pytest.importorskip("safetensors")
    pytest.importorskip("tokenizers")

    vocab = [
        "kestrel", "nats", "jetstream", "billing", "queue", "payment", "broker", "pipeline",
        "bramble", "rainwater", "pump", "october", "council", "rates", "rental", "property",
        "quartz", "signing", "keys", "secret", "work", "private", "project", "garden",
        "#7", "@q", "@Q", "🔥",
    ]
    model_dir = _make_tiny_potion_model(tmp_path / "tiny-potion", vocab, dim=16)

    vault = tmp_path / "personal"
    init_instance(vault, name="personal", principal="Alex Rivera", scope="personal")
    jl1 = tmp_path / "s1.jsonl"
    jl1.write_text(
        "\n".join([
            json.dumps({"session_id": "s1", "cwd": "/Personal/home", "started_at": "2027-01-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "kestrel billing queue nats jetstream"}]}),
            json.dumps({"session_id": "s2", "cwd": "/Personal/home", "started_at": "2027-01-01T10:05:00Z", "messages": [{"id": "m2", "role": "user", "content": "bramble rainwater pump october council rates"}]}),
        ]) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(vault, jl1)
    adapter.record_session_feedback(vault, "payment broker pipeline", "import:s1")
    adapter.record_session_feedback(vault, "rental property rainwater", "import:s2")

    # Prepare an alternate archive with DIFFERENT content but IDENTICAL counts & max IDs
    alt_vault = tmp_path / "alt"
    init_instance(alt_vault, name="alt", principal="Alex Rivera", scope="personal")
    jl2 = tmp_path / "s2.jsonl"
    jl2.write_text(
        "\n".join([
            json.dumps({"session_id": "s1", "cwd": "/Personal/home", "started_at": "2027-01-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "quartz signing keys work project"}]}),
            json.dumps({"session_id": "s2", "cwd": "/Personal/home", "started_at": "2027-01-01T10:05:00Z", "messages": [{"id": "m2", "role": "user", "content": "garden private rainwater pump"}]}),
        ]) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(alt_vault, jl2)
    adapter.record_session_feedback(alt_vault, "payment broker pipeline", "import:s1")
    adapter.record_session_feedback(alt_vault, "rental property rainwater", "import:s2")
    alt_db = alt_vault / "sessions.sqlite3"

    orig_perf = adapter.time.perf_counter
    calls = {"n": 0}

    def _swap_archive_mid_train():
        v = orig_perf()
        calls["n"] += 1
        if calls["n"] == 2:
            shutil.copy2(alt_db, vault / "sessions.sqlite3")
        return v

    monkeypatch.setattr(adapter.time, "perf_counter", _swap_archive_mid_train)
    with pytest.raises(adapter.StoreError, match="changed during adapter training"):
        adapter.train_vault_potion_adapter(vault, model_spec=str(model_dir), l2=0.05, epochs=10)
    assert not (vault / adapter.ADAPTER_FILENAME).exists()
    monkeypatch.setattr(adapter.time, "perf_counter", orig_perf)

    # Mid-op workspace exclusion right before feedback INSERT and right before adapter os.replace
    vault2 = tmp_path / "ws_race"
    init_instance(vault2, name="ws_race", principal="Alex Rivera", scope="personal")
    jl_ws = tmp_path / "ws.jsonl"
    jl_ws.write_text(
        "\n".join([
            json.dumps({"session_id": "s1", "cwd": "/Personal/home", "started_at": "2027-01-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "kestrel billing queue nats jetstream"}]}),
            json.dumps({"session_id": "s2", "cwd": "/Work/secret", "started_at": "2027-01-01T10:05:00Z", "messages": [{"id": "m2", "role": "user", "content": "quartz signing keys secret work project"}]}),
        ]) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(vault2, jl_ws)
    toml2 = vault2 / "brain.toml"
    orig_toml_text = toml2.read_text(encoding="utf-8")

    # 1) Exclude /Work between validation (`_live_session_texts_from_con`) and INSERT (`utc_now`)
    orig_utc = adapter.utc_now
    injected_fb = {"done": False}

    def _utc_exclude():
        if not injected_fb["done"]:
            injected_fb["done"] = True
            toml2.write_text(orig_toml_text + '\nexclude_cwd_prefixes = ["/Work"]\n', encoding="utf-8")
        return orig_utc()

    monkeypatch.setattr(adapter, "utc_now", _utc_exclude)
    with pytest.raises(adapter.StoreError, match="workspace configuration changed"):
        adapter.record_session_feedback(vault2, "secret work query", "import:s2")
    monkeypatch.setattr(adapter, "utc_now", orig_utc)
    con_fb = adapter._connect_ro(vault2)
    try:
        assert int(con_fb.execute("SELECT count(*) FROM session_feedback").fetchone()[0]) == 0
    finally:
        con_fb.close()

    # 2) Restore brain.toml, add valid feedback on s1 & s2, then exclude /Work right before os.replace in adapt!
    toml2.write_text(orig_toml_text, encoding="utf-8")
    adapter.record_session_feedback(vault2, "payment broker pipeline", "import:s1")
    adapter.record_session_feedback(vault2, "quartz signing keys", "import:s2")
    orig_chmod = adapter.os.chmod
    injected_ad = {"done": False}

    def _chmod_exclude(p, mode):
        out = orig_chmod(p, mode)
        if not injected_ad["done"] and ".potion-adapter-" in str(p):
            injected_ad["done"] = True
            toml2.write_text(orig_toml_text + '\nexclude_cwd_prefixes = ["/Work"]\n', encoding="utf-8")
        return out

    monkeypatch.setattr(adapter.os, "chmod", _chmod_exclude)
    with pytest.raises(adapter.StoreError, match="changed during adapter training"):
        adapter.train_vault_potion_adapter(vault2, model_spec=str(model_dir), l2=0.05, epochs=10)
    monkeypatch.setattr(adapter.os, "chmod", orig_chmod)
    assert not (vault2 / adapter.ADAPTER_FILENAME).exists()


def test_v11_pass3_restored_archive_feedback_purge_and_pending_session_drains(tmp_path: Path):
    """P0: Restored pre-forget archive purges cross-session feedback; P1: locked session forget drains cleanly on unrelated forget AND sync-before-retry verifies."""
    import shutil
    import sqlite3
    from brill_brain.sessions.adapters import SessionRoots
    from brill_brain.sessions.store import sessions_query, sync_sessions

    vault = tmp_path / "restore_fb"
    init_instance(vault, name="restore_fb", principal="Alex Rivera", scope="personal")
    jl = tmp_path / "ab.jsonl"
    a_text = "Secret tunnel keyword CrimsonFinch772"
    jl.write_text(
        "\n".join([
            json.dumps({"session_id": "sA", "started_at": "2027-01-01T10:00:00Z", "messages": [{"id": "a1", "role": "user", "content": a_text}]}),
            json.dumps({"session_id": "sB", "started_at": "2027-01-01T10:05:00Z", "messages": [{"id": "b1", "role": "user", "content": "Weekend sourdough starter schedule"}]}),
        ]) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(vault, jl)
    adapter.record_session_feedback(vault, a_text, "import:sB")
    adapter.record_session_feedback(vault, "sourdough starter", "import:sB")

    # Back up pre-forget sessions.sqlite3, then forget sA cleanly
    pre_forget_db = tmp_path / "pre_forget_sessions.sqlite3"
    shutil.copy2(vault / "sessions.sqlite3", pre_forget_db)
    fgt = ledger.forget(vault, "import:sA", reason="user_forget")
    assert fgt["erasure_proof"]["verified_zero_bytes"] is True

    # Restore pre-forget archive -> sync must purge BOTH sA AND B's feedback containing CrimsonFinch772!
    shutil.copy2(pre_forget_db, vault / "sessions.sqlite3")
    empty_dir = tmp_path / "empty_roots"
    empty_dir.mkdir()
    empty_roots = SessionRoots(
        claude_root=empty_dir,
        codex_root=empty_dir,
        grok_root=empty_dir,
        hermes_db=empty_dir / "none.db",
        antigravity_root=empty_dir,
    )
    sync_sessions(vault, roots=empty_roots, force=True)
    assert b"CrimsonFinch772" not in (vault / "sessions.sqlite3").read_bytes()
    con_chk = adapter._connect_ro(vault)
    try:
        rem_fb = [str(r[0]) for r in con_chk.execute("SELECT query_text FROM session_feedback").fetchall()]
    finally:
        con_chk.close()
    assert rem_fb == ["sourdough starter"]

    # Also test: restore pre-forget archive -> reimport unrelated JSONL purges B's feedback too!
    shutil.copy2(pre_forget_db, vault / "sessions.sqlite3")
    jl_c = tmp_path / "c.jsonl"
    jl_c.write_text(
        json.dumps({"session_id": "sC", "started_at": "2027-01-01T10:15:00Z", "messages": [{"id": "c1", "role": "user", "content": "Unrelated bicycle maintenance"}]}),
        encoding="utf-8",
    )
    import_sessions_jsonl(vault, jl_c)
    assert b"CrimsonFinch772" not in (vault / "sessions.sqlite3").read_bytes()

    # P1: Lock archive -> forget sA -> unlock -> forget unrelated fact MUST drain pending scrub cleanly!
    v_drain = tmp_path / "drain_v"
    init_instance(v_drain, name="drain_v", principal="Alex Rivera", scope="personal")
    import_sessions_jsonl(v_drain, jl)
    adapter.record_session_feedback(v_drain, a_text, "import:sB")
    ledger.remember(v_drain, "Temporary unrelated note.", key="misc.note", value="BlueNotebook88", confirmed=True)
    lk = sqlite3.connect(str(v_drain / "sessions.sqlite3"), timeout=0.1)
    lk.isolation_level = None
    lk.execute("BEGIN EXCLUSIVE")
    try:
        f_locked = ledger.forget(v_drain, "import:sA", reason="user_forget")
        assert f_locked["erasure_proof"]["pending_session_scrubs"] >= 1
    finally:
        lk.execute("ROLLBACK")
        lk.close()
    f_unrel = ledger.forget(v_drain, "misc.note", reason="user_forget")
    assert f_unrel["erasure_proof"]["pending_session_scrubs"] == 0
    assert f_unrel["erasure_proof"]["verified_zero_bytes"] is True
    assert b"CrimsonFinch772" not in (v_drain / "sessions.sqlite3").read_bytes()
    q_ok = sessions_query(v_drain, "SELECT id FROM sessions")
    assert q_ok["count"] == 1

    # P1: Lock archive -> forget sA -> unlock -> sync BEFORE retrying sA -> retry sA MUST verify with canaries > 0!
    for lock_sql in ("BEGIN IMMEDIATE", "BEGIN EXCLUSIVE"):
        v_sync = tmp_path / f"sync_retry_{lock_sql.split()[1]}"
        init_instance(v_sync, name="sync_retry", principal="Alex Rivera", scope="personal")
        import_sessions_jsonl(v_sync, jl)
        adapter.record_session_feedback(v_sync, a_text, "import:sB")
        lk2 = sqlite3.connect(str(v_sync / "sessions.sqlite3"), timeout=0.1)
        lk2.isolation_level = None
        lk2.execute(lock_sql)
        try:
            f_l2 = ledger.forget(v_sync, "import:sA", reason="user_forget")
            assert f_l2["erasure_proof"]["pending_session_scrubs"] >= 1
        finally:
            lk2.execute("ROLLBACK")
            lk2.close()
        sync_sessions(v_sync, roots=empty_roots, force=True)
        f_retry = ledger.forget(v_sync, "import:sA", reason="user_forget")
        assert f_retry["erasure_proof"]["erasure_status"] == "verified"
        assert f_retry["erasure_proof"]["verified_zero_bytes"] is True
        assert f_retry["erasure_proof"]["canaries_checked"] > 0
        assert f_retry["erasure_proof"]["pending_session_scrubs"] == 0
        assert b"CrimsonFinch772" not in (v_sync / "sessions.sqlite3").read_bytes()


def test_v11_pass3_interrupted_fk_migration_and_triple_twins(tmp_path: Path):
    """P1: Interrupted FK migration with leftover `session_feedback_new` recovers; P1: `[X,X,X] -> forget #1 -> [X.,X,X]` keeps 2 survivors."""
    import sqlite3
    from brill_brain.sessions.store import _connect_rw, get_session, sessions_query

    # 1. Interrupted FK migration recovery
    v_mig = tmp_path / "mig_vault"
    init_instance(v_mig, name="mig_vault", principal="Alex Rivera", scope="personal")
    jl = tmp_path / "m.jsonl"
    jl.write_text(
        json.dumps({"session_id": "s1", "started_at": "2027-01-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "Regular notes"}]}),
        encoding="utf-8",
    )
    import_sessions_jsonl(v_mig, jl)
    # Simulate old ON DELETE CASCADE schema + crashed partial `session_feedback_new` table
    raw_con = sqlite3.connect(str(v_mig / "sessions.sqlite3"))
    raw_con.executescript(
        """
        DROP TABLE session_feedback;
        CREATE TABLE session_feedback (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            query_text TEXT NOT NULL,
            session_fk TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
            created_at TEXT NOT NULL
        );
        INSERT INTO session_feedback (query_text, session_fk, created_at) VALUES ('saved query', 'import:s1', '2027-01-01T10:00:00Z');
        CREATE TABLE session_feedback_new (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            query_text TEXT NOT NULL,
            session_fk TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """
    )
    raw_con.commit()
    raw_con.close()

    con_ok = _connect_rw(v_mig)
    try:
        assert con_ok.execute("PRAGMA foreign_key_list(session_feedback)").fetchall() == []
        rows = [str(r[0]) for r in con_ok.execute("SELECT query_text FROM session_feedback").fetchall()]
        assert rows == ["saved query"]
        leftover = con_ok.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='session_feedback_new'"
        ).fetchone()
        assert leftover is None
    finally:
        con_ok.close()

    # 2. Triple exact twins `[X, X, X] -> forget #1 -> [X., X, X] -> [X, X, X]` preserves 2 survivors!
    for use_dup_id in (True, False):
        vt = tmp_path / f"triple_{use_dup_id}"
        init_instance(vt, name="triple", principal="Alex Rivera", scope="personal")
        x = "Harbour ferry leaves at 0745 sharp"
        t1 = "2027-01-01T08:00:00Z"

        def _msg(content: str) -> dict:
            d = {"role": "user", "content": content, "timestamp": t1}
            if use_dup_id:
                d["id"] = "dup"
            return d

        f_j = vt / "t.jsonl"
        f_j.write_text(
            json.dumps({"session_id": "s3", "started_at": t1, "messages": [_msg(x), _msg(x), _msg(x)]}) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(vt, f_j)
        ledger.remember(
            vt,
            "Ferry departs 0745.",
            key="ferry.time",
            value="0745",
            source_text=x,
            source_location="import:s3#1",
            confirmed=True,
        )
        fg = ledger.forget(vt, "ferry.time", purge_sessions="linked", reason="user_forget")
        assert fg["erasure_proof"]["turns_scrubbed"] == 1
        assert len(get_session(vt, "import:s3")["item"]["messages"]) == 2

        # Reimport `[X., X, X]` -> edited #1 suppressed, BOTH unchanged twins survive!
        f_j.write_text(
            json.dumps({"session_id": "s3", "started_at": t1, "messages": [_msg(x + "."), _msg(x), _msg(x)]}) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(vt, f_j)
        after_edit = [m["content"] for m in get_session(vt, "import:s3")["item"]["messages"]]
        assert after_edit == [x, x]
        assert sessions_query(vt, "SELECT content FROM messages")["count"] == 2

        # Replay `[X, X, X]` -> STILL 2 survivors (never resurrects 3rd, never drops to 1)!
        f_j.write_text(
            json.dumps({"session_id": "s3", "started_at": t1, "messages": [_msg(x), _msg(x), _msg(x)]}) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(vt, f_j)
        after_replay = [m["content"] for m in get_session(vt, "import:s3")["item"]["messages"]]
        assert after_replay == [x, x]
        assert sessions_query(vt, "SELECT content FROM messages")["count"] == 2


def test_v11_pass4_late_archive_swap_short_symbol_feedback_and_stale_adapter_invalidation(tmp_path: Path, monkeypatch):
    """Covers Pass 3 P0 late archive swap during np.save, P0 short/symbol/emoji feedback tombstones (#7/@Q/emoji), and P1 stale adapter invalidation on exclusion."""
    import shutil

    np = pytest.importorskip("numpy")
    pytest.importorskip("safetensors")
    pytest.importorskip("tokenizers")

    vocab = [
        "kestrel", "nats", "jetstream", "billing", "queue", "payment", "broker", "pipeline",
        "bramble", "rainwater", "pump", "october", "council", "rates", "rental", "property",
        "quartz", "signing", "keys", "secret", "work", "private", "project", "garden",
        "#7", "@q", "@Q", "🔥",
    ]
    model_dir = _make_tiny_potion_model(tmp_path / "tiny-potion", vocab, dim=16)

    # 1. P0: Late archive swap DURING `np.save` with identical counts & max IDs MUST abort publish!
    v_late = tmp_path / "late_swap"
    init_instance(v_late, name="late_swap", principal="Alex Rivera", scope="personal")
    jl1 = tmp_path / "l1.jsonl"
    jl1.write_text(
        "\n".join([
            json.dumps({"session_id": "s1", "cwd": "/Personal/home", "started_at": "2027-01-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "kestrel billing queue nats jetstream"}]}),
            json.dumps({"session_id": "s2", "cwd": "/Personal/home", "started_at": "2027-01-01T10:05:00Z", "messages": [{"id": "m2", "role": "user", "content": "bramble rainwater pump october council rates"}]}),
        ]) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(v_late, jl1)
    adapter.record_session_feedback(v_late, "payment broker pipeline", "import:s1")
    adapter.record_session_feedback(v_late, "rental property rainwater", "import:s2")

    v_alt = tmp_path / "late_alt"
    init_instance(v_alt, name="late_alt", principal="Alex Rivera", scope="personal")
    import_sessions_jsonl(v_alt, jl1)
    adapter.record_session_feedback(v_alt, "garden secret project", "import:s1")
    adapter.record_session_feedback(v_alt, "quartz signing keys", "import:s2")
    alt_db = v_alt / "sessions.sqlite3"

    orig_save = np.save
    swapped = {"done": False}

    def _save_and_swap(fh, arr, *args, **kwargs):
        out = orig_save(fh, arr, *args, **kwargs)
        if not swapped["done"]:
            swapped["done"] = True
            shutil.copy2(alt_db, v_late / "sessions.sqlite3")
        return out

    monkeypatch.setattr(np, "save", _save_and_swap)
    with pytest.raises(adapter.StoreError, match="changed during adapter training"):
        adapter.train_vault_potion_adapter(v_late, model_spec=str(model_dir), l2=0.05, epochs=10)
    monkeypatch.setattr(np, "save", orig_save)
    assert swapped["done"] is True
    assert not (v_late / adapter.ADAPTER_FILENAME).exists()

    # 2. P0: Short/symbol/emoji-only feedback (`#7`, `@Q`, emoji) on B from forgotten A MUST NOT be consumed on retrain after archive restore!
    for sym in ("#7", "@Q", "🔥"):
        v_sym = tmp_path / f"sym_{abs(hash(sym))}"
        init_instance(v_sym, name="sym", principal="Alex Rivera", scope="personal")
        jl_sym = v_sym / "sym.jsonl"
        jl_sym.write_text(
            "\n".join([
                json.dumps({"session_id": "sA", "started_at": "2027-01-01T10:00:00Z", "messages": [{"id": "a1", "role": "user", "content": sym}]}),
                json.dumps({"session_id": "sB", "started_at": "2027-01-01T10:05:00Z", "messages": [{"id": "b1", "role": "user", "content": "kestrel billing queue nats jetstream"}]}),
                json.dumps({"session_id": "sC", "started_at": "2027-01-01T10:10:00Z", "messages": [{"id": "c1", "role": "user", "content": "bramble rainwater pump october council rates"}]}),
            ]) + "\n",
            encoding="utf-8",
        )
        import_sessions_jsonl(v_sym, jl_sym)
        adapter.record_session_feedback(v_sym, "payment broker pipeline", "import:sB")
        adapter.record_session_feedback(v_sym, "rental property rainwater", "import:sC")
        adapter.record_session_feedback(v_sym, sym, "import:sB")

        pre_db = v_sym / "pre.sqlite3"
        shutil.copy2(v_sym / "sessions.sqlite3", pre_db)
        ledger.forget(v_sym, "import:sA", reason="user_forget")

        # Restore pre-forget archive and retrain BEFORE sync -> must skip erased symbol feedback (only 2 pairs used)!
        shutil.copy2(pre_db, v_sym / "sessions.sqlite3")
        res_sym = adapter.train_vault_potion_adapter(v_sym, model_spec=str(model_dir), l2=0.05, epochs=10)
        assert res_sym["pairs_used"] == 2
        assert res_sym["pairs_skipped"] >= 1

    # 3. P1: Existing pre-exclusion adapter MUST be invalidated both on aborted retrain (chmod race) AND directly in search!
    v_ex = tmp_path / "ex_inval"
    init_instance(v_ex, name="ex_inval", principal="Alex Rivera", scope="personal")
    jl_ex = v_ex / "ex.jsonl"
    jl_ex.write_text(
        "\n".join([
            json.dumps({"session_id": "s1", "cwd": "/Personal/home", "started_at": "2027-01-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "kestrel billing queue nats jetstream"}]}),
            json.dumps({"session_id": "s2", "cwd": "/Work/secret", "started_at": "2027-01-01T10:05:00Z", "messages": [{"id": "m2", "role": "user", "content": "quartz signing keys secret work project"}]}),
            json.dumps({"session_id": "s3", "cwd": "/Personal/home", "started_at": "2027-01-01T10:10:00Z", "messages": [{"id": "m3", "role": "user", "content": "bramble rainwater pump october council rates"}]}),
        ]) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(v_ex, jl_ex)
    adapter.record_session_feedback(v_ex, "payment broker pipeline", "import:s1")
    adapter.record_session_feedback(v_ex, "secret work project", "import:s2")
    adapter.train_vault_potion_adapter(v_ex, model_spec=str(model_dir), l2=0.02, epochs=25)
    assert (v_ex / adapter.ADAPTER_FILENAME).is_file()

    emb = semantic.PotionEmbedder(str(model_dir))
    vkey = f"sessions:{v_ex.resolve()}"
    assert emb._load_vault_adapter(vkey) is not None

    # Exclude /Work mid-retrain at chmod -> aborts AND removes stale pre-existing adapter!
    toml_ex = v_ex / "brain.toml"
    orig_toml = toml_ex.read_text(encoding="utf-8")
    orig_chmod = adapter.os.chmod
    hit_chmod = {"done": False}

    def _chmod_add_excl(p, mode):
        out = orig_chmod(p, mode)
        if not hit_chmod["done"] and ".potion-adapter-" in str(p):
            hit_chmod["done"] = True
            toml_ex.write_text(orig_toml + '\nexclude_cwd_prefixes = ["/Work"]\n', encoding="utf-8")
        return out

    monkeypatch.setattr(adapter.os, "chmod", _chmod_add_excl)
    with pytest.raises(adapter.StoreError, match="changed during adapter training"):
        adapter.train_vault_potion_adapter(v_ex, model_spec=str(model_dir), l2=0.05, epochs=10)
    monkeypatch.setattr(adapter.os, "chmod", orig_chmod)
    assert not (v_ex / adapter.ADAPTER_FILENAME).exists()
    assert emb._load_vault_adapter(vkey) is None

    # Also verify: train with open workspace, then add exclude_cwd_prefixes WITHOUT retraining or syncing -> semantic ignores stale adapter immediately!
    toml_ex.write_text(orig_toml, encoding="utf-8")
    adapter.train_vault_potion_adapter(v_ex, model_spec=str(model_dir), l2=0.02, epochs=20)
    assert emb._load_vault_adapter(vkey) is not None
    toml_ex.write_text(orig_toml + '\nexclude_cwd_prefixes = ["/Work"]\n', encoding="utf-8")
    assert emb._load_vault_adapter(vkey) is None

    # 4. P1: Snapshot-restore mismatch — train with /Work excluded, snapshot sessions.sqlite3, remove exclusion,
    # retrain (creating weights with /Work), then restore exclusion + snapshot -> digest mismatch rejects stale weights!
    adapter.record_session_feedback(v_ex, "rental property rainwater", "import:s3")
    adapter.train_vault_potion_adapter(v_ex, model_spec=str(model_dir), l2=0.05, epochs=15)
    snap_db = v_ex / "snap_excluded_sessions.sqlite3"
    shutil.copy2(v_ex / "sessions.sqlite3", snap_db)
    assert emb._load_vault_adapter(vkey) is not None

    # Remove exclusion & retrain (new adapter file with different digest containing /Work!)
    toml_ex.write_text(orig_toml, encoding="utf-8")
    adapter.train_vault_potion_adapter(v_ex, model_spec=str(model_dir), l2=0.02, epochs=25)
    assert emb._load_vault_adapter(vkey) is not None

    # Restore exclusion + older sessions.sqlite3 snapshot -> digest no longer matches adapter file!
    toml_ex.write_text(orig_toml + '\nexclude_cwd_prefixes = ["/Work"]\n', encoding="utf-8")
    shutil.copy2(snap_db, v_ex / "sessions.sqlite3")
    fresh_emb = semantic.PotionEmbedder(str(model_dir))
    assert fresh_emb._load_vault_adapter(vkey) is None

    # 5. P1: Exclusion added right before metadata commit (after os.replace) MUST abort and unlink adapter!
    toml_ex.write_text(orig_toml, encoding="utf-8")
    orig_bind = adapter._workspace_binding_json
    hit_bind = {"done": False}

    def _bind_with_late_excl(policy, digest):
        if not hit_bind["done"]:
            hit_bind["done"] = True
            toml_ex.write_text(orig_toml + '\nexclude_cwd_prefixes = ["/Work"]\n', encoding="utf-8")
        return orig_bind(policy, digest)

    monkeypatch.setattr(adapter, "_workspace_binding_json", _bind_with_late_excl)
    with pytest.raises(adapter.StoreError, match="changed during adapter metadata commit"):
        adapter.train_vault_potion_adapter(v_ex, model_spec=str(model_dir), l2=0.05, epochs=10)
    monkeypatch.setattr(adapter, "_workspace_binding_json", orig_bind)
    assert not (v_ex / adapter.ADAPTER_FILENAME).exists()


def test_v11_day1_user_ux_and_safety_fixes(tmp_path: Path, monkeypatch, capsys):
    """Covers all Day-1 user walkthrough blockers & polish: setup scope guard, zero-harness install, doctor --smoke preserving adapter, full backup with sessions, pre-training snapshot rejecting stale adapter, bare CLI help, capture --instance, occupied HTTP port."""
    import shutil
    import socket
    import tarfile
    from brill_brain import capture, doctor, setup_cmd
    from brill_brain.config import ConfigError
    from brill_brain.store import backup_instance

    # 1. Bare `brill-brain` prints quickstart and exits 0 (no exit-2 argparse error)
    assert cli.main([]) == 0
    out_bare = capsys.readouterr().out
    assert "Quick start:" in out_bare
    assert "BRILL_BRAIN_INSTANCE" in out_bare

    # 2. Clean machine with zero detected harnesses succeeds (`status == 'verified'`), AND explicit `--scope work`
    # on an existing `personal` vault fails closed with ConfigError!
    clean_home = tmp_path / "clean_home"
    clean_home.mkdir()
    monkeypatch.setenv("HOME", str(clean_home))
    monkeypatch.setenv("PATH", "")

    s1 = setup_cmd.run_setup(base_dir=clean_home / "Brains", principal="Alex Rivera", yes=True, connect=True)
    assert s1["status"] == "verified"
    assert s1["connect"]["overall"] == "no_harnesses_detected"
    inst = Path(s1["brain"]["instance"])
    assert inst.name == "alex-ledger"

    with pytest.raises(ConfigError, match="work-ledger"):
        setup_cmd.run_setup(
            base_dir=clean_home / "Brains",
            principal="Alex Rivera",
            scope="work",
            import_sessions=True,
            yes=True,
            connect=False,
        )

    # 3. `capture` undo receipt includes `--instance` so it works cleanly in multi-vault setups!
    cap = capture.capture_turn(inst, "Remember that staging deploys run on Thursdays.", require_opt_in=False)
    assert cap["captured"] is True
    assert "--instance" in cap["receipt_text"]
    assert str(inst) in cap["receipt_text"]

    # 4. `serve-http` raises clean HttpServerError on occupied port (no raw OSError traceback)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    busy_port = sock.getsockname()[1]
    try:
        with pytest.raises(http_server.HttpServerError, match="cannot bind"):
            http_server.create_http_server(inst, host="127.0.0.1", port=busy_port, no_auth_loopback_only=True)
    finally:
        sock.close()

    # 5. Full backup includes `sessions.sqlite3` + `session_feedback`; pre-training snapshot rejects stale adapter;
    #    AND `doctor --smoke` preserves trained `potion_adapter.npy` and real vault `OVERVIEW.md` forgotten count!
    pytest.importorskip("numpy")
    pytest.importorskip("safetensors")
    pytest.importorskip("tokenizers")
    vocab = [
        "kestrel", "nats", "jetstream", "billing", "queue", "payment", "broker", "pipeline",
        "bramble", "rainwater", "pump", "october", "council", "rates", "rental", "property",
    ]
    model_dir = _make_tiny_potion_model(tmp_path / "tiny-potion", vocab, dim=16)

    jl = tmp_path / "s.jsonl"
    jl.write_text(
        "\n".join([
            json.dumps({"session_id": "s1", "started_at": "2027-01-01T10:00:00Z", "messages": [{"id": "m1", "role": "user", "content": "kestrel billing queue nats jetstream"}]}),
            json.dumps({"session_id": "s2", "started_at": "2027-01-01T10:05:00Z", "messages": [{"id": "m2", "role": "user", "content": "bramble rainwater pump october council rates"}]}),
        ]) + "\n",
        encoding="utf-8",
    )
    import_sessions_jsonl(inst, jl)

    # Take pre-training snapshot BEFORE any feedback or adapter metadata exists
    pre_train_snap = tmp_path / "pre_train_sessions.sqlite3"
    shutil.copy2(inst / "sessions.sqlite3", pre_train_snap)

    adapter.record_session_feedback(inst, "payment broker pipeline", "import:s1")
    adapter.record_session_feedback(inst, "rental property rainwater", "import:s2")
    adapter.train_vault_potion_adapter(inst, model_spec=str(model_dir), l2=0.05, epochs=15)
    assert (inst / adapter.ADAPTER_FILENAME).is_file()

    # Backup MUST include sessions.sqlite3 and feedback!
    bk = backup_instance(inst, tmp_path / "backups", label="full")
    assert bk["includes_sessions"] is True
    with tarfile.open(bk["bundle"], "r:gz") as tf:
        names = tf.getnames()
    assert "brain.sqlite3" in names
    assert "sessions.sqlite3" in names

    # doctor --smoke MUST NOT delete potion_adapter.npy or mutate OVERVIEW.md forgotten counts!
    ov_before = (inst / "OVERVIEW.md").read_text(encoding="utf-8") if (inst / "OVERVIEW.md").is_file() else ""
    doc = doctor.run_doctor(inst, smoke=True)
    sm = next(c for c in doc["checks"] if c["name"] == "round_trip_smoke")
    assert sm["status"] == "pass"
    assert (inst / adapter.ADAPTER_FILENAME).is_file()
    if ov_before:
        assert (inst / "OVERVIEW.md").read_text(encoding="utf-8") == ov_before

    # Doctor MUST flag broken [semantic] configuration as status='fail'
    toml_p = inst / "brain.toml"
    orig_toml = toml_p.read_text(encoding="utf-8")
    toml_p.write_text(
        orig_toml + '\n[semantic]\nenabled = true\nembedder = "potion"\nembedder_model = "/nonexistent/model"\n',
        encoding="utf-8",
    )
    doc_bad_sem = doctor.run_doctor(inst, smoke=False)
    sem_chk = next(c for c in doc_bad_sem["checks"] if c["name"] == "semantic_config")
    assert sem_chk["status"] == "fail"
    assert doc_bad_sem["ok"] is False
    toml_p.write_text(orig_toml, encoding="utf-8")

    # Restoring pre-training snapshot (no workspace filters, no adapter metadata) MUST reject stale weights!
    shutil.copy2(pre_train_snap, inst / "sessions.sqlite3")
    fresh_emb = semantic.PotionEmbedder(str(model_dir))
    assert fresh_emb._load_vault_adapter(f"sessions:{inst.resolve()}") is None




