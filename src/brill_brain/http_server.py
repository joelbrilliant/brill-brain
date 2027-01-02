"""Hardened, zero-dependency Streamable HTTP MCP server for brill-brain (`serve-http`).

Exposes the exact read-only MCP tool surface from `mcp_server.py` over Streamable HTTP
(`POST /mcp`, `DELETE /mcp`, `GET /healthz`) with fail-closed security defaults:
- Loopback bind by default (`127.0.0.1:8768`); non-loopback requires `--allow-non-loopback`
  and an explicit `--auth-file`.
- Constant-time SHA-256 bearer token auth (`hmac.compare_digest`), never storing plaintext
  tokens on disk (`init_client_token` writes `0600` digest JSON).
- Strict `Host` check (anti DNS-rebinding), strict `Origin` check (rejects browser origins
  unless explicitly allowlisted), 64 KiB body cap, per-IP auth failure rate limits, per-client
  call rate limits, bounded concurrency semaphore, and read-only vault queries only.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sys
import tempfile
import threading
import time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from brill_brain import BrillBrainError, __version__, mcp_server
from brill_brain.store import DB_FILENAME, StoreError, db_path, reject_vault_symlinks, utc_now

CLIENT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

MAX_BODY_BYTES = 64 * 1024
MAX_CONCURRENT_REQUESTS = 16
SOCKET_TIMEOUT_S = 20.0
DEFAULT_AUTH_FAIL_LIMIT = (20, 300.0)   # 20 failed auth attempts per 5 min per IP
DEFAULT_CALL_LIMIT = (180, 60.0)        # 180 calls per minute per client


class HttpServerError(BrillBrainError):
    """Raised when HTTP MCP configuration or auth setup is invalid."""


def is_loopback_host(host: str) -> bool:
    raw = str(host or "").strip().lower()
    if raw in ("localhost", "127.0.0.1", "::1", "[::1]"):
        return True
    cleaned = raw.strip("[]")
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def _validate_auth_path_no_symlink(raw_auth_file: str | Path) -> Path:
    """Reject symlinked auth files BEFORE calling `.resolve()` so targets are never read or overwritten."""
    raw = Path(raw_auth_file).expanduser()
    if raw.is_symlink():
        raise HttpServerError(f"refusing symlinked auth file: {raw}")
    parent = raw.parent
    # Walk ancestors relative to unresolved path only for the filename and immediate non-system parent dirs.
    cur = parent
    while True:
        if cur.is_symlink() and str(cur) not in ("/tmp", "/var", "/etc"):
            raise HttpServerError(f"refusing auth file inside symlinked directory: {cur}")
        nxt = cur.parent
        if nxt == cur:
            break
        cur = nxt
    resolved_parent = parent.resolve()
    return resolved_parent / raw.name


def _atomic_write_json_0600(path: Path, payload: dict[str, Any]) -> None:
    if not path.parent.exists():
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".auth-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def init_client_token(auth_file: str | Path, client_name: str) -> dict[str, Any]:
    """Generate a high-entropy bearer token for `client_name`, storing ONLY its SHA-256 digest."""
    clean_client = str(client_name or "").strip().lower()
    if not CLIENT_NAME_RE.match(clean_client):
        raise HttpServerError(
            f"invalid client name {client_name!r} (use lowercase letters, digits, hyphens, underscores)"
        )
    path = _validate_auth_path_no_symlink(auth_file)
    if path.is_symlink():
        raise HttpServerError(f"refusing symlinked auth file: {path}")

    existing: dict[str, Any] = {"version": 1, "clients": {}}
    if path.is_file():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise HttpServerError(f"cannot read existing auth file {path}: {exc}") from exc
        if not isinstance(loaded, dict) or not isinstance(loaded.get("clients"), dict):
            raise HttpServerError(f"invalid auth file schema in {path}")
        existing = loaded

    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    existing.setdefault("version", 1)
    clients = dict(existing.get("clients") or {})
    clients[clean_client] = {
        "sha256": digest,
        "created_at": utc_now(),
    }
    existing["clients"] = clients
    _atomic_write_json_0600(path, existing)
    return {
        "client": clean_client,
        "token": token,
        "sha256": digest,
        "auth_file": str(path),
        "note": "Store this bearer token securely now; only its SHA-256 digest was written to disk.",
    }


class _TokenStore:
    """Reloadable, constant-time SHA-256 bearer token verifier."""

    def __init__(self, raw_auth_file: str | Path) -> None:
        self._raw_path = Path(raw_auth_file).expanduser()
        self._path = _validate_auth_path_no_symlink(self._raw_path)
        self._lock = threading.Lock()
        self._mtime_ns: int = -1
        self._size: int = -1
        self._clients: dict[str, str] = {}
        self.reload(strict=True)

    def reload(self, *, strict: bool = False) -> None:
        try:
            validated = _validate_auth_path_no_symlink(self._raw_path)
        except HttpServerError:
            with self._lock:
                self._clients = {}
                self._mtime_ns = -1
                self._size = -1
            if strict:
                raise
            return
        self._path = validated
        if self._path.is_symlink():
            with self._lock:
                self._clients = {}
                self._mtime_ns = -1
                self._size = -1
            if strict:
                raise HttpServerError(f"refusing symlinked auth file: {self._path}")
            return
        if not self._path.is_file():
            with self._lock:
                self._clients = {}
                self._mtime_ns = -1
                self._size = -1
            if strict:
                raise HttpServerError(
                    f"auth file not found: {self._path} (create one with `brill-brain serve-http --init-token <client> --auth-file <path>`)"
                )
            return
        try:
            st = self._path.stat()
        except OSError as exc:
            with self._lock:
                self._clients = {}
                self._mtime_ns = -1
                self._size = -1
            if strict:
                raise HttpServerError(f"cannot stat auth file: {exc}") from exc
            return
        with self._lock:
            if st.st_mtime_ns == self._mtime_ns and st.st_size == self._size:
                return
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            with self._lock:
                self._clients = {}
                self._mtime_ns = -1
                self._size = -1
            if strict:
                raise HttpServerError(f"invalid JSON in auth file {self._path}: {exc}") from exc
            return
        raw_clients = data.get("clients") if isinstance(data, dict) else None
        if not isinstance(raw_clients, dict):
            with self._lock:
                self._clients = {}
                self._mtime_ns = -1
                self._size = -1
            if strict:
                raise HttpServerError(f"auth file {self._path} must contain a 'clients' object")
            return
        parsed: dict[str, str] = {}
        for name, entry in raw_clients.items():
            if not isinstance(name, str) or not CLIENT_NAME_RE.match(name):
                continue
            sha = entry.get("sha256") if isinstance(entry, dict) else (entry if isinstance(entry, str) else "")
            sha_clean = str(sha or "").strip().lower()
            if SHA256_HEX_RE.match(sha_clean):
                parsed[name] = sha_clean
        if strict and not parsed:
            raise HttpServerError(f"auth file {self._path} has no valid client SHA-256 tokens")
        with self._lock:
            self._clients = parsed
            self._mtime_ns = st.st_mtime_ns
            self._size = st.st_size

    def verify_bearer(self, header_value: str | None) -> str | None:
        self.reload(strict=False)
        raw = str(header_value or "").strip()
        if not raw:
            return None
        parts = raw.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None
        token = parts[1].strip()
        if not token or len(token) > 512:
            return None
        got_digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with self._lock:
            snapshot = list(self._clients.items())
        matched: str | None = None
        for client_name, expected_digest in snapshot:
            if hmac.compare_digest(got_digest, expected_digest) and matched is None:
                matched = client_name
        return matched


class _SlidingLimiter:
    def __init__(self, max_events: int, window_s: float) -> None:
        self._max = max(1, int(max_events))
        self._window = float(window_s)
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, dq: deque[float], now: float) -> None:
        cutoff = now - self._window
        while dq and dq[0] <= cutoff:
            dq.popleft()

    def is_limited(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            dq = self._buckets.get(key)
            if not dq:
                return False, 0
            self._prune(dq, now)
            if len(dq) >= self._max:
                retry = max(1, int(self._window - (now - dq[0])) + 1)
                return True, retry
            return False, 0

    def hit(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            if len(self._buckets) > 4096:
                for k in list(self._buckets.keys()):
                    self._prune(self._buckets[k], now)
                    if not self._buckets[k]:
                        del self._buckets[k]
            dq = self._buckets[key]
            self._prune(dq, now)
            if len(dq) >= self._max:
                retry = max(1, int(self._window - (now - dq[0])) + 1)
                return True, retry
            dq.append(now)
            return False, 0


class BrillMcpHttpServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        instance_dir: Path,
        token_store: _TokenStore | None,
        allowed_hosts: frozenset[str],
        allowed_origins: frozenset[str],
        max_body_bytes: int = MAX_BODY_BYTES,
        auth_fail_limit: tuple[int, float] = DEFAULT_AUTH_FAIL_LIMIT,
        call_limit: tuple[int, float] = DEFAULT_CALL_LIMIT,
        max_concurrent: int = MAX_CONCURRENT_REQUESTS,
    ) -> None:
        self.instance_dir = instance_dir
        self.token_store = token_store
        self.allowed_hosts = allowed_hosts
        self.allowed_origins = allowed_origins
        self.max_body_bytes = int(max_body_bytes)
        self.auth_fail_limiter = _SlidingLimiter(*auth_fail_limit)
        self.call_limiter = _SlidingLimiter(*call_limit)
        self.concurrency_sem = threading.BoundedSemaphore(max(1, int(max_concurrent)))
        super().__init__(server_address, _BrillMcpRequestHandler)


class _BrillMcpRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: BrillMcpHttpServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return None

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(SOCKET_TIMEOUT_S)

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any] | None,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = b"" if payload is None else (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        self.send_response(status)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if payload is not None:
            self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _host_allowed(self) -> bool:
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1:
            return False
        raw_host = str(hosts[0] or "").strip().lower()
        if not raw_host or "/" in raw_host or "@" in raw_host or any(ch.isspace() for ch in raw_host):
            return False
        try:
            parsed = urlsplit(f"http://{raw_host}")
            _ = parsed.port  # validates numeric port if present
        except ValueError:
            return False
        if parsed.username is not None or parsed.password is not None or not parsed.hostname:
            return False
        host_only = parsed.hostname.lower()
        return host_only in self.server.allowed_hosts or f"[{host_only}]" in self.server.allowed_hosts

    def _origin_allowed(self) -> bool:
        raw_origin = str(self.headers.get("Origin") or "").strip()
        if not raw_origin:
            return True
        if not self.server.allowed_origins:
            return False
        parsed = urlsplit(raw_origin)
        if not parsed.scheme or not parsed.netloc:
            return False
        norm = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
        return norm in self.server.allowed_origins

    def _authenticate(self) -> tuple[str | None, int, dict[str, str] | None]:
        client_ip = str(self.client_address[0] or "unknown")
        if self.server.token_store is None:
            return "loopback-dev", 200, None
        limited, retry = self.server.auth_fail_limiter.is_limited(client_ip)
        if limited:
            return None, 429, {"Retry-After": str(retry)}
        client_name = self.server.token_store.verify_bearer(self.headers.get("Authorization"))
        if client_name is None:
            self.server.auth_fail_limiter.hit(client_ip)
            return None, 401, {"WWW-Authenticate": 'Bearer realm="brill-brain"'}
        return client_name, 200, None

    def _check_guards(self, *, require_auth: bool = True) -> str | None:
        if not self._host_allowed():
            self._send_json(403, {"error": "forbidden_host"})
            return None
        if not self._origin_allowed():
            self._send_json(403, {"error": "forbidden_origin"})
            return None
        if not require_auth:
            return "public"
        client_name, status, hdrs = self._authenticate()
        if client_name is None:
            self._send_json(status, {"error": "unauthorized" if status == 401 else "rate_limited"}, extra_headers=hdrs)
            return None
        limited, retry = self.server.call_limiter.hit(client_name)
        if limited:
            self._send_json(429, {"error": "rate_limited"}, extra_headers={"Retry-After": str(retry)})
            return None
        return client_name

    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path == "/healthz":
            if self._check_guards(require_auth=False) is None:
                return
            self._send_json(200, {"ok": True, "service": "brill-brain", "version": __version__})
            return
        self._send_json(404, {"error": "not_found"})

    def do_DELETE(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path != "/mcp":
            self._send_json(404, {"error": "not_found"})
            return
        if self._check_guards(require_auth=True) is None:
            return
        self._send_json(204, None)

    def do_POST(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path != "/mcp":
            self._send_json(404, {"error": "not_found"})
            return
        if self._check_guards(require_auth=True) is None:
            return

        if not self.server.concurrency_sem.acquire(blocking=False):
            self._send_json(503, {"error": "server_busy"}, extra_headers={"Retry-After": "1"})
            return
        try:
            ctype = str(self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            if ctype != "application/json":
                self._send_json(415, {"error": "unsupported_media_type"})
                return
            if self.headers.get("Transfer-Encoding"):
                self._send_json(411, {"error": "chunked_encoding_not_supported"})
                return
            cl_headers = self.headers.get_all("Content-Length") or []
            if len(cl_headers) != 1 or not str(cl_headers[0]).strip().isdigit():
                self._send_json(411, {"error": "length_required"})
                return
            length = int(str(cl_headers[0]).strip())
            if length > self.server.max_body_bytes:
                self._send_json(413, {"error": "payload_too_large"})
                return
            body = self.rfile.read(length) if length > 0 else b""
            try:
                msg = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                self._send_json(400, mcp_server._err(None, -32700, "Parse error"))
                return
            if not isinstance(msg, dict):
                self._send_json(400, mcp_server._err(None, -32600, "Invalid Request"))
                return

            req_proto = str(self.headers.get("MCP-Protocol-Version") or mcp_server.LATEST_VERSION).strip()
            if req_proto not in mcp_server.SUPPORTED_VERSIONS:
                req_proto = mcp_server.LATEST_VERSION
            resp, chosen_proto = mcp_server.dispatch(self.server.instance_dir, msg, req_proto)
            if resp is None:
                self._send_json(202, None, extra_headers={"MCP-Protocol-Version": chosen_proto})
                return
            self._send_json(200, resp, extra_headers={"MCP-Protocol-Version": chosen_proto})
        finally:
            self.server.concurrency_sem.release()


def create_http_server(
    instance_dir: str | Path,
    *,
    host: str = "127.0.0.1",
    port: int = 8768,
    auth_file: str | Path | None = None,
    allow_non_loopback: bool = False,
    no_auth_loopback_only: bool = False,
    allow_hosts: tuple[str, ...] = (),
    allow_origins: tuple[str, ...] = (),
    max_body_bytes: int = MAX_BODY_BYTES,
    auth_fail_limit: tuple[int, float] = DEFAULT_AUTH_FAIL_LIMIT,
    call_limit: tuple[int, float] = DEFAULT_CALL_LIMIT,
) -> BrillMcpHttpServer:
    """Validate security invariants and construct a ready-to-serve Streamable HTTP MCP server."""
    inst = Path(instance_dir).expanduser().resolve()
    reject_vault_symlinks(inst, DB_FILENAME)
    if not db_path(inst).is_file():
        raise StoreError(f"brill-brain database not found at {db_path(inst)}")

    if not isinstance(port, int) or isinstance(port, bool) or not (0 <= port <= 65535):
        raise HttpServerError(f"invalid TCP port: {port!r}")
    clean_host = str(host or "127.0.0.1").strip()
    loopback = is_loopback_host(clean_host)
    if not loopback and not allow_non_loopback:
        raise HttpServerError(
            f"refusing non-loopback bind {clean_host!r} without --allow-non-loopback (bind 127.0.0.1 behind a TLS reverse proxy or Tailscale)"
        )

    token_store: _TokenStore | None
    if auth_file is not None and str(auth_file).strip():
        token_store = _TokenStore(auth_file)
    elif no_auth_loopback_only:
        if not loopback:
            raise HttpServerError("--no-auth-loopback-only is strictly forbidden on non-loopback interfaces")
        token_store = None
    else:
        raise HttpServerError(
            "--auth-file is required (generate one via `brill-brain serve-http --init-token <client> --auth-file <path>`, or pass --no-auth-loopback-only for local loopback testing)"
        )

    allowed_host_set = {
        "127.0.0.1",
        "localhost",
        "::1",
        "[::1]",
        clean_host.lower(),
        clean_host.lower().strip("[]"),
    }
    for h in allow_hosts:
        hc = str(h or "").strip().lower()
        if hc:
            allowed_host_set.add(hc)
            allowed_host_set.add(hc.strip("[]"))

    allowed_origin_set: set[str] = set()
    for orig in allow_origins:
        parsed = urlsplit(str(orig or "").strip())
        if parsed.scheme and parsed.netloc:
            allowed_origin_set.add(f"{parsed.scheme.lower()}://{parsed.netloc.lower()}")

    try:
        return BrillMcpHttpServer(
            (clean_host, int(port)),
            instance_dir=inst,
            token_store=token_store,
            allowed_hosts=frozenset(allowed_host_set),
            allowed_origins=frozenset(allowed_origin_set),
            max_body_bytes=max_body_bytes,
            auth_fail_limit=auth_fail_limit,
            call_limit=call_limit,
        )
    except OSError as exc:
        raise HttpServerError(
            f"cannot bind {clean_host}:{port}: {exc.strerror or exc} (pick another --port or stop the process using port {port})"
        ) from exc


def serve_http(
    instance_dir: str | Path,
    *,
    host: str = "127.0.0.1",
    port: int = 8768,
    auth_file: str | Path | None = None,
    allow_non_loopback: bool = False,
    no_auth_loopback_only: bool = False,
    allow_hosts: tuple[str, ...] = (),
    allow_origins: tuple[str, ...] = (),
) -> int:
    srv = create_http_server(
        instance_dir,
        host=host,
        port=port,
        auth_file=auth_file,
        allow_non_loopback=allow_non_loopback,
        no_auth_loopback_only=no_auth_loopback_only,
        allow_hosts=allow_hosts,
        allow_origins=allow_origins,
    )
    bound_host, bound_port = srv.server_address[:2]
    url_host = f"[{bound_host}]" if ":" in str(bound_host) else str(bound_host)
    auth_label = "bearer-sha256" if srv.token_store is not None else "loopback-no-auth"
    print(
        f"brill-brain serve-http {__version__} listening on http://{url_host}:{bound_port}/mcp "
        f"(vault: {srv.instance_dir}, auth: {auth_label})",
        file=sys.stderr,
        flush=True,
    )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        return 0
    finally:
        srv.server_close()
    return 0
