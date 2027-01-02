"""Shared test helpers, session-cached git revision worker, and fixtures for brill-brain."""
from __future__ import annotations

import atexit
from contextlib import contextmanager
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
from typing import Any, Iterator

from brill_brain import store
from brill_brain.sessions.adapters import SessionRoots

REPO_ROOT = Path(__file__).resolve().parents[1]

_REV_EXPORT_CACHE: dict[tuple[str, str], Path] = {}
_REV_WORKERS: dict[str, subprocess.Popen[str]] = {}
_TEMP_DIRS: list[Path] = []
_ROOT_BUNDLE_CACHE: dict[str, Any] | None = None

_WORKER_CODE = r"""
import contextlib
import io
import json
import os
import sys
import traceback

_BASE_ENV = dict(os.environ)
_BASE_CWD = os.getcwd()
_BASE_SYS_PATH = list(sys.path)
_BASE_MODULES = set(sys.modules.keys())

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    req = json.loads(line)
    script = req["script"]
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    ok = True
    try:
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            exec(compile(script, "<legacy-rev>", "exec"), {"__name__": "__main__"})
    except BaseException as exc:
        if isinstance(exc, SystemExit) and exc.code in (0, None):
            ok = True
        else:
            ok = False
            traceback.print_exc(file=err_buf)
    finally:
        # Restore environment, cwd, sys.path, and drop any newly imported or brill_brain modules
        # so mutations in one legacy snippet never leak into a later call.
        os.environ.clear()
        os.environ.update(_BASE_ENV)
        try:
            os.chdir(_BASE_CWD)
        except OSError:
            pass
        sys.path[:] = _BASE_SYS_PATH
        for mod_name in list(sys.modules.keys()):
            if mod_name not in _BASE_MODULES or mod_name == "brill_brain" or mod_name.startswith("brill_brain."):
                sys.modules.pop(mod_name, None)
    sys.stdout.write(
        json.dumps({"ok": ok, "stdout": out_buf.getvalue(), "stderr": err_buf.getvalue()}) + "\n"
    )
    sys.stdout.flush()
"""


def _close_worker_proc(proc: subprocess.Popen[str]) -> None:
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass
    try:
        proc.wait(timeout=3.0)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=2.0)
        except Exception:
            pass


def cleanup_session_resources() -> None:
    """Terminate cached revision worker subprocesses and remove session temp caches."""
    global _ROOT_BUNDLE_CACHE
    for proc in list(_REV_WORKERS.values()):
        _close_worker_proc(proc)
    _REV_WORKERS.clear()
    _REV_EXPORT_CACHE.clear()
    _ROOT_BUNDLE_CACHE = None
    for d in list(_TEMP_DIRS):
        shutil.rmtree(d, ignore_errors=True)
    _TEMP_DIRS.clear()


atexit.register(cleanup_session_resources)


def export_git_revision(repo_root: Path, rev: str, dest: Path | None = None) -> Path:
    """Export a git revision ONCE per session and return its cached read-only `src/` directory.

    The optional `dest` argument is accepted for drop-in signature compatibility with legacy helpers
    and ignored because the exported tree is immutable and shared read-only across the session.
    """
    del dest
    key = (str(Path(repo_root).resolve()), str(rev))
    cached = _REV_EXPORT_CACHE.get(key)
    if cached is not None and cached.is_dir():
        return cached

    cache_root = Path(tempfile.mkdtemp(prefix=f"brill_rev_{rev[:8]}_"))
    _TEMP_DIRS.append(cache_root)
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "archive", rev],
        check=True,
        stdout=subprocess.PIPE,
    )
    with tarfile.open(fileobj=io.BytesIO(proc.stdout), mode="r:") as tf:
        if hasattr(tarfile, "data_filter"):
            tf.extractall(cache_root, filter="data")
        else:
            tf.extractall(cache_root)
    src_dir = cache_root / "src"
    _REV_EXPORT_CACHE[key] = src_dir
    return src_dir


def _get_rev_worker(rev_src: Path) -> subprocess.Popen[str]:
    key = str(rev_src.resolve())
    proc = _REV_WORKERS.get(key)
    if proc is not None and proc.poll() is None:
        return proc
    env = dict(os.environ)
    env["PYTHONPATH"] = key
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.Popen(
        [sys.executable, "-u", "-c", _WORKER_CODE],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    _REV_WORKERS[key] = proc
    return proc


def run_in_rev(rev_src: Path, script: str, env_extra: dict[str, str] | None = None) -> str:
    """Execute a Python setup snippet against an exported historical revision (`rev_src`)."""
    if env_extra:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(rev_src)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env.update(env_extra)
        out = subprocess.run(
            [sys.executable, "-c", script],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert out.returncode == 0, f"legacy script failed:\nSTDOUT:\n{out.stdout}\nSTDERR:\n{out.stderr}"
        return out.stdout

    proc = _get_rev_worker(rev_src)
    assert proc.stdin is not None and proc.stdout is not None
    try:
        proc.stdin.write(json.dumps({"script": script}) + "\n")
        proc.stdin.flush()
        resp_line = proc.stdout.readline()
    except OSError:
        resp_line = ""

    if not resp_line:
        # Never silently re-run on unexpected EOF: collect stderr/returncode and fail hard.
        _REV_WORKERS.pop(str(rev_src.resolve()), None)
        stderr_tail = ""
        if proc.stderr is not None:
            try:
                stderr_tail = proc.stderr.read()
            except OSError:
                stderr_tail = ""
        _close_worker_proc(proc)
        raise AssertionError(
            f"legacy worker exited unexpectedly (returncode={proc.returncode}):\nSTDERR:\n{stderr_tail}"
        )

    resp = json.loads(resp_line)
    assert resp["ok"], f"legacy script failed:\nSTDOUT:\n{resp['stdout']}\nSTDERR:\n{resp['stderr']}"
    return str(resp["stdout"])


def get_built_root_bundle() -> dict[str, Any]:
    """Build the unmodified repository release bundle once per pytest session."""
    global _ROOT_BUNDLE_CACHE
    if _ROOT_BUNDLE_CACHE is not None and Path(_ROOT_BUNDLE_CACHE["installer"]).is_file():
        return dict(_ROOT_BUNDLE_CACHE)
    tools_dir = str(REPO_ROOT / "tools")
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    import bundle  # type: ignore[import-not-found]

    out_dir = Path(tempfile.mkdtemp(prefix="brill_bundle_cache_"))
    _TEMP_DIRS.append(out_dir)
    _ROOT_BUNDLE_CACHE = bundle.build(out_dir, engine=REPO_ROOT)
    return dict(_ROOT_BUNDLE_CACHE)


# ---------------------------------------------------------------------------
# Shared test builders (reusable across all suites)
# ---------------------------------------------------------------------------


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return path


def remove_sessions_archive(inst: Path) -> None:
    for suf in ("", "-wal", "-shm", "-journal"):
        p = inst / f"sessions.sqlite3{suf}"
        if p.exists():
            p.unlink()


def make_vault(
    base: Path,
    name: str = "vault",
    *,
    scope: str = "personal",
    principal: str = "Alex",
    record_sessions: bool = True,
) -> Path:
    inst = base / name
    store.init_instance(inst, name=name, principal=principal, scope=scope, record_sessions=record_sessions)
    return inst


def harness_roots(
    base: Path,
    *,
    claude: Path | None = None,
    codex: Path | None = None,
    grok: Path | None = None,
    hermes_db: Path | None = None,
    antigravity: Path | None = None,
) -> SessionRoots:
    return SessionRoots(
        claude_root=claude if claude is not None else base / "_empty_claude",
        codex_root=codex if codex is not None else base / "_empty_codex",
        grok_root=grok if grok is not None else base / "_empty_grok",
        hermes_db=hermes_db if hermes_db is not None else base / "_empty_hermes.db",
        antigravity_root=antigravity if antigravity is not None else base / "_empty_agy",
    )


def claude_line(
    text: str,
    *,
    session_id: object = "s1",
    uuid: object = "u1",
    ts: str = "2026-09-01T10:00:00Z",
    cwd: str = "/tmp/proj",
    role: str = "user",
) -> str:
    return json.dumps(
        {
            "type": role,
            "sessionId": session_id,
            "uuid": uuid,
            "timestamp": ts,
            "cwd": cwd,
            "message": {"role": role, "content": text},
        }
    )


def write_claude_turns(
    path: Path,
    session_id: object,
    turns: list[tuple[object, str]],
    *,
    cwd: str = "/tmp/c0",
    timestamps: list[str] | None = None,
) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []
    for idx, (uid, content) in enumerate(turns, start=1):
        ts = timestamps[idx - 1] if timestamps is not None else f"2026-09-01T10:{idx:02d}:00Z"
        lines.append(claude_line(content, session_id=session_id, uuid=uid, ts=ts, cwd=cwd))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def write_codex_turns(
    path: Path,
    session_id: object,
    turns: list[tuple[object, str]],
    *,
    cwd: str = "/tmp/x0",
    timestamps: list[str] | None = None,
) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        json.dumps(
            {
                "type": "session_meta",
                "timestamp": "2026-09-01T10:00:00Z",
                "payload": {"id": session_id, "cwd": cwd, "timestamp": "2026-09-01T10:00:00Z"},
            }
        )
    ]
    for idx, (uid, content) in enumerate(turns, start=1):
        ts = timestamps[idx - 1] if timestamps is not None else f"2026-09-01T10:{idx:02d}:00Z"
        lines.append(
            json.dumps(
                {
                    "type": "response_item",
                    "timestamp": ts,
                    "payload": {
                        "type": "message",
                        "id": uid,
                        "role": "user",
                        "content": [{"type": "input_text", "text": content}],
                    },
                }
            )
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


@contextmanager
def hold_db_lock(
    db_path: Path,
    *,
    mode: str = "EXCLUSIVE",
    locking_mode_exclusive: bool = False,
) -> Iterator[sqlite3.Connection]:
    """Hold a SQLite write/exclusive lock on `db_path` and cleanly roll back on exit."""
    con = sqlite3.connect(str(db_path), isolation_level=None, timeout=1.0)
    try:
        if locking_mode_exclusive:
            con.execute("PRAGMA locking_mode = EXCLUSIVE")
        con.execute(f"BEGIN {mode}")
        yield con
    finally:
        try:
            con.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        if locking_mode_exclusive:
            try:
                con.execute("PRAGMA locking_mode = NORMAL")
                con.execute("SELECT 1").fetchall()
            except sqlite3.Error:
                pass
        con.close()


def make_cli_wrapper(tmp_path: Path, *, python_shebang: bool = False, name: str = "brill-brain") -> Path:
    src_dir = REPO_ROOT / "src"
    cli = tmp_path / name
    if python_shebang:
        cli.write_text(
            f"#!{sys.executable}\n"
            f"import sys\n"
            f"sys.path.insert(0, {str(src_dir)!r})\n"
            f"from brill_brain.cli import main\n"
            f"raise SystemExit(main())\n",
            encoding="utf-8",
        )
    else:
        cli.write_text(
            f"#!/bin/sh\n"
            f"PYTHONPATH={shlex.quote(str(src_dir))} exec {shlex.quote(sys.executable)} -m brill_brain.cli \"$@\"\n",
            encoding="utf-8",
        )
    cli.chmod(0o755)
    return cli


def run_cli(
    args: list[str],
    *,
    cwd: Path | None = None,
    env_extra: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-m", "brill_brain.cli", *args],
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def no_pyyaml(_text: str) -> tuple[bool, None, str]:
    return False, None, ""


class StubDenseHook:
    """Unified deterministic dense stub hook for search/fallback tests."""

    def __init__(self, score: float = 0.91, *, record_docs: bool = False, always_match: bool = True) -> None:
        self.score = score
        self.record_docs = record_docs
        self.always_match = always_match
        self.seen_docs: list[tuple[str, str]] = []

    def has_embedder(self) -> bool:
        return True

    def has_verifier(self) -> bool:
        return False

    def rank_candidates_scored(
        self,
        vault_key: str,
        write_seq: int,
        query: str,
        items: list[tuple[str, str]],
        top_k: int = 8,
        cache_tag: str | None = None,
    ) -> list[tuple[str, float]]:
        del vault_key, write_seq, cache_tag
        if self.record_docs:
            self.seen_docs.extend(items)
            q_terms = {w.lower() for w in query.split() if len(w) >= 3}
            scored: list[tuple[str, float]] = []
            for iid, text in items:
                tl = text.lower()
                hits = sum(1 for t in q_terms if t in tl)
                if hits > 0 or self.always_match:
                    scored.append((iid, float(hits) + self.score))
            scored.sort(key=lambda x: (-x[1], x[0]))
            return scored[:top_k]
        return [(iid, self.score) for iid, _ in items[:top_k]]


def assert_erased_bytes(
    inst: Path,
    canary: str,
    *,
    files: tuple[str, ...] | None = None,
) -> None:
    needle = canary.lower().encode("utf-8")
    explicit = files is not None
    specs = files if files is not None else ("brain.sqlite3", "brain.sqlite3-wal", "sessions.sqlite3", "sessions.sqlite3-wal", "OVERVIEW.md")
    for spec in specs:
        if any(ch in spec for ch in "*?["):
            base_name = spec.rstrip("*")
            if base_name in ("brain.sqlite3", "sessions.sqlite3"):
                assert (inst / base_name).is_file(), f"expected {base_name} to exist in {inst}"
            matches = sorted(p for p in inst.glob(spec) if p.is_file())
            assert matches, f"expected files matching {spec!r} in {inst}"
            for fpath in matches:
                assert needle not in fpath.read_bytes().lower(), f"{canary!r} leaked in {fpath.name}"
        else:
            fpath = inst / spec
            if spec in ("brain.sqlite3", "sessions.sqlite3") and (explicit or spec == "brain.sqlite3"):
                assert fpath.is_file(), f"expected {spec} to exist in {inst}"
            if fpath.is_file():
                assert needle not in fpath.read_bytes().lower(), f"{canary!r} leaked in {spec}"


_IMPORT_SEQ = 0


def import_session(
    inst: Path,
    tmp_path: Path,
    messages: list[dict[str, Any]],
    *,
    session_id: object = "s1",
    harness: str = "import",
    started_at: str | None = "2026-09-01T10:00:00Z",
    title: str | None = None,
    cwd: str | None = None,
    cwds: list[str] | None = None,
    filename: str | None = None,
    **import_kwargs: Any,
) -> dict[str, Any]:
    """Write a single-session JSONL payload and import it into `inst`."""
    global _IMPORT_SEQ
    from brill_brain.sessions.store import import_sessions_jsonl

    _IMPORT_SEQ += 1
    row: dict[str, Any] = {
        "harness": harness,
        "session_id": session_id,
        "messages": messages,
    }
    if started_at is not None:
        row["started_at"] = started_at
    if title is not None:
        row["title"] = title
    if cwd is not None:
        row["cwd"] = cwd
    if cwds is not None:
        row["cwds"] = cwds
    jpath = tmp_path / (filename or f"_imp_{_IMPORT_SEQ}.jsonl")
    write_jsonl(jpath, [row])
    return import_sessions_jsonl(inst, jpath, **import_kwargs)


def restore_sessions_db(dst_inst: Path, src: Path) -> None:
    """Restore a saved sessions.sqlite3 file (or another vault's sessions.sqlite3) into `dst_inst` cleanly."""
    remove_sessions_archive(dst_inst)
    src_file = src / "sessions.sqlite3" if src.is_dir() else src
    shutil.copy2(src_file, dst_inst / "sessions.sqlite3")


def write_native_turns(
    harness: str,
    root: Path,
    session_id: object,
    turns: list[tuple[object, str]],
    *,
    filename: str | None = None,
    cwd: str | None = None,
    timestamps: list[str] | None = None,
) -> Path:
    """Write a Claude or Codex native transcript JSONL under `root` and return its file path."""
    if harness == "claude":
        p = root / "-tmp-c" / (filename or f"{session_id}.jsonl")
        return write_claude_turns(p, session_id, turns, cwd=cwd or "/tmp/c", timestamps=timestamps)
    p = root / (filename or f"{session_id}.jsonl")
    return write_codex_turns(p, session_id, turns, cwd=cwd or "/tmp/x", timestamps=timestamps)


def seed_rev_vault(
    rev_src: Path,
    inst: Path,
    *,
    roots: SessionRoots | None = None,
    remembers: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    forgets: list[tuple[str, dict[str, Any]]] | tuple[tuple[str, dict[str, Any]], ...] = (),
    name: str = "rev",
    scope: str = "personal",
    record_sessions: bool = True,
    extra_code: str = "",
) -> str:
    """Initialise a vault on a historical git revision, optionally sync sessions, remember, and forget."""
    lines = [
        "from pathlib import Path",
        "from brill_brain import ledger, store",
        "from brill_brain.sessions.adapters import SessionRoots",
        "from brill_brain.sessions.store import sync_sessions",
        f"inst = Path({str(inst)!r})",
        f"store.init_instance(inst, name={name!r}, scope={scope!r}, record_sessions={record_sessions!r})",
    ]
    if roots is not None:
        lines.append(
            f"roots = SessionRoots(Path({str(roots.claude_root)!r}), Path({str(roots.codex_root)!r}), "
            f"Path({str(roots.grok_root)!r}), Path({str(roots.hermes_db)!r}), "
            f"antigravity_root=Path({str(roots.antigravity_root)!r}))"
        )
        lines.append("sync_sessions(inst, roots=roots)")
    for rem in remembers:
        kw = ", ".join(f"{k}={v!r}" for k, v in rem.items())
        lines.append(f"ledger.remember(inst, {kw})")
    for target, fkw in forgets:
        kw = ", ".join(f"{k}={v!r}" for k, v in fkw.items())
        lines.append(f"ledger.forget(inst, {target!r}" + (f", {kw}" if kw else "") + ")")
    if extra_code:
        lines.append(extra_code)
    return run_in_rev(rev_src, "\n".join(lines) + "\n")


def hermes_cfg_yaml(
    cli: Path | str,
    inst: Path | str,
    *,
    server_name: str = "brill-brain-my-ledger",
    enabled: bool = True,
    extra_lines: tuple[str, ...] | list[str] = (),
    header: str = "model: default",
) -> str:
    """Build a canonical Hermes `config.yaml` snippet for tests."""
    en_s = "true" if enabled else "false"
    parts = [
        header,
        "mcp_servers:",
        f"  {server_name}:",
        f"    command: {json.dumps(str(cli))}",
        "    args:",
        "      - serve",
        "      - --instance",
        f"      - {json.dumps(str(inst))}",
        f"    enabled: {en_s}",
        *extra_lines,
    ]
    return "\n".join(parts) + "\n"

