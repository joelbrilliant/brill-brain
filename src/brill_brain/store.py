"""SQLite storage lifecycle, safe connections, initialization, and backups."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import tarfile
import tempfile
from datetime import datetime, timezone
from importlib.resources import files
from pathlib import Path

from brill_brain import SCHEMA_VERSION, __version__
from brill_brain.config import (
    BrainConfig,
    load_config,
    local_timezone,
    render_brain_toml,
    render_router_md,
    sanitize_name,
)

DB_FILENAME = "brain.sqlite3"
SESSIONS_FILENAME = "sessions.sqlite3"


class StoreError(Exception):
    """Raised on database initialization, migration, or integrity errors."""


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def db_path(instance_dir: str | Path) -> Path:
    return Path(instance_dir).expanduser().resolve() / DB_FILENAME


def _chmod_private(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def connect_rw(instance_dir: str | Path) -> sqlite3.Connection:
    path = db_path(instance_dir)
    if not path.is_file():
        raise StoreError(f"brain database not found at {path}; run `brill-brain init` first")
    con = sqlite3.connect(str(path), timeout=5.0)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA busy_timeout = 5000")
    con.execute("PRAGMA journal_mode = WAL")
    return con


def connect_ro(instance_dir: str | Path) -> sqlite3.Connection:
    path = db_path(instance_dir)
    if not path.is_file():
        raise StoreError(f"brain database not found at {path}; run `brill-brain init` first")
    uri = f"{path.resolve().as_uri()}?mode=ro"
    con = sqlite3.connect(uri, uri=True, timeout=5.0)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA busy_timeout = 5000")
    con.execute("PRAGMA query_only = ON")
    return con


def _load_schema_sql() -> str:
    return files("brill_brain").joinpath("schema.sql").read_text(encoding="utf-8")


def set_sessions_record(instance_dir: str | Path, enabled: bool) -> None:
    """Persist [sessions] record = true/false cleanly inside an existing brain.toml."""
    toml_path = Path(instance_dir).expanduser().resolve() / "brain.toml"
    text = toml_path.read_text(encoding="utf-8")
    target_val = "true" if enabled else "false"
    # Replace record = true|false inside the [sessions] section
    lines = text.splitlines()
    in_sessions = False
    replaced = False
    out: list[str] = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_sessions = stripped == "[sessions]"
        elif in_sessions and re.match(r"^record\s*=\s*(?:true|false)\b", stripped):
            out.append(f"record = {target_val}")
            replaced = True
            continue
        out.append(line)
    if not replaced:
        if any(l.strip() == "[sessions]" for l in out):
            idx = next(i for i, l in enumerate(out) if l.strip() == "[sessions]")
            out.insert(idx + 1, f"record = {target_val}")
        else:
            out.extend(["", "[sessions]", f"record = {target_val}"])
    tmp = toml_path.with_name(f".{toml_path.name}.{os.getpid()}.tmp")
    tmp.write_text("\n".join(out) + "\n", encoding="utf-8")
    os.replace(tmp, toml_path)
    _chmod_private(toml_path)


def init_instance(
    instance_dir: str | Path,
    *,
    name: str | None = None,
    principal: str = "",
    timezone_name: str | None = None,
    record_sessions: bool | None = None,
    antigravity_profiles: dict[str, str] | None = None,
    exist_ok: bool = False,
) -> dict:
    """Create (or update opt-in flags on) a brill-brain instance with schema, starter projects, brain.toml, and ROUTER.md."""
    root = Path(instance_dir).expanduser().resolve()
    brain_name = sanitize_name(name or root.name or "personal")
    tz = (timezone_name or local_timezone()).strip() or "UTC"

    root.mkdir(parents=True, exist_ok=True)
    db = root / DB_FILENAME
    toml_path = root / "brain.toml"
    router_path = root / "ROUTER.md"

    already = db.is_file() and toml_path.is_file()
    if already and not exist_ok:
        raise StoreError(f"brain already exists at {root}")

    if not toml_path.is_file():
        toml_path.write_text(
            render_brain_toml(
                name=brain_name,
                principal=principal.strip(),
                timezone=tz,
                record_sessions=bool(record_sessions) if record_sessions is not None else False,
                antigravity_profiles=antigravity_profiles,
            ),
            encoding="utf-8",
        )
        _chmod_private(toml_path)
    elif record_sessions is True:
        # Persist explicit opt-in when re-running setup --import-sessions on an existing brain.
        cfg_before = load_config(root)
        if not cfg_before.sessions.record:
            set_sessions_record(root, True)

    cfg = load_config(root)
    if not router_path.is_file():
        router_path.write_text(render_router_md(cfg.name, root), encoding="utf-8")

    con = sqlite3.connect(str(db), timeout=5.0)
    try:
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA foreign_keys = ON")
        con.execute("PRAGMA journal_mode = WAL")
        con.executescript(_load_schema_sql())
        now = utc_now()
        for pid, title, desc in (
            ("general", "General", "Default project for everyday notes, actions and facts."),
            ("personal", "Personal", "Personal preferences, workflows and working style."),
        ):
            con.execute(
                """
                INSERT OR IGNORE INTO projects (id, title, parent_id, status, description, created_at, updated_at)
                VALUES (?, ?, NULL, 'active', ?, ?, ?)
                """,
                (pid, title, desc, now, now),
            )
            con.execute(
                "DELETE FROM search_fts WHERE entity = 'project' AND ref_id = ?",
                (pid,),
            )
            con.execute(
                """
                INSERT INTO search_fts (entity, ref_id, project_id, kind, title, body)
                VALUES ('project', ?, ?, 'project', ?, ?)
                """,
                (pid, pid, title, desc),
            )
        con.commit()
    finally:
        con.close()
    _chmod_private(db)

    return {
        "status": "existing" if already else "created",
        "name": cfg.name,
        "instance": str(root),
        "principal": cfg.principal,
        "timezone": cfg.timezone,
        "schema_version": SCHEMA_VERSION,
        "version": __version__,
        "record_sessions": cfg.sessions.record,
    }


def verify_integrity(instance_dir: str | Path) -> dict:
    """Verify SQLite integrity, schema version, config readability, and write log chain."""
    root = Path(instance_dir).expanduser().resolve()
    cfg: BrainConfig = load_config(root)
    con = connect_ro(root)
    try:
        check = con.execute("PRAGMA integrity_check").fetchone()[0]
        schema_ver = int(con.execute("PRAGMA user_version").fetchone()[0])
        counts = {
            "projects": int(con.execute("SELECT count(*) FROM projects").fetchone()[0]),
            "facts": int(con.execute("SELECT count(*) FROM facts WHERE status = 'current'").fetchone()[0]),
            "records": int(con.execute("SELECT count(*) FROM records WHERE status != 'forgotten'").fetchone()[0]),
            "sources": int(con.execute("SELECT count(*) FROM sources WHERE redacted_at IS NULL").fetchone()[0]),
            "write_log": int(con.execute("SELECT count(*) FROM write_log").fetchone()[0]),
        }
        fts_ok = True
        try:
            con.execute("SELECT count(*) FROM search_fts").fetchone()
        except sqlite3.Error:
            fts_ok = False
    finally:
        con.close()
    return {
        "ok": check == "ok" and schema_ver == SCHEMA_VERSION and fts_ok,
        "integrity_check": check,
        "schema_version": schema_ver,
        "fts_ok": fts_ok,
        "name": cfg.name,
        "counts": counts,
    }


def backup_instance(instance_dir: str | Path, out_dir: str | Path, *, label: str = "backup") -> dict:
    """Create a consistent SQLite backup archive containing brain.sqlite3 (incl. session tombstones), brain.toml, ROUTER.md, and manifest.json."""
    root = Path(instance_dir).expanduser().resolve()
    cfg = load_config(root)
    out = Path(out_dir).expanduser().resolve()
    out.mkdir(parents=True, exist_ok=True)
    clean_label = sanitize_name(label)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    with tempfile.TemporaryDirectory(prefix="brill-brain-backup-") as td:
        stage = Path(td)
        snap_db = stage / DB_FILENAME
        src = connect_ro(root)
        dst = sqlite3.connect(str(snap_db))
        try:
            src.backup(dst)
            seq_row = src.execute("SELECT coalesce(max(seq), 0) FROM write_log").fetchone()
            last_seq = int(seq_row[0]) if seq_row else 0
        finally:
            dst.close()
            src.close()

        manifest = {
            "format": "brill-brain.backup.v1",
            "version": __version__,
            "schema_version": SCHEMA_VERSION,
            "name": cfg.name,
            "created_at": utc_now(),
            "last_write_seq": last_seq,
        }
        manifest_path = stage / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

        bundle_path = out / f"{cfg.name}-{stamp}-seq{last_seq}-{clean_label}.tar.gz"
        with tarfile.open(bundle_path, "w:gz") as tar:
            tar.add(snap_db, arcname=DB_FILENAME)
            tar.add(root / "brain.toml", arcname="brain.toml")
            if (root / "ROUTER.md").is_file():
                tar.add(root / "ROUTER.md", arcname="ROUTER.md")
            tar.add(manifest_path, arcname="manifest.json")
        _chmod_private(bundle_path)

    digest = hashlib.sha256(bundle_path.read_bytes()).hexdigest()
    return {
        "status": "backed_up",
        "bundle": str(bundle_path),
        "bytes": bundle_path.stat().st_size,
        "sha256": digest,
        "last_write_seq": last_seq,
    }
