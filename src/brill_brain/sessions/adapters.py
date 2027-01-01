"""Read-only transcript adapters for local AI coding and chat harnesses.

Supports Claude Code, Codex, Grok, Hermes and Antigravity (including custom profile roots
such as T3 Code ACP). Extracts only user/assistant dialogue with harness boilerplate stripped.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlparse

from brill_brain.truth import _SECRET_RES as SECRET_PATTERNS, contains_secret as _truth_contains_secret

HARNESSES = ("claude", "codex", "grok", "hermes", "antigravity")
ADAPTER_VERSION = 10  # Bump whenever extraction/title cleaning/cwd/scrubbing changes to refresh cached sessions.
CURRENT_WORKSPACE_VERSION = 2  # Independent workspace provenance version (0/1 = legacy pre-Pass-17 lossy caches).
VERIFIED_ANTIGRAVITY_ADAPTER_VERSION = 10  # Earliest version with strict fail-closed Antigravity workspace URI validation.
UNSAFE_CWD_SENTINEL = "<redacted-cwd>"
DIALOGUE_ROLES = ("user", "assistant")
MAX_LINE_BYTES = 2 * 1024 * 1024
TITLE_CHARS = 120


def contains_secret(text: str) -> bool:
    return _truth_contains_secret(text)


def _extract_explicit_msg_id(mapping: Mapping[str, object], *fields: str) -> str:
    """Return the first non-None, non-bool explicit message ID (preserving numeric 0 as '0')."""
    for fld in fields:
        val = mapping.get(fld)
        if val is None or isinstance(val, bool):
            continue
        s = str(val).strip()
        if s:
            return s
    return ""


def _record_cwd(raw_val, observed: list[str], seen: set[str]) -> None:
    """Record a cleaned cwd (preserving POSIX '/' and Windows drive roots), using UNSAFE_CWD_SENTINEL on non-string or secret values."""
    if raw_val is None:
        return
    if not isinstance(raw_val, str):
        val = UNSAFE_CWD_SENTINEL
    else:
        raw_s = raw_val.strip()
        if not raw_s:
            return
        if raw_s.lower().startswith("file:"):
            if not _is_valid_workspace_uri_or_path(raw_s):
                val = UNSAFE_CWD_SENTINEL
            else:
                decoded = _decode_workspace_uri(raw_s)
                if not decoded:
                    val = UNSAFE_CWD_SENTINEL
                elif decoded.rstrip("/") == "":
                    rc = "/"
                    val = UNSAFE_CWD_SENTINEL if contains_secret(rc) else rc
                elif len(decoded) >= 3 and decoded[0].isalpha() and decoded[1] == ":" and decoded[2] in ("/", "\\"):
                    trimmed_w = decoded.rstrip("/\\")
                    rc = f"{decoded[:2]}/" if len(trimmed_w) == 2 else trimmed_w
                    val = UNSAFE_CWD_SENTINEL if contains_secret(rc) else rc
                else:
                    rc = decoded.rstrip("/")
                    val = UNSAFE_CWD_SENTINEL if contains_secret(rc) else rc
        elif raw_s.rstrip("/") == "":
            rc = "/"
            val = UNSAFE_CWD_SENTINEL if contains_secret(rc) else rc
        elif len(raw_s) >= 3 and raw_s[0].isalpha() and raw_s[1] == ":" and raw_s[2] in ("/", "\\"):
            trimmed_w = raw_s.rstrip("/\\")
            rc = f"{raw_s[:2]}/" if len(trimmed_w) == 2 else trimmed_w
            val = UNSAFE_CWD_SENTINEL if contains_secret(rc) else rc
        else:
            rc = raw_s.rstrip("/")
            val = UNSAFE_CWD_SENTINEL if contains_secret(rc) else rc
    if val not in seen:
        seen.add(val)
        observed.append(val)


def _primary_cwd(observed: list[str]) -> str:
    for c in observed:
        if c != UNSAFE_CWD_SENTINEL:
            return c
    return ""


def safe_title_line(text: str, fallback: str = "", max_chars: int = TITLE_CHARS) -> str:
    """Scrub secrets BEFORE truncating to TITLE_CHARS so partial secret prefixes never survive."""
    raw = str(text or "")
    if raw and contains_secret(raw):
        raw = ""
    chosen = raw or fallback
    if chosen and contains_secret(chosen):
        chosen = ""
    return single_line(chosen, max_chars=max_chars)

HUMAN_HERMES_SOURCES = (
    "acp", "api_server", "cli", "desktop", "discord", "signal", "slack", "teams",
    "telegram", "tui", "webhook", "weixin", "whatsapp",
)
CODEX_BOOTSTRAP_PREFIXES = (
    "# AGENTS.md instructions",
    "<app-context>",
    "<apps_instructions>",
    "<collaboration_mode>",
    "<environment_context>",
    "<permissions instructions>",
    "<plugins_instructions>",
    "<recommended_plugins>",
    "<skills_instructions>",
)
GENERATED_MESSAGE_PREFIXES = (
    "[CONTEXT COMPACTION",
    "[Context compaction",
    "[System note:",
    "[Your active task list was preserved across context compression]",
    "[IMPORTANT: Background process",
    "You've reached the maximum number of tool-calling iterations allowed.",
    "Review the conversation above and update the skill library",
    "Review the conversation above and consider saving to memory",
)
GENERATED_USER_ENVELOPE_PREFIX = "<user_info"
ACTIVE_TASK_LIST_MARKER = "[Your active task list was preserved across context compression]"
HARNESS_USER_PREFIXES = (
    "<task-notification>",
    "<side-sessions-event>",
    "<ci-monitor-event",
    "Warning: The maximum number of unified exec processes",
    "The following is the Codex agent history whose request action you are assessing",
)
_LEADING_REMINDERS = re.compile(r"\A(?:\s*<system-reminder>.*?</system-reminder>)+\s*", re.DOTALL)

# Antigravity + T3 Code ACP wrapper stripping (case-insensitive for <user_request> and <USER_REQUEST>).
_AGY_USER_REQ = re.compile(r"<user_request>\s*(.*?)\s*</user_request>", re.DOTALL | re.IGNORECASE)
_AGY_STRIP_TAGS = re.compile(
    r"<(?:t3_code_instructions|runtime_info|additional_metadata|context_summary|system_message)>.*?"
    r"</(?:t3_code_instructions|runtime_info|additional_metadata|context_summary|system_message)>",
    re.DOTALL | re.IGNORECASE,
)


def single_line(text: str, max_chars: int = TITLE_CHARS) -> str:
    cleaned = " ".join(str(text or "").split())
    if len(cleaned) <= max_chars:
        return cleaned
    return cleaned[: max(1, max_chars - 3)].rstrip() + "..."


@dataclass(frozen=True)
class SessionRoots:
    claude_root: Path
    codex_root: Path
    grok_root: Path
    hermes_db: Path
    antigravity_root: Path | None = None
    antigravity_profiles: tuple[tuple[str, Path], ...] = ()

    @classmethod
    def default(
        cls,
        *,
        env: Mapping[str, str] | None = None,
        antigravity_profiles: Mapping[str, str] | None = None,
        overrides: Mapping[str, str] | None = None,
    ) -> "SessionRoots":
        env = os.environ if env is None else env
        ov = overrides or {}
        home = Path.home()
        hermes_home = Path(env.get("HERMES_HOME") or home / ".hermes")
        return cls(
            claude_root=Path(ov.get("claude_root") or env.get("CLAUDE_PROJECTS_ROOT") or home / ".claude" / "projects").expanduser(),
            codex_root=Path(ov.get("codex_root") or env.get("CODEX_SESSIONS_ROOT") or home / ".codex" / "sessions").expanduser(),
            grok_root=Path(ov.get("grok_root") or env.get("GROK_SESSIONS_ROOT") or home / ".grok" / "sessions").expanduser(),
            hermes_db=Path(ov.get("hermes_db") or env.get("HERMES_SESSION_DB") or hermes_home / "state.db").expanduser(),
            antigravity_root=Path(
                ov.get("antigravity_root") or env.get("ANTIGRAVITY_BRAIN_ROOT") or home / ".gemini" / "antigravity" / "brain"
            ).expanduser(),
            antigravity_profiles=tuple(
                (name, Path(path).expanduser()) for name, path in sorted((antigravity_profiles or {}).items())
            ),
        )


@dataclass(frozen=True)
class SessionDescriptor:
    harness: str
    session_id: str
    source_path: str
    fingerprint: str
    title: str
    cwd: str
    started_at: float
    updated_at: float
    native_session_id: str = ""
    adapter_version: int = ADAPTER_VERSION
    cwds: tuple[str, ...] = ()
    skip_reindex: bool = False
    workspace_version: int = CURRENT_WORKSPACE_VERSION


# Map from (source_path, native_or_full_session_id) OR source_path (for single-session files) -> descriptor.
Known = Mapping[str, SessionDescriptor] | None


@dataclass(frozen=True)
class RawMessage:
    message_key: str
    role: str
    content: str
    timestamp: float
    has_explicit_timestamp: bool = False


_SLASH_TS_RE = re.compile(
    r"^(\d{4})/(\d{2})/(\d{2})(?:\s*\([A-Za-z]{2,9}\))?\s+(\d{1,2}):(\d{2})(?::(\d{2}))?$"
)
_SLASH_DATE_RE = re.compile(r"^(\d{4})/(\d{2})/(\d{2})$")
_MAX_VALID_TS = 4102444800.0  # 2100-01-01T00:00:00Z


def _normalize_epoch_seconds(val: float) -> float:
    if not (val == val) or val <= 0.0:
        return 0.0
    if val > 1e17:
        val = val / 1e9
    elif val > 1e14:
        val = val / 1e6
    elif val > 1e11:
        val = val / 1e3
    if val <= 0.0 or val > _MAX_VALID_TS:
        return 0.0
    return float(val)


def parse_timestamp(value) -> float:
    if isinstance(value, bool):
        return 0.0
    if isinstance(value, (int, float)):
        return _normalize_epoch_seconds(float(value))
    if not isinstance(value, str) or not value.strip():
        return 0.0
    s = value.strip()
    m = _SLASH_TS_RE.match(s)
    if m:
        try:
            dt = datetime(
                int(m.group(1)), int(m.group(2)), int(m.group(3)),
                int(m.group(4)), int(m.group(5)), int(m.group(6) or 0),
                tzinfo=timezone.utc,
            )
            return _normalize_epoch_seconds(dt.timestamp())
        except ValueError:
            return 0.0
    md = _SLASH_DATE_RE.match(s)
    if md:
        try:
            dt = datetime(int(md.group(1)), int(md.group(2)), int(md.group(3)), tzinfo=timezone.utc)
            return _normalize_epoch_seconds(dt.timestamp())
        except ValueError:
            return 0.0
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return _normalize_epoch_seconds(dt.timestamp())
    except ValueError:
        return 0.0


def file_fingerprint(path: Path, extra_path: Path | None = None) -> str:
    parts = []
    for candidate in (path, extra_path):
        if candidate is None:
            continue
        try:
            info = candidate.stat()
        except OSError:
            parts.append("missing")
            continue
        parts.append(f"{info.st_mtime_ns}:{info.st_size}")
    return "|".join(parts)


def read_json_lines(path: Path, needs: tuple[bytes, ...] = ()) -> Iterable[tuple[int, dict]]:
    with path.open("rb") as handle:
        for line_number, line in enumerate(handle, start=1):
            if len(line) > MAX_LINE_BYTES or any(need not in line for need in needs):
                continue
            try:
                row = json.loads(line)
            except (ValueError, UnicodeDecodeError):
                continue
            if isinstance(row, dict):
                yield line_number, row


def text_parts(content, allowed_types: set[str]) -> list[str]:
    if isinstance(content, str):
        return [content]
    if not isinstance(content, list):
        return []
    parts = []
    for item in content:
        if not isinstance(item, dict) or item.get("type") not in allowed_types:
            continue
        text = item.get("text")
        if isinstance(text, str) and text.strip():
            parts.append(text)
    return parts


def clean_message_content(role: str, content) -> str:
    if not isinstance(content, str):
        return ""
    cleaned = content.strip()
    if not cleaned or cleaned.startswith(GENERATED_MESSAGE_PREFIXES):
        return ""
    if role == "user" and cleaned.lower().startswith(GENERATED_USER_ENVELOPE_PREFIX):
        return ""
    if role == "user":
        cleaned = _LEADING_REMINDERS.sub("", cleaned)
        if not cleaned or cleaned.startswith(HARNESS_USER_PREFIXES) or cleaned.startswith("<system-reminder>"):
            return ""
        marker_at = cleaned.find(ACTIVE_TASK_LIST_MARKER)
        if marker_at >= 0 and (marker_at == 0 or cleaned[marker_at - 1] == "\n"):
            cleaned = cleaned[:marker_at].rstrip()
    return cleaned


def _joined(parts: list[str]) -> str:
    return "\n".join(part for part in parts if part.strip()).strip()


def _unchanged(known: Known, cache_key: str, path: Path, fingerprint: str) -> SessionDescriptor | None:
    prior = (known or {}).get(cache_key)
    if (
        prior is None
        or prior.fingerprint != fingerprint
        or prior.adapter_version < ADAPTER_VERSION
        or prior.workspace_version < CURRENT_WORKSPACE_VERSION
    ):
        return None
    if "<t3_code_instructions>" in (prior.title or "").lower():
        return None
    try:
        mtime = path.stat().st_mtime
    except OSError:
        mtime = prior.updated_at
    return replace(prior, updated_at=max(prior.updated_at, mtime))


def extract_antigravity_user_text(raw: str) -> str:
    """Extract the real user message from Antigravity or T3 Code ACP envelopes."""
    match = _AGY_USER_REQ.search(raw)
    text = match.group(1) if match else _AGY_STRIP_TAGS.sub("", raw)
    text = _AGY_STRIP_TAGS.sub("", text)
    return text.strip()


# -- Hermes -------------------------------------------------------------------

def discover_hermes(path: Path, known: Known = None) -> list[SessionDescriptor]:
    if not path.is_file():
        raise FileNotFoundError(path)
    marks = ",".join("?" for _ in HUMAN_HERMES_SOURCES)
    con = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    try:
        columns = {row[1] for row in con.execute("PRAGMA table_info(sessions)")}
        if "created_source" in columns:
            surface = "COALESCE(NULLIF(s.created_source, ''), s.source)"
            where = f"(s.source IN ({marks}) OR (s.source = 'local' AND s.created_source IN ({marks})))"
            params = HUMAN_HERMES_SOURCES + HUMAN_HERMES_SOURCES
        else:
            surface = "s.source"
            where = f"s.source IN ({marks})"
            params = HUMAN_HERMES_SOURCES
        rows = con.execute(
            f"SELECT s.id, {surface}, COALESCE(s.title, ''), COALESCE(s.cwd, ''), s.started_at, "
            "COALESCE(MAX(m.timestamp), s.ended_at, s.started_at), COALESCE(MAX(m.id), 0), COUNT(m.id) "
            "FROM sessions s JOIN messages m ON m.session_id = s.id "
            f"WHERE {where} AND m.role IN (?, ?) GROUP BY s.id",
            (*params, *DIALOGUE_ROLES),
        ).fetchall()
    finally:
        con.close()
    out_descs: list[SessionDescriptor] = []
    for session_id, source, title, cwd, started_at, updated_at, max_message_id, message_count in rows:
        obs: list[str] = []
        _record_cwd(cwd, obs, set())
        out_descs.append(
            SessionDescriptor(
                harness="hermes",
                session_id=str(session_id),
                source_path=str(path),
                fingerprint=f"{max_message_id}:{message_count}",
                title=safe_title_line(title, fallback=f"{source} session"),
                cwd=_primary_cwd(obs),
                started_at=float(started_at or 0),
                updated_at=float(updated_at or 0),
                adapter_version=ADAPTER_VERSION,
                cwds=tuple(obs),
            )
        )
    return out_descs


def load_hermes(descriptor: SessionDescriptor) -> list[RawMessage]:
    con = sqlite3.connect(f"{Path(descriptor.source_path).resolve().as_uri()}?mode=ro", uri=True)
    try:
        rows = con.execute(
            "SELECT id, role, content, timestamp FROM messages WHERE session_id = ? "
            "AND role IN (?, ?) AND content IS NOT NULL ORDER BY timestamp, id",
            (descriptor.native_session_id or descriptor.session_id, *DIALOGUE_ROLES),
        ).fetchall()
    finally:
        con.close()
    out: list[RawMessage] = []
    for mid, role, content, ts in rows:
        cleaned = clean_message_content(role, content)
        if cleaned:
            out.append(RawMessage(str(mid), role, cleaned, float(ts or 0)))
    return out


# -- Claude Code --------------------------------------------------------------

def _claude_dialogue(row: dict) -> bool:
    return row.get("type") in ("user", "assistant") and not (
        row.get("isSidechain") is True or row.get("isCompactSummary") is True or row.get("isMeta") is True
    )


def discover_claude(root: Path, known: Known = None) -> list[SessionDescriptor]:
    if not root.is_dir():
        raise FileNotFoundError(root)
    descriptors: list[SessionDescriptor] = []
    for path in sorted(root.rglob("*.jsonl")):
        if "subagents" in path.parts:
            continue
        fp = file_fingerprint(path)
        same = _unchanged(known, str(path), path, fp)
        if same is not None:
            descriptors.append(same)
            continue
        found = None
        observed_cwds: list[str] = []
        seen_cwds: set[str] = set()
        for _, row in read_json_lines(path):
            _record_cwd(row.get("cwd"), observed_cwds, seen_cwds)
            if found is None and _claude_dialogue(row):
                found = row
        if found is None:
            continue
        title = ""
        msg = found.get("message")
        if found.get("type") == "user" and isinstance(msg, dict) and isinstance(msg.get("content"), str):
            title = safe_title_line(clean_message_content("user", msg["content"]))
        primary_cwd = _primary_cwd(observed_cwds)
        descriptors.append(
            SessionDescriptor(
                harness="claude",
                session_id=str(found.get("sessionId") or path.stem),
                source_path=str(path),
                fingerprint=fp,
                title=title or path.stem,
                cwd=primary_cwd,
                started_at=parse_timestamp(found.get("timestamp")),
                updated_at=path.stat().st_mtime,
                adapter_version=ADAPTER_VERSION,
                cwds=tuple(observed_cwds),
            )
        )
    return descriptors


def load_claude(descriptor: SessionDescriptor) -> list[RawMessage]:
    out: list[RawMessage] = []
    for line_no, row in read_json_lines(Path(descriptor.source_path)):
        if not _claude_dialogue(row):
            continue
        msg = row.get("message")
        if not isinstance(msg, dict):
            continue
        role = msg.get("role") or row.get("type")
        if role not in ("user", "assistant"):
            continue
        cleaned = clean_message_content(role, _joined(text_parts(msg.get("content"), {"text"})))
        if cleaned:
            ts_c = parse_timestamp(row.get("timestamp"))
            out.append(RawMessage(_extract_explicit_msg_id(row, "uuid"), role, cleaned, ts_c, has_explicit_timestamp=(ts_c > 0)))
    return out


# -- Codex --------------------------------------------------------------------

def discover_codex(root: Path, known: Known = None) -> list[SessionDescriptor]:
    if not root.is_dir():
        raise FileNotFoundError(root)
    descriptors: list[SessionDescriptor] = []
    for path in sorted(root.rglob("*.jsonl")):
        fp = file_fingerprint(path)
        same = _unchanged(known, str(path), path, fp)
        if same is not None:
            descriptors.append(same)
            continue
        meta = None
        observed_cwds: list[str] = []
        seen_cwds: set[str] = set()
        for _, row in read_json_lines(path):
            payload = row.get("payload")
            if meta is None and row.get("type") == "session_meta" and isinstance(payload, dict):
                meta = payload
            _record_cwd(row.get("cwd"), observed_cwds, seen_cwds)
            if isinstance(payload, dict):
                _record_cwd(payload.get("cwd"), observed_cwds, seen_cwds)
        if not meta:
            continue
        primary_cwd = _primary_cwd(observed_cwds)
        descriptors.append(
            SessionDescriptor(
                harness="codex",
                session_id=str(meta.get("id") or meta.get("session_id") or path.stem),
                source_path=str(path),
                fingerprint=fp,
                title=safe_title_line(path.stem, fallback="codex session"),
                cwd=primary_cwd,
                started_at=parse_timestamp(meta.get("timestamp")),
                updated_at=path.stat().st_mtime,
                adapter_version=ADAPTER_VERSION,
                cwds=tuple(observed_cwds),
            )
        )
    return descriptors


def load_codex(descriptor: SessionDescriptor) -> list[RawMessage]:
    out: list[RawMessage] = []
    for line_no, row in read_json_lines(Path(descriptor.source_path), (b'"response_item"', b'"message"')):
        payload = row.get("payload")
        if row.get("type") != "response_item" or not isinstance(payload, dict) or payload.get("type") != "message":
            continue
        role = payload.get("role")
        if role not in ("user", "assistant") or (role == "assistant" and payload.get("phase") == "commentary"):
            continue
        parts = text_parts(payload.get("content"), {"input_text"} if role == "user" else {"output_text"})
        if role == "user":
            parts = [p for p in parts if not p.lstrip().startswith(CODEX_BOOTSTRAP_PREFIXES)]
        cleaned = clean_message_content(role, _joined(parts))
        if cleaned:
            ts_x = parse_timestamp(row.get("timestamp"))
            out.append(RawMessage(_extract_explicit_msg_id(payload, "id"), role, cleaned, ts_x, has_explicit_timestamp=(ts_x > 0)))
    return out


# -- Grok ---------------------------------------------------------------------

def discover_grok(root: Path, known: Known = None) -> list[SessionDescriptor]:
    if not root.is_dir():
        raise FileNotFoundError(root)
    descriptors: list[SessionDescriptor] = []
    for path in sorted(root.rglob("chat_history.jsonl")):
        summary_path = path.parent / "summary.json"
        fp = file_fingerprint(path, summary_path)
        same = _unchanged(known, str(path), path, fp)
        if same is not None:
            descriptors.append(same)
            continue
        summary: dict = {}
        try:
            if summary_path.is_file() and summary_path.stat().st_size <= MAX_LINE_BYTES:
                loaded = json.loads(summary_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    summary = loaded
        except (OSError, ValueError):
            pass
        session_id = path.parent.name
        updated = parse_timestamp(summary.get("last_active_at")) or parse_timestamp(summary.get("updated_at"))
        observed_cwds: list[str] = []
        seen_cwds: set[str] = set()
        info = summary.get("info") if isinstance(summary.get("info"), dict) else {}
        for raw_c in (info.get("cwd"), summary.get("git_root_dir"), summary.get("cwd")):
            _record_cwd(raw_c, observed_cwds, seen_cwds)
        for _, row in read_json_lines(path, needs=(b'"cwd"',)):
            _record_cwd(row.get("cwd"), observed_cwds, seen_cwds)
        primary_cwd = _primary_cwd(observed_cwds)
        descriptors.append(
            SessionDescriptor(
                harness="grok",
                session_id=session_id,
                source_path=str(path),
                fingerprint=fp,
                title=safe_title_line(str(summary.get("generated_title") or ""), fallback=session_id),
                cwd=primary_cwd,
                started_at=parse_timestamp(summary.get("created_at")),
                updated_at=updated or path.stat().st_mtime,
                adapter_version=ADAPTER_VERSION,
                cwds=tuple(observed_cwds),
            )
        )
    return descriptors


def load_grok(descriptor: SessionDescriptor) -> list[RawMessage]:
    out: list[RawMessage] = []
    for line_no, row in read_json_lines(Path(descriptor.source_path)):
        role = row.get("type")
        if role not in ("user", "assistant") or (role == "user" and row.get("synthetic_reason")):
            continue
        cleaned = clean_message_content(role, _joined(text_parts(row.get("content"), {"text"})))
        if cleaned:
            out.append(
                RawMessage(
                    _extract_explicit_msg_id(row, "id", "uuid"),
                    role,
                    cleaned,
                    descriptor.started_at + line_no / 1000.0,
                )
            )
    return out


# -- Antigravity (+ T3 Code ACP profiles) -------------------------------------

def _decode_workspace_uri(raw: str) -> str:
    s = str(raw or "").strip()
    if not s:
        return ""
    if s.lower().startswith("file:"):
        try:
            parsed = urlparse(s)
        except ValueError:
            return ""
        decoded = unquote(parsed.path or "").strip()
        if len(decoded) >= 4 and decoded[0] == "/" and decoded[1].isalpha() and decoded[2] == ":" and decoded[3] in ("/", "\\"):
            decoded = decoded[1:]
        return decoded
    return s


def _is_valid_workspace_uri_or_path(raw: str) -> bool:
    """Return True only for explicit local file: URIs (no foreign netloc) or explicit absolute/current-user paths."""
    s = str(raw or "").strip()
    if not s or s.startswith("{") or s.startswith("[") or "\x00" in s:
        return False
    if s.lower().startswith("file:"):
        try:
            parsed = urlparse(s)
        except ValueError:
            return False
        netloc = str(parsed.netloc or "").strip().lower()
        if netloc not in ("", "localhost"):
            return False
        decoded_path = unquote(parsed.path or "").strip()
        if not decoded_path or "\x00" in decoded_path:
            return False
        return bool(
            decoded_path.startswith("/")
            or (
                len(decoded_path) >= 3
                and decoded_path[0].isalpha()
                and decoded_path[1] == ":"
                and decoded_path[2] in ("/", "\\")
                and not decoded_path[2:].startswith("//")
            )
        )
    if "://" in s:
        return False
    if s.startswith("/"):
        return True
    if s == "~" or s.startswith("~/"):
        return True
    if len(s) >= 3 and s[0].isalpha() and s[1] == ":" and s[2] in ("/", "\\") and not s[2:].startswith("//"):
        return True
    return False


def _parse_workspace_uris(raw_val: object) -> tuple[str, ...]:
    """Parse Antigravity conversation_summaries.workspace_uris cleanly and fail-closed on malformed/secret data."""
    if raw_val is None:
        return ()
    if not isinstance(raw_val, str):
        return (UNSAFE_CWD_SENTINEL,)
    s = raw_val.strip()
    if not s or s == "[]":
        return ()
    observed: list[str] = []
    seen: set[str] = set()
    if s.startswith("["):
        try:
            loaded = json.loads(s)
        except ValueError:
            return (UNSAFE_CWD_SENTINEL,)
        if not isinstance(loaded, list):
            return (UNSAFE_CWD_SENTINEL,)
        for item in loaded:
            if not isinstance(item, str) or not _is_valid_workspace_uri_or_path(item):
                # Fail closed on non-string, relative, or stringified-JSON workspace entries so excluded URIs can never slip past!
                return (UNSAFE_CWD_SENTINEL,)
            decoded = _decode_workspace_uri(item)
            _record_cwd(decoded, observed, seen)
    elif _is_valid_workspace_uri_or_path(s):
        _record_cwd(_decode_workspace_uri(s), observed, seen)
    else:
        return (UNSAFE_CWD_SENTINEL,)
    return tuple(observed)


def _load_antigravity_summaries(brain_root: Path) -> dict[str, tuple[str, tuple[str, ...]]] | None:
    """Load conversation_id -> (title, cwds) from sibling conversation_summaries.db in read-only mode.

    Returns None when conversation_summaries.db is missing or unreadable so callers can preserve
    already-verified archived sessions instead of purging them on transient DB unavailability.
    """
    db_path = brain_root.parent / "conversation_summaries.db"
    if not db_path.is_file():
        return None
    con: sqlite3.Connection | None = None
    try:
        con = sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True, timeout=2.0)
        con.execute("PRAGMA query_only = ON")
        con.execute("PRAGMA busy_timeout = 2000")
        rows = con.execute("SELECT conversation_id, title, workspace_uris FROM conversation_summaries").fetchall()
    except (OSError, sqlite3.Error):
        return None
    finally:
        if con is not None:
            try:
                con.close()
            except sqlite3.Error:
                pass
    out: dict[str, tuple[str, tuple[str, ...]]] = {}
    for cid, title, ws_raw in rows:
        if not isinstance(cid, str) or not cid:
            continue
        out[cid] = (str(title or ""), _parse_workspace_uris(ws_raw))
    return out


def discover_antigravity(root: Path, known: Known = None) -> list[SessionDescriptor]:
    if not root.is_dir():
        raise FileNotFoundError(root)
    summaries = _load_antigravity_summaries(root)
    descriptors: list[SessionDescriptor] = []
    for folder in sorted(root.iterdir()):
        if not folder.is_dir():
            continue
        logs_dir = folder / ".system_generated" / "logs"
        path = logs_dir / "transcript_full.jsonl"
        if not path.is_file():
            path = logs_dir / "transcript.jsonl"
        if not path.is_file():
            continue
        session_id = folder.name
        if summaries is None:
            prev = known.get(str(path)) if known else None
            # Only preserve cached Antigravity sessions offline when indexed with strict fail-closed workspace provenance.
            if (
                prev is not None
                and prev.workspace_version >= CURRENT_WORKSPACE_VERSION
                and prev.adapter_version >= VERIFIED_ANTIGRAVITY_ADAPTER_VERSION
            ):
                descriptors.append(
                    SessionDescriptor(
                        harness=prev.harness,
                        session_id=prev.session_id,
                        source_path=prev.source_path,
                        fingerprint=prev.fingerprint,
                        title=prev.title,
                        cwd=prev.cwd,
                        started_at=prev.started_at,
                        updated_at=prev.updated_at,
                        native_session_id=prev.native_session_id,
                        adapter_version=prev.adapter_version,
                        cwds=prev.cwds,
                        skip_reindex=True,
                        workspace_version=prev.workspace_version,
                    )
                )
                continue
            summary_title, observed_cwds = "", ()
        else:
            summary_title, observed_cwds = summaries.get(session_id, ("", ()))
        ws_tag = hashlib.sha256(json.dumps(list(observed_cwds)).encode("utf-8")).hexdigest()[:12]
        fp = f"{file_fingerprint(path)}:{ws_tag}"
        same = _unchanged(known, str(path), path, fp)
        if same is not None:
            descriptors.append(same)
            continue
        title = ""
        started_at = 0.0
        updated_at = 0.0
        for _, row in read_json_lines(path, needs=(b'"type"',)):
            ts = parse_timestamp(row.get("created_at"))
            if ts and not started_at:
                started_at = ts
            if ts and ts > updated_at:
                updated_at = ts
            if not title and row.get("type") == "USER_INPUT" and isinstance(row.get("content"), str):
                cleaned = clean_message_content("user", extract_antigravity_user_text(row["content"]))
                if cleaned:
                    title = safe_title_line(cleaned)
        if not title and summary_title:
            title = safe_title_line(summary_title, fallback=session_id)
        if not updated_at:
            try:
                updated_at = path.stat().st_mtime
            except OSError:
                updated_at = 0.0
        primary_cwd = _primary_cwd(list(observed_cwds))
        descriptors.append(
            SessionDescriptor(
                harness="antigravity",
                session_id=session_id,
                source_path=str(path),
                fingerprint=fp,
                title=title or session_id,
                cwd=primary_cwd,
                started_at=started_at or updated_at,
                updated_at=updated_at,
                adapter_version=ADAPTER_VERSION,
                cwds=observed_cwds,
            )
        )
    return descriptors


def load_antigravity(descriptor: SessionDescriptor) -> list[RawMessage]:
    out: list[RawMessage] = []
    for line_no, row in read_json_lines(Path(descriptor.source_path), needs=(b'"type"',)):
        step_type = row.get("type")
        raw = row.get("content")
        if not isinstance(raw, str) or not raw.strip():
            continue
        if step_type == "USER_INPUT":
            role = "user"
            cleaned = clean_message_content("user", extract_antigravity_user_text(raw))
        elif step_type == "PLANNER_RESPONSE":
            role = "assistant"
            cleaned = clean_message_content("assistant", raw)
        else:
            continue
        if not cleaned:
            continue
        key = str(row.get("step_index")) if row.get("step_index") is not None else ""
        raw_ts_ag = parse_timestamp(row.get("created_at"))
        ts = raw_ts_ag or (descriptor.started_at + line_no / 1000.0)
        out.append(RawMessage(key, role, cleaned, ts, has_explicit_timestamp=(raw_ts_ag > 0)))
    return out


_DISCOVER = {
    "claude": discover_claude,
    "codex": discover_codex,
    "grok": discover_grok,
    "hermes": discover_hermes,
    "antigravity": discover_antigravity,
}
_LOAD = {
    "claude": load_claude,
    "codex": load_codex,
    "grok": load_grok,
    "hermes": load_hermes,
    "antigravity": load_antigravity,
}


def discover_sources(roots: SessionRoots, known: Known = None) -> tuple[list[SessionDescriptor], list[dict]]:
    """Discover sessions across all configured roots with idempotent profile prefixing."""
    descriptors: list[SessionDescriptor] = []
    errors: list[dict] = []
    sources: list[tuple[str, Path, str]] = [
        ("claude", roots.claude_root, ""),
        ("codex", roots.codex_root, ""),
        ("grok", roots.grok_root, ""),
        ("hermes", roots.hermes_db, ""),
    ]
    if roots.antigravity_root is not None:
        sources.append(("antigravity", roots.antigravity_root, ""))
    sources.extend(("antigravity", path, profile) for profile, path in roots.antigravity_profiles)

    for harness, root, profile in sources:
        try:
            rows = _DISCOVER[harness](Path(root), known)
        except (OSError, sqlite3.Error) as exc:
            errors.append({"harness": harness, "profile": profile or "default", "path": str(root), "error": type(exc).__name__})
            continue
        if profile:
            prefix = f"{profile}:"
            rows = [
                row if row.session_id.startswith(prefix)
                else replace(row, session_id=f"{prefix}{row.session_id}", native_session_id=row.session_id)
                for row in rows
            ]
        descriptors.extend(rows)
    return descriptors, errors


def load_messages(descriptor: SessionDescriptor) -> list[RawMessage]:
    return _LOAD[descriptor.harness](descriptor)


def _find_renamed_legacy_jsonl(harness: str, source_path: Path, session_id: str) -> Path | None:
    """Locate a renamed Claude/Codex transcript matching `session_id` in nearby harness directories."""
    if not session_id or harness not in ("claude", "codex"):
        return None
    candidates: list[Path] = []
    seen: set[Path] = set()
    search_dirs: list[tuple[Path, bool]] = []
    parent = source_path.parent
    skip_broad = {Path("/"), Path("/tmp"), Path("/private/tmp"), Path.home()}
    if parent.is_dir() and parent not in skip_broad:
        search_dirs.append((parent, harness == "codex"))
    grandparent = parent.parent
    if grandparent != parent and grandparent.is_dir() and grandparent not in skip_broad:
        search_dirs.append((grandparent, True))

    for root_dir, recursive in search_dirs:
        it = root_dir.rglob("*.jsonl") if recursive else root_dir.glob("*.jsonl")
        try:
            for fp in it:
                if fp in seen or not fp.is_file():
                    continue
                seen.add(fp)
                candidates.append(fp)
                if len(candidates) >= 200:
                    break
        except OSError:
            continue
        if len(candidates) >= 200:
            break

    for fp in candidates:
        try:
            if harness == "claude":
                if "subagents" in fp.parts:
                    continue
                found_sid: str | None = None
                for _ln, row in read_json_lines(fp):
                    if _claude_dialogue(row):
                        found_sid = str(row.get("sessionId") or fp.stem)
                        break
                if found_sid == session_id:
                    return fp
            else:
                meta: dict | None = None
                for _ln, row in read_json_lines(fp, (b'"session_meta"',)):
                    if row.get("type") == "session_meta" and isinstance(row.get("payload"), dict):
                        meta = row["payload"]
                        break
                if meta is not None and str(meta.get("id") or meta.get("session_id") or fp.stem) == session_id:
                    return fp
        except OSError:
            continue
    return None


def load_legacy_source_rows(
    harness: str,
    source_path: str,
    session_id: str = "",
) -> list[tuple[int, str, str, str, str, float]] | None:
    """Load `(line_no, v036_explicit_id, v1_explicit_id, role, content, explicit_ts)` from a pre-v7 transcript (following renames)."""
    if harness not in ("claude", "codex", "antigravity", "grok"):
        return None
    sp = str(source_path or "").strip()
    if not sp or sp.startswith("import:"):
        return None
    src_p = Path(sp)
    if not src_p.is_file():
        found = _find_renamed_legacy_jsonl(harness, src_p, str(session_id or "").strip())
        if found is None:
            return None
        src_p = found
    rows: list[tuple[int, str, str, str, str, float]] = []
    try:
        if harness == "claude":
            for line_no, row in read_json_lines(src_p):
                if not _claude_dialogue(row):
                    continue
                msg = row.get("message")
                if not isinstance(msg, dict):
                    continue
                role = msg.get("role") or row.get("type")
                if role not in ("user", "assistant"):
                    continue
                cleaned = clean_message_content(role, _joined(text_parts(msg.get("content"), {"text"})))
                if not cleaned or contains_secret(cleaned):
                    continue
                raw_u = row.get("uuid")
                v036_exp = str(raw_u).strip() if raw_u else ""
                v1_exp = _extract_explicit_msg_id(row, "uuid")
                exp_ts = parse_timestamp(row.get("timestamp"))
                rows.append((line_no, v036_exp, v1_exp, role, cleaned, exp_ts))
        elif harness == "codex":
            for line_no, row in read_json_lines(src_p, (b'"response_item"', b'"message"')):
                payload = row.get("payload")
                if row.get("type") != "response_item" or not isinstance(payload, dict) or payload.get("type") != "message":
                    continue
                role = payload.get("role")
                if role not in ("user", "assistant") or (role == "assistant" and payload.get("phase") == "commentary"):
                    continue
                parts = text_parts(payload.get("content"), {"input_text"} if role == "user" else {"output_text"})
                if role == "user":
                    parts = [pt for pt in parts if not pt.lstrip().startswith(CODEX_BOOTSTRAP_PREFIXES)]
                cleaned = clean_message_content(role, _joined(parts))
                if not cleaned or contains_secret(cleaned):
                    continue
                raw_id = payload.get("id")
                v036_exp = str(raw_id).strip() if raw_id else ""
                v1_exp = _extract_explicit_msg_id(payload, "id")
                exp_ts = parse_timestamp(row.get("timestamp"))
                rows.append((line_no, v036_exp, v1_exp, role, cleaned, exp_ts))
        elif harness == "antigravity":
            for line_no, row in read_json_lines(src_p, needs=(b'"type"',)):
                step_type = row.get("type")
                raw = row.get("content")
                if not isinstance(raw, str) or not raw.strip():
                    continue
                if step_type == "USER_INPUT":
                    role = "user"
                    cleaned = clean_message_content("user", extract_antigravity_user_text(raw))
                elif step_type == "PLANNER_RESPONSE":
                    role = "assistant"
                    cleaned = clean_message_content("assistant", raw)
                else:
                    continue
                if not cleaned or contains_secret(cleaned):
                    continue
                si = row.get("step_index")
                exp = str(si) if si is not None else ""
                exp_ts = parse_timestamp(row.get("created_at"))
                rows.append((line_no, exp, exp, role, cleaned, exp_ts))
        elif harness == "grok":
            for line_no, row in read_json_lines(src_p):
                role = row.get("type")
                if role not in ("user", "assistant") or (role == "user" and row.get("synthetic_reason")):
                    continue
                cleaned = clean_message_content(role, _joined(text_parts(row.get("content"), {"text"})))
                if not cleaned or contains_secret(cleaned):
                    continue
                v1_exp = _extract_explicit_msg_id(row, "id", "uuid")
                rows.append((line_no, "", v1_exp, role, cleaned, 0.0))
    except Exception:
        return None
    return rows
