"""Opt-in zero-LLM explicit-cue capture with verifiable inbox receipts.

Never calls an LLM, never promotes to settled recall automatically, never captures
secrets, questions, hypotheticals, code blocks, tombstoned content, or echoed memory.
Every capture writes strictly into tentative `inbox` with the exact matched quote,
verified `#key:` session turn link, deterministic idempotency, and a concise receipt.
"""
from __future__ import annotations

import hashlib
import re
import shlex
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Literal

from brill_brain import ledger, store, truth
from brill_brain.config import load_config
from brill_brain.ledger import LedgerError
from brill_brain.truth import Space

CaptureKind = Literal["note", "preference", "decision"]

_MAX_CAPTURE_INPUT_CHARS = 4000
_MIN_CLAIM_CHARS = 10
_MAX_CLAIM_CHARS = 600
_MAX_TITLE_CHARS = 72

_FENCED_CODE_RE = re.compile(r"(?:```.*?```|~~~.*?~~~)", re.DOTALL)
_INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
_SENTENCE_SPLIT_RE = re.compile(r"(?:\n+|(?<=[.!?])\s+)")

_ECHO_MARKERS: tuple[str, ...] = (
    "<brill_brain_memory",
    "</brill_brain_memory>",
    "<memory_context",
    "</memory_context>",
    "[brill-brain]",
    "saved to inbox (",
    "source_tier=",
    "brill-brain forget ",
    "brill-brain overview",
    "verified_zero_bytes",
)

_QUESTION_PREFIX_RE = re.compile(
    r"^(?:do\s+you|did\s+(?:i|we|you)|can\s+you|could\s+you|would\s+you|will\s+you|"
    r"what|which|who|where|when|why|how|is\s+there|are\s+we|have\s+(?:i|we))\b",
    re.IGNORECASE,
)

_HYPOTHETICAL_RE = re.compile(
    r"\b(?:for\s+example|for\s+instance|example\s*:|e\.g\.|suppose(?:\s+that)?|"
    r"pretend(?:\s+that)?|imagine(?:\s+that)?|hypothetically|if\s+someone\s+says)\b",
    re.IGNORECASE,
)

_CUE_PATTERNS: tuple[tuple[str, CaptureKind, re.Pattern[str]], ...] = (
    (
        "explicit_remember",
        "note",
        re.compile(
            r"^(?:please\s+)?(?:remember\s+that|remember\s*:|note\s+that|save\s+that|"
            r"save\s+this\s*:|don['’]t\s+forget(?:\s+that)?|keep\s+in\s+mind(?:\s+that)?)\s+(.+)$",
            re.IGNORECASE,
        ),
    ),
    (
        "explicit_preference",
        "preference",
        re.compile(
            r"^(?:from\s+now\s+on\s*,?\s+|going\s+forward\s*,?\s+|my\s+preference\s+is(?:\s+that)?\s+|"
            r"always\s+remember\s+to\s+)(.+)$",
            re.IGNORECASE,
        ),
    ),
    (
        "explicit_preference",
        "preference",
        re.compile(
            r"^(i\s+prefer\s+(?:to\s+|that\s+)?.+)$",
            re.IGNORECASE,
        ),
    ),
    (
        "explicit_decision",
        "decision",
        re.compile(
            r"^(?:we\s+decided(?:\s+to|\s+that)?\s+|decision\s*:\s*|let['’]s\s+lock\s+in(?:\s+that)?\s+)(.+)$",
            re.IGNORECASE,
        ),
    ),
    (
        "explicit_correction",
        "note",
        re.compile(
            r"^(?:correction\s*:\s*)(.+)$",
            re.IGNORECASE,
        ),
    ),
    (
        "explicit_correction",
        "note",
        re.compile(
            r"^actually\s*,\s*((?:my|our|the|we|i)\s+.+)$",
            re.IGNORECASE,
        ),
    ),
)

_STOPWORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "has", "have",
    "i", "in", "is", "it", "my", "no", "not", "of", "ok", "okay", "on", "or", "our",
    "so", "that", "the", "this", "to", "we", "yes", "you", "your",
})


@dataclass(frozen=True)
class CaptureCandidate:
    cue: str
    kind: CaptureKind
    claim: str
    title: str
    quote: str


def _norm_tokens(text: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", str(text or "").casefold())


def _is_memory_echo(seg_text: str, claim: str, recalled_texts: Iterable[str]) -> bool:
    low = seg_text.casefold()
    if any(m in low for m in _ECHO_MARKERS):
        return True
    claim_toks = _norm_tokens(claim)
    seg_toks = _norm_tokens(seg_text)
    if not claim_toks:
        return True
    claim_norm = " ".join(claim_toks)
    seg_norm = " ".join(seg_toks)
    claim_set = set(claim_toks)
    for rec in recalled_texts:
        r_toks = _norm_tokens(str(rec or ""))
        if not r_toks:
            continue
        r_norm = " ".join(r_toks)
        if claim_norm in r_norm or (len(r_toks) >= 2 and (r_norm in claim_norm or r_norm in seg_norm)):
            return True
        r_set = set(r_toks)
        inter = len(claim_set & r_set)
        union = len(claim_set | r_set)
        if union > 0 and (inter / union) >= 0.80:
            return True
    return False


def _make_title(claim: str) -> str:
    clean = " ".join(claim.split()).strip().rstrip(".")
    if not clean:
        return "Captured note"
    if len(clean) <= _MAX_TITLE_CHARS:
        return clean[0].upper() + clean[1:]
    cut = clean[: _MAX_TITLE_CHARS - 3].rsplit(" ", 1)[0].strip()
    base = cut if len(cut) >= 24 else clean[: _MAX_TITLE_CHARS - 3].strip()
    return base[0].upper() + base[1:] + "..."


def _turn_backs_capture(turn_content: str, quote: str, claim: str) -> bool:
    """Require an exact contiguous whole-token quote or claim match inside the linked session turn."""
    turn_norm = " ".join(_norm_tokens(turn_content))
    if not turn_norm:
        return False
    padded_turn = f" {turn_norm} "
    quote_norm = " ".join(_norm_tokens(quote))
    claim_norm = " ".join(_norm_tokens(claim))
    return bool(
        (quote_norm and f" {quote_norm} " in padded_turn)
        or (claim_norm and f" {claim_norm} " in padded_turn)
    )


def _hits_tombstones(instance_dir: Path, space: str, texts: tuple[str, ...]) -> bool:
    """Return True if any candidate claim/quote matches active content_tombstones or erased_phrase_tombstones."""
    from brill_brain.sessions.store import _text_hits_erased_phrase

    con = store.connect_ro(instance_dir)
    try:
        for txt in texts:
            if not txt:
                continue
            cands = store.tombstone_content_hashes_for_lookup(con, txt)
            if cands:
                ph = ",".join("?" for _ in cands)
                if con.execute(
                    f"SELECT 1 FROM content_tombstones WHERE space = ? AND content_sha256 IN ({ph}) LIMIT 1",
                    (space, *cands),
                ).fetchone() is not None:
                    return True
        hmac_key = store.read_vault_hmac_key(con)
        if hmac_key is not None:
            try:
                rows = con.execute(
                    "SELECT token_count, phrase_hmac FROM erased_phrase_tombstones WHERE space = ?",
                    (space,),
                ).fetchall()
            except sqlite3.OperationalError:
                rows = []
            if rows:
                hmac_map: dict[int, set[str]] = {}
                for tc, hm in rows:
                    if int(tc or 0) != 0 and hm:
                        hmac_map.setdefault(int(tc), set()).add(str(hm))
                if hmac_map:
                    for txt in texts:
                        if txt and _text_hits_erased_phrase(txt, hmac_key, hmac_map):
                            return True
        return False
    finally:
        con.close()


def _check_existing_change_id(
    instance_dir: Path,
    change_id: str,
    expected_space: str,
    expected_claim: str,
) -> str | None:
    """Validate `change_id` against `write_log` and live `records`.

    Returns:
      - None if unseen or points to the exact same still-live tentative inbox capture
      - 'change_id_conflict' if change_id belongs to another space, a non-record, a settled record, or a different claim
      - 'tombstoned_replay' if the previously captured record was forgotten or removed
    """
    con = store.connect_ro(instance_dir)
    try:
        row = con.execute(
            "SELECT space, target_type, target_id FROM write_log WHERE change_id = ?",
            (change_id,),
        ).fetchone()
        if row is None:
            return None
        if str(row["space"] or "") != expected_space or str(row["target_type"] or "") != "record":
            return "change_id_conflict"
        rid = str(row["target_id"] or "")
        if not rid:
            return "change_id_conflict"
        rrow = con.execute(
            "SELECT status, epistemic, body FROM records WHERE id = ?",
            (rid,),
        ).fetchone()
        if rrow is None or str(rrow["status"] or "") == "forgotten":
            return "tombstoned_replay"
        if (
            str(rrow["status"] or "") != "inbox"
            or str(rrow["epistemic"] or "") != "tentative"
            or str(rrow["body"] or "") != expected_claim
        ):
            return "change_id_conflict"
        return None
    finally:
        con.close()


def extract_capture_candidate(
    text: str,
    *,
    recalled_texts: Iterable[str] = (),
) -> tuple[CaptureCandidate | None, str]:
    """Deterministically inspect one user turn and return `(CaptureCandidate, reason)` with zero LLM calls."""
    raw = str(text or "").strip()
    if not raw:
        return None, "empty"
    if len(raw) > _MAX_CAPTURE_INPUT_CHARS:
        return None, "too_long"
    if truth.contains_secret(raw):
        return None, "secret_rejected"
    if any(m in raw.casefold() for m in _ECHO_MARKERS):
        return None, "memory_echo"

    stripped = _FENCED_CODE_RE.sub(" ", raw).strip()
    if not stripped:
        return None, "no_cue"
    if _HYPOTHETICAL_RE.search(stripped):
        return None, "no_cue"

    # Split into sentence-like chunks outside code fences; keep ONLY the matched sentence as quote.
    for seg in _SENTENCE_SPLIT_RE.split(stripped):
        cand_seg = seg.strip().lstrip("-*•> ").strip()
        if not cand_seg or cand_seg.endswith("?"):
            continue
        if _QUESTION_PREFIX_RE.match(cand_seg):
            continue
        if (cand_seg.startswith('"') and cand_seg.endswith('"')) or (cand_seg.startswith("“") and cand_seg.endswith("”")):
            continue
        for cue_name, kind, rx in _CUE_PATTERNS:
            m = rx.match(cand_seg)
            if not m:
                continue
            claim = " ".join(m.group(1).split()).strip().strip('"\' ')
            if len(claim) < _MIN_CLAIM_CHARS or len(claim) > _MAX_CLAIM_CHARS:
                continue
            if "?" in claim:
                continue
            content_toks = [t for t in _norm_tokens(_INLINE_CODE_RE.sub(" ", claim)) if t not in _STOPWORDS]
            if len(content_toks) < 2:
                continue
            if truth.contains_secret(claim):
                return None, "secret_rejected"
            if _is_memory_echo(cand_seg, claim, recalled_texts):
                return None, "memory_echo"
            claim = claim.rstrip(".!") + "."
            return (
                CaptureCandidate(
                    cue=cue_name,
                    kind=kind,
                    claim=claim,
                    title=_make_title(claim),
                    quote=cand_seg,
                ),
                "matched",
            )
    return None, "no_cue"


def capture_turn(
    instance_dir: str | Path,
    text: str,
    *,
    space: Space | None = None,
    project: str = "general",
    kind: CaptureKind | None = None,
    source_location: str = "",
    agent: str = "capture-hook",
    author: str | None = None,
    recalled_texts: Iterable[str] = (),
    require_opt_in: bool = False,
    change_id: str | None = None,
    dry_run: bool = False,
) -> dict:
    """Capture an explicit user-cued memory into tentative `inbox` with a concise verifiable receipt.

    - Strictly zero-LLM and silence-by-default on non-cued chatter, questions, echoes, and secrets.
    - When `require_opt_in=True` (for turn hooks), stays silent unless `[capture] enabled = true` in `brain.toml`.
    - Writes strictly with `epistemic='tentative'` (`status='inbox'`) so unreviewed captures never pollute settled recall.
    """
    root = Path(instance_dir).expanduser().resolve()
    cfg = load_config(root)
    if require_opt_in and not cfg.capture.enabled:
        return {
            "captured": False,
            "reason": "capture_disabled",
            "receipt_text": "",
        }
    if require_opt_in and not cfg.allow_agent_writes:
        return {
            "captured": False,
            "reason": "writes_disabled",
            "receipt_text": "",
        }

    clean_loc = str(source_location or "").strip()
    if clean_loc and truth.contains_secret(clean_loc):
        return {
            "captured": False,
            "reason": "secret_rejected",
            "receipt_text": "",
        }

    cand, reason = extract_capture_candidate(text, recalled_texts=recalled_texts)
    if cand is None:
        return {
            "captured": False,
            "reason": reason,
            "receipt_text": "",
        }

    eff_kind: CaptureKind = kind or cand.kind
    con_sp = store.connect_ro(root)
    try:
        eff_space_tag: str = ledger.resolve_space(con_sp, cfg, project_id=project, explicit_space=space)
    finally:
        con_sp.close()

    # Verify any session turn reference actually resolves to a turn whose text backs this capture!
    from brill_brain.sessions.store import _SESSION_REF_RE, resolve_session_turn_ref_with_content

    is_session_ref = bool(clean_loc and "://" not in clean_loc and _SESSION_REF_RE.match(clean_loc))
    if is_session_ref:
        eff_source_kind = "session"
    elif clean_loc.startswith(("http://", "https://")):
        eff_source_kind = "web"
    elif clean_loc.startswith("file://"):
        eff_source_kind = "file"
    else:
        eff_source_kind = "user"
    resolved_loc = clean_loc
    if is_session_ref:
        resolved_loc, turn_content = resolve_session_turn_ref_with_content(root, clean_loc)
        if not turn_content:
            return {
                "captured": False,
                "reason": "stale_source_location",
                "receipt_text": "",
            }
        if not _turn_backs_capture(turn_content, cand.quote, cand.claim):
            return {
                "captured": False,
                "reason": "source_mismatch",
                "receipt_text": "",
            }

    eff_change_id = change_id
    if not eff_change_id and resolved_loc:
        digest = hashlib.sha256(
            f"{eff_space_tag}|{project}|{eff_kind}|{resolved_loc}|{cand.claim.casefold()}".encode("utf-8")
        ).hexdigest()[:20]
        eff_change_id = f"cap-{digest}"

    # Check active tombstones (content + erased phrases) BEFORE idempotency or writes!
    if _hits_tombstones(root, eff_space_tag, (cand.claim, cand.quote)):
        return {
            "captured": False,
            "reason": "tombstoned_replay",
            "receipt_text": "",
        }

    # Verify any existing change_id points to the exact same live tentative inbox record (never a fact, settled note, or forgotten record!).
    if eff_change_id:
        cid_problem = _check_existing_change_id(root, eff_change_id, eff_space_tag, cand.claim)
        if cid_problem is not None:
            return {
                "captured": False,
                "reason": cid_problem,
                "receipt_text": "",
            }

    if dry_run:
        return {
            "captured": False,
            "would_capture": True,
            "reason": "dry_run",
            "cue": cand.cue,
            "kind": eff_kind,
            "title": cand.title,
            "claim": cand.claim,
            "quote": cand.quote,
            "source_location": resolved_loc,
            "receipt_text": f"Would save to inbox ({eff_space_tag}/{project}, {eff_kind}): {cand.title}",
        }

    try:
        res = ledger.remember(
            root,
            cand.claim,
            kind=eff_kind,
            project=project,
            space=space,
            title=cand.title,
            source_text=cand.quote,
            source_kind=eff_source_kind,
            source_type="user_direct",
            source_location=resolved_loc,
            confirmed=False,
            epistemic="tentative",
            author=author,
            agent=agent,
            change_id=eff_change_id,
        )
    except LedgerError as exc:
        msg = str(exc)
        if "ERR_TOMBSTONED_REPLAY" in msg:
            return {
                "captured": False,
                "reason": "tombstoned_replay",
                "receipt_text": "",
            }
        if "ERR_SECRET_REJECTED" in msg:
            return {
                "captured": False,
                "reason": "secret_rejected",
                "receipt_text": "",
            }
        raise

    if str(res.get("entity") or "") != "record":
        return {
            "captured": False,
            "reason": "change_id_conflict",
            "receipt_text": "",
        }
    rec_id = str(res["id"])
    res_space = str(res.get("space") or eff_space_tag)
    res_proj = str(res.get("project_id") or project)
    con_chk = store.connect_ro(root)
    try:
        live_r = con_chk.execute(
            "SELECT status, epistemic, body FROM records WHERE id = ?",
            (rec_id,),
        ).fetchone()
    finally:
        con_chk.close()
    if live_r is None or str(live_r["status"] or "") == "forgotten":
        return {
            "captured": False,
            "reason": "tombstoned_replay",
            "receipt_text": "",
        }
    if (
        str(live_r["status"] or "") != "inbox"
        or str(live_r["epistemic"] or "") != "tentative"
        or str(live_r["body"] or "") != cand.claim
    ):
        return {
            "captured": False,
            "reason": "change_id_conflict",
            "receipt_text": "",
        }
    res_status = str(live_r["status"])
    receipt_text = (
        f"Saved to inbox ({rec_id}, {res_space}/{res_proj}, {eff_kind}): "
        f"{cand.title} (forget: brill-brain forget {rec_id} --instance {shlex.quote(str(root))})"
    )
    return {
        "captured": True,
        "reason": "captured",
        "id": rec_id,
        "space": res_space,
        "project_id": res_proj,
        "kind": eff_kind,
        "status": res_status,
        "epistemic": "tentative",
        "cue": cand.cue,
        "title": cand.title,
        "claim": cand.claim,
        "quote": cand.quote,
        "source_location": resolved_loc,
        "idempotent_replay": bool(res.get("idempotent_replay", False)),
        "receipt_text": receipt_text,
    }
