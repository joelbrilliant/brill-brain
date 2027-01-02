"""Pure turn-identity, tombstone key-spec, HMAC canary, title, and workspace CWD matchers."""
from __future__ import annotations
import hashlib
import json
import posixpath
import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import (
    quote,
    unquote,
    urlparse,
)
from brill_brain import (
    truth,
    wording,
)
from brill_brain.config import load_config
from brill_brain.sessions.adapters import (
    CURRENT_WORKSPACE_VERSION,
    UNSAFE_CWD_SENTINEL,
    VERIFIED_ANTIGRAVITY_ADAPTER_VERSION,
    SessionRoots,
    _is_valid_workspace_uri_or_path,
    _normalize_epoch_seconds,
    safe_title_line,
)
from brill_brain.store import (
    StoreError,
    compute_content_hmac,
    compute_phrase_hmac,
    compute_substr_hmac,
)


def _parse_key_spec(encoded_key_spec: str) -> tuple[str, str | None]:
    """Decode `#key:<quote(mk)>[@<h12>][|sib:...][|hmac:<hex>]` into `(msg_key, content_hash12_or_None)`."""
    raw = str(encoded_key_spec or "")
    if "|" in raw:
        raw = raw.split("|", 1)[0]
    if "@" in raw:
        enc_mk, h_part = raw.rsplit("@", 1)
        if len(h_part) == 12 and all(ch in "0123456789abcdef" for ch in h_part):
            return unquote(enc_mk), h_part
    return unquote(raw), None


def _parse_key_spec_meta(
    encoded_key_spec: str,
) -> tuple[tuple[str, str | None], str, frozenset[str], frozenset[str], frozenset[str]]:
    """Parse `#key:` spec into `(spec, 'hmac:<hex>' or '', sib_h8s, from_h8s, alias_h16s)`."""
    raw = str(encoded_key_spec or "")
    parts = raw.split("|")
    spec = _parse_key_spec(parts[0])
    hmac_val = ""
    sibs: set[str] = set()
    froms: set[str] = set()
    aliases: set[str] = set()
    for tag in parts[1:]:
        t = tag.strip()
        if t.startswith("hmac:"):
            mv = t[5:].strip()
            if mv:
                hmac_val = f"hmac:{mv}"
        elif t.startswith("sib:"):
            for sh in t[4:].split(","):
                sh_c = sh.strip()
                if sh_c:
                    sibs.add(sh_c)
        elif t.startswith("from:"):
            for fh in t[5:].split(","):
                fh_c = fh.strip()
                if fh_c:
                    froms.add(fh_c)
        elif t.startswith("akh:"):
            for ah in t[4:].split(","):
                ah_c = ah.strip()
                if ah_c:
                    aliases.add(ah_c)
    return spec, hmac_val, frozenset(sibs), frozenset(froms), frozenset(aliases)


def _parse_key_spec_title_hashes(encoded_key_spec: str) -> frozenset[str]:
    """Parse dedicated `|th:<hex24,...>` scrubbed-title HMAC tags from `#key:` target specs."""
    raw = str(encoded_key_spec or "")
    out: set[str] = set()
    for tag in raw.split("|")[1:]:
        t = tag.strip()
        if t.startswith("th:"):
            for th in t[3:].split(","):
                th_c = th.strip()
                if th_c:
                    out.add(th_c)
    return frozenset(out)


def _parse_key_spec_erased_seqs(encoded_key_spec: str) -> frozenset[int]:
    """Parse durable `|seq:<n,...>` erased 1-based sequence tags from `#key:` target specs."""
    raw = str(encoded_key_spec or "")
    out: set[int] = set()
    for tag in raw.split("|")[1:]:
        t = tag.strip()
        if t.startswith("seq:"):
            for sq in t[4:].split(","):
                sq_c = sq.strip()
                if sq_c.isdigit() and int(sq_c) >= 1:
                    out.add(int(sq_c))
    return frozenset(out)


def _parse_key_spec_ts_h12(encoded_key_spec: str) -> str:
    """Parse optional content-free `|ts:<12hex>` timestamp digest tag from `#key:` target specs."""
    for tag in str(encoded_key_spec or "").split("|")[1:]:
        t = tag.strip()
        if t.startswith("ts:"):
            v = t[3:].strip()
            if len(v) == 12 and all(ch in "0123456789abcdef" for ch in v):
                return v
    return ""


def _parse_key_spec_trim_hashes(encoded_key_spec: str) -> frozenset[str]:
    """Parse optional content-free `|pt:<16hex,...>` trailing-sentence-punctuation-trimmed digests."""
    out: set[str] = set()
    for tag in str(encoded_key_spec or "").split("|")[1:]:
        t = tag.strip()
        if t.startswith("pt:"):
            for item in t[3:].split(","):
                v = item.strip()
                if len(v) == 16 and all(ch in "0123456789abcdef" for ch in v):
                    out.add(v)
    return frozenset(out)


def _parse_key_spec_orig_legacy_h8(encoded_key_spec: str) -> str:
    """Parse optional content-free `|ok:<8hex>` hash of a pre-v7 raw numeric msg_key."""
    for tag in str(encoded_key_spec or "").split("|")[1:]:
        t = tag.strip()
        if t.startswith("ok:"):
            v = t[3:].strip()
            if len(v) == 8 and all(ch in "0123456789abcdef" for ch in v):
                return v
    return ""


def _strip_trailing_sentence_punct(text: str | None) -> str:
    """Collapse whitespace and strip ONLY trailing sentence punctuation (never touches +, #, -, $, or internal symbols)."""
    return " ".join(str(text or "").strip().split()).rstrip(".!?,;:")


def _turn_trim_hash16(text: str | None, hmac_key: bytes | None) -> str:
    """Compute a 64-bit keyed (or legacy normalized) digest of text with only trailing sentence punctuation trimmed."""
    s = _strip_trailing_sentence_punct(text)
    if not s or truth.is_trivial_scalar_value(s):
        return ""
    if hmac_key is not None:
        hm = compute_content_hmac(hmac_key, s)
        if hm.startswith("hmac:"):
            return hm[5:21]
    return truth.normalize_content_hash(s)[:16]


def _text_matches_trim_hashes(
    text: str | None,
    hmac_key: bytes | None,
    trim_hashes: frozenset[str] | set[str],
) -> bool:
    if not text or not trim_hashes:
        return False
    s = _strip_trailing_sentence_punct(text)
    if not s or truth.is_trivial_scalar_value(s):
        return False
    if truth.normalize_content_hash(s)[:16] in trim_hashes:
        return True
    if hmac_key is not None:
        hm = compute_content_hmac(hmac_key, s)
        if hm.startswith("hmac:") and hm[5:21] in trim_hashes:
            return True
    return False


def _ts_h12(role: str, ts_norm: float) -> str:
    return hashlib.sha256(f"{role}:{ts_norm:.6f}".encode("utf-8")).hexdigest()[:12]


def _ts_h16(role: str, ts_norm: float) -> str:
    return hashlib.sha256(f"{role}:{ts_norm:.6f}".encode("utf-8")).hexdigest()[:16]


def _row_explicit_ts(
    *,
    harness: str,
    msg_key: str,
    seq: int,
    stored_ts: float,
    started_at: float = 0.0,
) -> float:
    """Return normalized explicit timestamp in seconds for a v1+ stored message row, or 0.0 if synthetic/absent."""
    h = str(harness or "").strip().lower()
    if h == "grok":
        return 0.0
    ts_f = float(stored_ts or 0.0)
    if ts_f <= 0.0:
        return 0.0
    st_f = float(started_at or 0.0)
    if h not in ("claude", "codex", "hermes") and st_f > 0.0:
        if seq >= 1 and abs(ts_f - (st_f + seq / 1000.0)) < 1e-6:
            return 0.0
        if msg_key.isdigit() and abs(ts_f - (st_f + int(msg_key) / 1000.0)) < 1e-6:
            return 0.0
    return _normalize_epoch_seconds(ts_f)


def _parse_key_spec_positional(encoded_key_spec: str) -> bool:
    """Return True when a `#key:` spec carries the content-free `|pos` tag (legacy pre-v7 line-number key)."""
    return any(tag.strip() == "pos" for tag in str(encoded_key_spec or "").split("|")[1:])


def _title_hmac24(title: str | None, hmac_key: bytes | None) -> str:
    """Compute a 96-bit keyed (or legacy normalized) digest exclusively for scrubbed session titles."""
    s = " ".join(str(title or "").strip().split())
    if not s or truth.is_trivial_scalar_value(s):
        return ""
    if hmac_key is not None:
        hm = compute_content_hmac(hmac_key, s)
        if hm.startswith("hmac:"):
            return hm[5:29]
    return truth.normalize_content_hash(s)[:24]


def format_turn_tombstone_target_id(
    sid: str,
    orig_mk: str,
    h12: str | None = None,
    *,
    alias_h16s: tuple[str, ...] | list[str] | set[str] | frozenset[str] = (),
    sib_h8s: tuple[str, ...] | list[str] | set[str] | frozenset[str] = (),
    from_h8s: tuple[str, ...] | list[str] | set[str] | frozenset[str] = (),
    title_hashes: tuple[str, ...] | list[str] | set[str] | frozenset[str] = (),
    erased_seqs: tuple[int, ...] | list[int] | set[int] | frozenset[int] = (),
    positional_key: bool = False,
    primary_ts_h12: str = "",
    trim_hashes: tuple[str, ...] | list[str] | set[str] | frozenset[str] = (),
    orig_legacy_h8: str = "",
) -> str:
    """Format the ONE canonical content_tombstones.target_id for a forgotten session turn (zero plaintext metadata)."""
    base = f"{sid}#key:{quote(orig_mk, safe=':_-.')}"
    if h12:
        base = f"{base}@{h12}"
    tags: list[str] = []
    al_s = sorted({str(x).strip() for x in alias_h16s if str(x).strip()})
    if al_s:
        tags.append("akh:" + ",".join(al_s))
    sb_s = sorted({str(x).strip() for x in sib_h8s if str(x).strip()})
    if sb_s:
        tags.append("sib:" + ",".join(sb_s))
    fr_s = sorted({str(x).strip() for x in from_h8s if str(x).strip()})
    if fr_s:
        tags.append("from:" + ",".join(fr_s))
    sq_s = sorted({int(x) for x in erased_seqs if isinstance(x, int) and not isinstance(x, bool) and int(x) >= 1})
    if sq_s:
        tags.append("seq:" + ",".join(str(x) for x in sq_s))
    if positional_key:
        tags.append("pos")
    ts_s = str(primary_ts_h12 or "").strip()
    if len(ts_s) == 12 and all(ch in "0123456789abcdef" for ch in ts_s):
        tags.append(f"ts:{ts_s}")
    pt_s = sorted({str(x).strip() for x in trim_hashes if len(str(x).strip()) == 16 and all(ch in "0123456789abcdef" for ch in str(x).strip())})
    if pt_s:
        tags.append("pt:" + ",".join(pt_s))
    ok_s = str(orig_legacy_h8 or "").strip()
    if len(ok_s) == 8 and all(ch in "0123456789abcdef" for ch in ok_s):
        tags.append(f"ok:{ok_s}")
    th_s = sorted({str(x).strip() for x in title_hashes if str(x).strip()})
    if th_s:
        tags.append("th:" + ",".join(th_s))
    return "|".join([base, *tags]) if tags else base


def _split_tomb_hashes(raw: str | None) -> list[str]:
    """Split comma-separated content_sha256 hashes (supports pre-edit + post-edit hashes on one turn row)."""
    out: list[str] = []
    for part in str(raw or "").split(","):
        p = part.strip()
        if p and p not in truth.TRIVIAL_SCALAR_HASHES and p not in out:
            out.append(p)
    return out


def _compile_canary_phrase_tokens(canary_values: list[str] | tuple[str, ...]) -> list[tuple[str, ...]]:
    """Compile tokenized canary sequences matching erased_phrase_tombstones parity (e.g. 0400 123 456 == 0400-123-456)."""
    out: list[tuple[str, ...]] = []
    seen: set[tuple[str, ...]] = set()
    for raw in canary_values:
        s = str(raw or "").strip()
        if not s or s == "[redacted]" or truth.is_trivial_scalar_value(s):
            continue
        pt = tuple(truth.phrase_tokens(s))
        if not pt or (len(pt) == 1 and len(pt[0]) < 2):
            continue
        if pt not in seen:
            seen.add(pt)
            out.append(pt)
    return out


def _text_matches_canary_tokens(text: str | None, canary_tok_seqs: list[tuple[str, ...]]) -> bool:
    if not text or not canary_tok_seqs:
        return False
    txt_toks = truth.phrase_tokens(str(text))
    n_txt = len(txt_toks)
    if n_txt == 0:
        return False
    for tgt in canary_tok_seqs:
        n_t = len(tgt)
        if n_t <= n_txt:
            for i in range(n_txt - n_t + 1):
                if tuple(txt_toks[i : i + n_t]) == tgt:
                    return True
    return False


def _msg_key_h8(msg_key: str) -> str:
    return hashlib.sha256(str(msg_key or "").encode("utf-8")).hexdigest()[:8]


def _msg_key_h16(msg_key: str) -> str:
    return hashlib.sha256(str(msg_key or "").encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class TurnTombstone:
    """One canonical durable identity record per forgotten physical session turn (or title-only tombstone)."""

    session_fk: str
    tomb_key: str
    primary_spec: tuple[str, str | None] | None
    alias_h16s: frozenset[str] = frozenset()
    sib_h8s: frozenset[str] = frozenset()
    hashes: frozenset[str] = frozenset()
    from_h8s: frozenset[str] = frozenset()
    allow_h12_fallback: bool = False
    title_hashes: frozenset[str] = frozenset()
    erased_seqs: frozenset[int] = frozenset()
    positional_key: bool = False
    primary_ts_h12: str = ""
    trim_hashes: frozenset[str] = frozenset()
    orig_legacy_h8: str = ""
    title_only: bool = False


def _turn_content_h12(role: str, content: str) -> str:
    return hashlib.sha256(f"{role}:{content}".encode("utf-8")).hexdigest()[:12]


_DUP_TS_SUFFIX_RE = re.compile(r"~t([0-9a-f]{12})$")


_DUP_KEY_SUFFIX_RE = re.compile(r"~([0-9a-f]{12})(?:~\d+)?$")


def _sibling_h8_keys(msg_key: str) -> list[str]:
    """Return content-free h8 guard(s) for a surviving sibling msg_key.

    Timestamp-disambiguated duplicates (`dup~t<12hex>`) record ONLY their exact timestamped key hash so removing
    either twin distinguishes `#1` vs `#2` cleanly via `_is_protected_sibling`. Timeless content-disambiguated
    duplicates (`dup~<12hex>[~n]` or `ht:<ts>~<12hex>[~n]`) also guard their base key.
    """
    mk = str(msg_key or "").strip()
    if not mk:
        return []
    out = [_msg_key_h8(mk)]
    if mk.startswith(("h:", "ht:")) or _DUP_TS_SUFFIX_RE.search(mk):
        return out
    m = _DUP_KEY_SUFFIX_RE.search(mk)
    if m:
        base = mk[: m.start()]
        if base:
            bh8 = _msg_key_h8(base)
            if bh8 not in out:
                out.append(bh8)
    return out


def _dup_base_id(mk: str) -> str:
    """Return the explicit base message ID for a duplicate-disambiguated key (`dup~t<12>`, `dup~<12>[~n]`), or `mk`."""
    if not mk or mk.startswith(("h:", "ht:")):
        return ""
    m_ts = _DUP_TS_SUFFIX_RE.search(mk)
    if m_ts is not None:
        return mk[: m_ts.start()]
    m_k = _DUP_KEY_SUFFIX_RE.search(mk)
    if m_k is not None:
        return mk[: m_k.start()]
    return mk


def _ht_ts_prefix(mk: str) -> str:
    """Return the canonical 19-char `ht:<16hex>` timestamp anchor for any `ht:` key (collided or uncollided)."""
    if mk.startswith("ht:") and len(mk) >= 19:
        if len(mk) == 19 or mk[19] == "~":
            return mk[:19]
    return ""


def _at_primary_ts(t_obj: TurnTombstone, role_c: str, ts_c: float) -> bool:
    """True iff `(role_c, ts_c)` matches `t_obj`'s exact original timestamp anchor (collided or uncollided)."""
    if ts_c <= 0.0 or t_obj.primary_spec is None:
        return False
    pmk = t_obj.primary_spec[0]
    ht_p = _ht_ts_prefix(pmk)
    if ht_p:
        return _ts_h16(role_c, ts_c) == ht_p[3:]
    if not pmk.startswith("h:"):
        m_p = _DUP_TS_SUFFIX_RE.search(pmk)
        if m_p is not None:
            return _ts_h12(role_c, ts_c) == m_p.group(1)
        if t_obj.primary_ts_h12:
            return _ts_h12(role_c, ts_c) == t_obj.primary_ts_h12
    return False


def _same_ts_key_family(t_obj: TurnTombstone, cand_mk: str, *, allow_same_key: bool = False) -> bool:
    """True iff `cand_mk` belongs to `t_obj`'s timestamp-anchored key family (`ht:` or duplicate explicit base)."""
    if t_obj.primary_spec is None or not cand_mk:
        return False
    pmk = t_obj.primary_spec[0]
    if not allow_same_key and cand_mk == pmk:
        return False
    if _ht_ts_prefix(pmk):
        return bool(_ht_ts_prefix(cand_mk))
    if not pmk.startswith("h:"):
        if _DUP_TS_SUFFIX_RE.search(pmk) is None and not t_obj.primary_ts_h12:
            return False
        base_p = _dup_base_id(pmk)
        return bool(base_p and (cand_mk == base_p or cand_mk.startswith(f"{base_p}~")))
    return False


def _primary_ts_slot_key(t_obj: TurnTombstone) -> str:
    """Return the uncollided timestamped primary key (`ht:<16>` or `<base>~t<12>`) for `t_obj`, or `''`."""
    if t_obj.primary_spec is None:
        return ""
    pmk = t_obj.primary_spec[0]
    ht_p = _ht_ts_prefix(pmk)
    if ht_p:
        return ht_p
    if not pmk.startswith("h:"):
        if _DUP_TS_SUFFIX_RE.search(pmk) is not None:
            return pmk
        if t_obj.primary_ts_h12:
            base_p = _dup_base_id(pmk)
            if base_p:
                suf = f"~t{t_obj.primary_ts_h12}"
                trimmed = base_p[: 128 - len(suf)] if len(base_p) + len(suf) > 128 else base_p
                return f"{trimmed}{suf}"
    return ""


def _exact_same_ts_twin_keys(t: TurnTombstone) -> list[str]:
    """Return all protected surviving exact-twin keys in `t.sib_h8s` (`base`, `~2`..`~63`) in canonical order."""
    if not t.sib_h8s or t.primary_spec is None:
        return []
    pmk = t.primary_spec[0]
    m_occ = re.search(r"~(\d+)$", pmk)
    base_occ = pmk[: m_occ.start()] if m_occ is not None else pmk
    out: list[str] = []
    if base_occ != pmk and _msg_key_h8(base_occ) in t.sib_h8s:
        out.append(base_occ)
    for k in range(2, 64):
        cand = f"{base_occ}~{k}"
        if cand != pmk and _msg_key_h8(cand) in t.sib_h8s:
            out.append(cand)
    return out


def _has_exact_same_ts_twin(t: TurnTombstone) -> bool:
    """True iff `t.sib_h8s` records an exact-content twin at `t`'s own collided timestamp (`~2`..`~n` or base of `~<n>`)."""
    return bool(_exact_same_ts_twin_keys(t))


def _is_protected_sibling(
    mk: str,
    role: str,
    explicit_ts: float,
    t: TurnTombstone,
    *,
    exact_content_phase: bool = False,
) -> bool:
    """Return True if `(mk, role, explicit_ts)` matches a protected surviving sibling recorded on `t`."""
    if not t.sib_h8s or not mk:
        return False
    # If `t`'s own uncollided timestamp slot was guarded for an unrelated colliding/swapped turn OR a non-exact
    # punctuated sibling (NOT an exact-content same-timestamp twin!), allow exact content matches (Steps 1/2)
    # to suppress exact erased text returning alone to `slot_k`, while Step 3 still protects punctuated siblings!
    if exact_content_phase and t.primary_spec is not None:
        slot_k = _primary_ts_slot_key(t)
        only_slot_guard = bool(slot_k and t.sib_h8s == frozenset({_msg_key_h8(slot_k)}))
        allow_exact_on_slot = bool(
            slot_k
            and (
                (only_slot_guard and (bool(t.alias_h16s) or slot_k != t.primary_spec[0]))
                or (slot_k != t.primary_spec[0] and not _has_exact_same_ts_twin(t))
            )
        )
        if allow_exact_on_slot:
            if mk == slot_k:
                return False
            if explicit_ts > 0.0 and not mk.startswith(("h:", "ht:")) and _DUP_TS_SUFFIX_RE.search(mk) is None:
                suf_p = f"~t{_ts_h12(role, explicit_ts)}"
                trim_p = mk[: 128 - len(suf_p)] if len(mk) + len(suf_p) > 128 else mk
                if f"{trim_p}{suf_p}" == slot_k:
                    return False
    if _msg_key_h8(mk) in t.sib_h8s:
        return True
    if t.positional_key and explicit_ts > 0.0 and mk.isdigit():
        if not (t.orig_legacy_h8 and _msg_key_h8(mk) == t.orig_legacy_h8):
            cand_ht = "ht:" + _ts_h16(role, explicit_ts)
            if _msg_key_h8(cand_ht) in t.sib_h8s and (
                t.primary_spec is None or not t.primary_spec[0].startswith(cand_ht)
            ):
                return True
    if (
        explicit_ts > 0.0
        and not mk.startswith("h:")
        and not mk.startswith("ht:")
        and not _DUP_TS_SUFFIX_RE.search(mk)
    ):
        suf = f"~t{_ts_h12(role, explicit_ts)}"
        trimmed = mk[: 128 - len(suf)] if len(mk) + len(suf) > 128 else mk
        if _msg_key_h8(f"{trimmed}{suf}") in t.sib_h8s:
            return True
    return False


def _turn_matches_key_specs(
    msg_key: str,
    role: str,
    content: str,
    specs: set[tuple[str, str | None]],
    *,
    explicit_ts: float = 0.0,
    allow_dup_to_unique: bool = True,
    primary_ts_h12: str = "",
) -> bool:
    """Match a message against `(mk, h12)` turn specs across edits, unique<->duplicate ID transitions, and ID-less turns."""
    if not specs:
        return False
    h12_val: str | None = None
    in_ts_h12 = _ts_h12(role, explicit_ts) if explicit_ts > 0.0 else ""
    in_ts_m = _DUP_TS_SUFFIX_RE.search(msg_key) if not msg_key.startswith(("h:", "ht:")) else None
    for mk, want_h12 in specs:
        # 1. Exact msg_key match ALWAYS succeeds (handles in-place edits of unique IDs, ht: keys, and exact h: keys).
        if msg_key == mk:
            return True
        if mk.startswith("h:"):
            # Undated ID-less content-hash keys (~2/~3 mark distinct identical turns) match exact only.
            continue
        # 2. Timestamp-disambiguated Duplicate -> Unique transition (`dup~t<12hex>` -> `dup` when competing twin removed):
        #    Matches iff base matches AND incoming explicit timestamp equals the forgotten turn's exact timestamp!
        mk_ts_m = _DUP_TS_SUFFIX_RE.search(mk) if not mk.startswith("ht:") else None
        if mk_ts_m is not None:
            base_mk = mk[: mk_ts_m.start()]
            want_th12 = mk_ts_m.group(1)
            if in_ts_h12 and in_ts_h12 == want_th12:
                if msg_key == base_mk or (len(base_mk) == 128 - 14 and msg_key.startswith(base_mk)):
                    return True
            continue
        # 3. Unique -> Timestamp-disambiguated Duplicate transition (`dup` -> `dup~t<12hex>` when a colliding ID is appended):
        if in_ts_m is not None:
            in_base = msg_key[: in_ts_m.start()]
            in_th12 = in_ts_m.group(1)
            if in_base == mk or (len(mk) + 14 > 128 and mk.startswith(in_base)):
                if primary_ts_h12:
                    if in_th12 == primary_ts_h12:
                        return True
                elif want_h12:
                    if h12_val is None:
                        h12_val = _turn_content_h12(role, content)
                    if h12_val == want_h12:
                        return True
            continue
        if want_h12 is None:
            continue
        if h12_val is None:
            h12_val = _turn_content_h12(role, content)
        if h12_val != want_h12:
            continue
        # 4. Content-disambiguated Unique -> Duplicate transition (`dup` -> `dup~<h12>`, or `ht:<ts>` -> `ht:<ts>~<h12>`).
        if msg_key == f"{mk}~{want_h12}":
            return True
        if len(mk) + 1 + len(want_h12) > 128 and msg_key == f"{mk[: 128 - 1 - len(want_h12)]}~{want_h12}":
            return True
        # 5. Content-disambiguated Duplicate -> Unique transition (`dup~<h12>` -> `dup` when competing dup removed).
        #    Disabled when timeless identical surviving sibling(s) exist (`not allow_dup_to_unique`).
        if not allow_dup_to_unique:
            continue
        suf = f"~{want_h12}"
        if mk.endswith(suf):
            base_mk = mk[: -len(suf)]
            if msg_key == base_mk or (len(base_mk) == 128 - len(suf) and msg_key.startswith(base_mk)):
                return True
    return False


def _merge_session_hmacs(
    sid: str,
    hmacs_global: dict[int, set[str]],
    hmacs_by_session: dict[str, dict[int, set[str]]],
) -> dict[int, set[str]]:
    scoped = hmacs_by_session.get(sid)
    if not scoped:
        return hmacs_global
    if not hmacs_global:
        return scoped
    merged: dict[int, set[str]] = {k: set(v) for k, v in hmacs_global.items()}
    for k, v in scoped.items():
        merged.setdefault(k, set()).update(v)
    return merged


def _key_spec_already_forgotten(
    spec: tuple[str, str | None],
    forgotten_mkeys: set[str],
) -> bool:
    """Return True if a turn key spec `(mk, h12)` already appears in sessions.sqlite3.forgotten_messages."""
    if not forgotten_mkeys:
        return False
    mk, h12 = spec
    if mk in forgotten_mkeys:
        return True
    if h12 and not mk.startswith("h:"):
        if f"{mk}~{h12}" in forgotten_mkeys:
            return True
        if len(mk) + 1 + len(h12) > 128 and f"{mk[: 128 - 1 - len(h12)]}~{h12}" in forgotten_mkeys:
            return True
        suf = f"~{h12}"
        if mk.endswith(suf):
            base_mk = mk[: -len(suf)]
            if base_mk in forgotten_mkeys:
                return True
    return False


def _title_backed_by_turn(title: str, turn_content: str) -> bool:
    """True ONLY when `title` matches the exact single-line text (or exact '...' prefix) of `turn_content`."""
    t_norm = " ".join(str(title or "").split())
    c_norm = " ".join(str(turn_content or "").split())
    if not t_norm or not c_norm:
        return False
    if t_norm == c_norm:
        return True
    if t_norm.endswith("..."):
        t_core = t_norm[:-3].rstrip()
        if len(t_core) >= 20 and c_norm.startswith(t_core):
            return True
    if t_norm == safe_title_line(c_norm, fallback=""):
        return True
    return False


_TITLE_PURE_STOPWORDS = frozenset({
    "a", "an", "the", "and", "or", "but", "if", "of", "to", "in", "on", "at", "by", "for", "from",
    "with", "into", "onto", "over", "under", "about", "as", "is", "are", "was", "were", "be", "been",
    "being", "am", "do", "does", "did", "has", "have", "had", "not", "no", "yes", "this", "that",
    "these", "those", "it", "its", "my", "our", "your", "his", "her", "their", "we", "you", "they",
    "he", "she", "me", "us", "them", "who", "what", "when", "where", "why", "how", "which",
})


def _title_has_scrubbed_only_token(
    title: str,
    hit_texts: list[str],
    rem_texts: list[str],
) -> bool:
    """True if any non-stopword token (>=2 chars, including names like Amy/May/Will) in title appears in scrubbed turns and NOT in surviving turns."""
    if not title or not hit_texts:
        return False
    t_toks = {
        w for w in wording.words(title)
        if len(w) >= 2 and w not in _TITLE_PURE_STOPWORDS
    }
    if not t_toks:
        return False
    hit_toks = set(wording.words(" ".join(hit_texts)))
    rem_toks = set(wording.words(" ".join(rem_texts)))
    return any(tok in hit_toks and tok not in rem_toks for tok in t_toks)


def _title_is_tombstoned_in_session(
    title: str,
    messages: list[tuple[str, str, str]],
    suppressed_indices: set[int],
    tombstones: list[TurnTombstone],
    hmac_key: bytes | None,
    sess_hmacs: dict[int, set[str]],
    *,
    harness: str = "",
) -> bool:
    """Return True if a session title leaks a forgotten turn or erased phrase without being backed verbatim by a surviving turn."""
    if not title:
        return False
    if _text_hits_erased_phrase(title, hmac_key, sess_hmacs):
        return True
    surviving = [messages[i] for i in range(len(messages)) if i not in suppressed_indices]
    if any(_title_backed_by_turn(title, s[2]) for s in surviving):
        return False
    # Whenever any turn in this session has been forgotten (suppressed now OR tombstoned in ledger/archive,
    # even if the linked turn was removed before forget ran) and the title is neither backed verbatim by a
    # surviving turn nor our safe fallback '<harness> session', rebuild it from surviving dialogue!
    if suppressed_indices:
        return True
    if tombstones and (not harness or title != f"{harness} session"):
        return True
    title_th24 = _title_hmac24(title, hmac_key)
    for t in tombstones:
        if title_th24 and title_th24 in t.title_hashes:
            return True
        if t.hashes and _text_matches_turn_hashes(title, hmac_key, set(t.hashes)):
            has_protected_sib = any(
                (_msg_key_h8(s[0]) in t.sib_h8s and _text_matches_turn_hashes(s[2], hmac_key, set(t.hashes)))
                for s in surviving
            )
            if not has_protected_sib:
                return True
    return False


def _load_session_guard_config(
    instance_dir: str | Path,
    *,
    cfg=None,
) -> tuple[bool, tuple[str, ...], tuple[str, ...]]:
    """Return `(is_shared_vault, include_prefix_keys, exclude_prefix_keys)`, failing closed on invalid brain.toml."""
    if cfg is None:
        toml_path = Path(instance_dir).expanduser() / "brain.toml"
        if not toml_path.is_file():
            return False, (), ()
        cfg = load_config(instance_dir)
    is_shared = (str(getattr(cfg, "scope", "shared") or "shared").strip().lower() == "shared")
    inc = _normalize_config_prefix_paths(cfg.sessions.include_cwd_prefixes, setting_name="include_cwd_prefixes")
    exc = _normalize_config_prefix_paths(cfg.sessions.exclude_cwd_prefixes, setting_name="exclude_cwd_prefixes")
    return is_shared, inc, exc


def _text_matches_turn_hashes(
    text: str | None,
    hmac_key: bytes | None,
    turn_hashes: set[str],
) -> bool:
    if not text or not turn_hashes or truth.is_trivial_scalar_value(text):
        return False
    if truth.normalize_content_hash(text) in turn_hashes:
        return True
    if hmac_key is not None and compute_content_hmac(hmac_key, text) in turn_hashes:
        return True
    return False


def _session_row_workspace_allowed(
    row: sqlite3.Row,
    *,
    include_prefixes: tuple[str, ...],
    exclude_prefixes: tuple[str, ...],
    has_wver_col: bool = True,
    has_aver_col: bool = True,
    has_cwds_col: bool = True,
) -> bool:
    """Single source of truth for workspace eligibility across purge, search, get, recall, and sessions_query."""
    if not include_prefixes and not exclude_prefixes:
        return True
    wver = int(row["workspace_version"] or 0) if has_wver_col else 0
    if wver < CURRENT_WORKSPACE_VERSION:
        return False
    aver = int(row["adapter_version"] or 0) if has_aver_col else 1
    if str(row["harness"] or "") == "antigravity" and aver < VERIFIED_ANTIGRAVITY_ADAPTER_VERSION:
        return False
    cwds_raw = row["cwds_json"] if has_cwds_col else "[]"
    cwds_all = _extract_cwds(row["cwd"], _decode_cwds_json(cwds_raw))
    return _cwd_allowed(cwds_all, include_prefixes=include_prefixes, exclude_prefixes=exclude_prefixes)


def _matched_erased_phrase_hmacs(
    text: str | None,
    hmac_key: bytes | None,
    hmacs_by_len: dict[int, set[str]],
) -> set[str]:
    """Return the exact phrase/substring HMAC tokens matched in `text` (zero plaintext)."""
    hits: set[str] = set()
    if not text or hmac_key is None or not hmacs_by_len:
        return hits
    raw_str = str(text)
    toks = truth.phrase_tokens(raw_str)
    n = len(toks)
    neg_items: list[tuple[int, set[str]]] = []
    for k, target_set in hmacs_by_len.items():
        if not target_set:
            continue
        if k == 0:
            ch = compute_content_hmac(hmac_key, raw_str)
            if ch and ch in target_set:
                hits.add(ch)
            continue
        if k < 0:
            neg_items.append((-k, target_set))
            continue
        if k > n:
            continue
        for i in range(0, n - k + 1):
            h = compute_phrase_hmac(hmac_key, toks[i : i + k])
            if h in target_set:
                hits.add(h)
    if neg_items:
        norm_cf = " ".join(raw_str.casefold().split())
        nlen = len(norm_cf)
        for sub_len, target_set in neg_items:
            if sub_len < 4 or nlen < sub_len:
                continue
            for i in range(0, nlen - sub_len + 1):
                h = compute_substr_hmac(hmac_key, norm_cf[i : i + sub_len])
                if h in target_set:
                    hits.add(h)
    return hits


def _text_hits_erased_phrase(
    text: str | None,
    hmac_key: bytes | None,
    hmacs_by_len: dict[int, set[str]],
) -> bool:
    """Sliding-window keyed HMAC check against erased_phrase_tombstones & >=12-char retry substrings (zero plaintext)."""
    if not text or hmac_key is None or not hmacs_by_len:
        return False
    raw_str = str(text)
    toks = truth.phrase_tokens(raw_str)
    n = len(toks)
    neg_items: list[tuple[int, set[str]]] = []
    for k, target_set in hmacs_by_len.items():
        if not target_set:
            continue
        if k == 0:
            ch = compute_content_hmac(hmac_key, raw_str)
            if ch and ch in target_set:
                return True
            continue
        if k < 0:
            neg_items.append((-k, target_set))
            continue
        if k > n:
            continue
        for i in range(0, n - k + 1):
            if compute_phrase_hmac(hmac_key, toks[i : i + k]) in target_set:
                return True
    if neg_items:
        norm_cf = " ".join(raw_str.casefold().split())
        nlen = len(norm_cf)
        for sub_len, target_set in neg_items:
            if sub_len < 4 or nlen < sub_len:
                continue
            for i in range(0, nlen - sub_len + 1):
                if compute_substr_hmac(hmac_key, norm_cf[i : i + sub_len]) in target_set:
                    return True
    return False


def _roots_from_config(instance_dir: str | Path) -> SessionRoots:
    cfg = load_config(instance_dir)
    ov = {
        "claude_root": cfg.sessions.claude_root,
        "codex_root": cfg.sessions.codex_root,
        "grok_root": cfg.sessions.grok_root,
        "hermes_db": cfg.sessions.hermes_db,
        "antigravity_root": cfg.sessions.antigravity_root,
    }
    return SessionRoots.default(
        antigravity_profiles=cfg.sessions.antigravity_profiles,
        overrides={k: v for k, v in ov.items() if v},
    )


def _normalize_workspace_path_key(raw: str | None) -> str | None:
    """Normalize a POSIX path, Windows drive path, or local file:// URI into a CWD-independent canonical key."""
    s = str(raw or "").strip()
    if not s or not _is_valid_workspace_uri_or_path(s):
        return None
    if s.lower().startswith("file:"):
        try:
            parsed = urlparse(s)
        except ValueError:
            return None
        s = unquote(parsed.path or "").strip()
        if not s:
            return None
    if len(s) >= 4 and s[0] == "/" and s[1].isalpha() and s[2] == ":" and s[3] in ("/", "\\"):
        s = s[1:]
    if len(s) >= 3 and s[0].isalpha() and s[1] == ":" and s[2] in ("/", "\\"):
        drive = s[0].lower() + ":"
        rest_raw = s[2:].replace("\\", "/")
        rest = posixpath.normpath("/" + rest_raw.lstrip("/"))
        rest_clean = rest.rstrip("/") or "/"
        return f"win:{drive}{rest_clean.lower()}"
    try:
        p = Path(s).expanduser().resolve()
    except (OSError, RuntimeError, ValueError):
        return None
    p_clean = str(p).rstrip("/") or "/"
    return f"posix:{p_clean.lower()}"


def _path_key_under_prefix(cand_key: str, pref_key: str) -> bool:
    if cand_key.split(":", 1)[0] != pref_key.split(":", 1)[0]:
        return False
    if pref_key.endswith("/"):
        return cand_key.startswith(pref_key)
    return cand_key == pref_key or cand_key.startswith(pref_key + "/")


def _extract_cwds(cwd: str | None, cwds: tuple[str, ...] | list[str] = ()) -> tuple[str, ...]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in (cwd, *cwds):
        s = str(raw or "").strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return tuple(out)


def _decode_cwds_json(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return ()
    try:
        loaded = json.loads(raw)
        if isinstance(loaded, list):
            return tuple(str(x).strip() for x in loaded if isinstance(x, str) and x.strip())
    except ValueError:
        pass
    return ()


def _normalize_config_prefix_paths(
    raw_entries: tuple[str, ...] | list[str],
    *,
    setting_name: str,
) -> tuple[str, ...]:
    """Normalize user-configured brain.toml include/exclude_cwd_prefixes (strictly fail-closed on relative or invalid paths)."""
    out: list[str] = []
    for raw in raw_entries:
        s = str(raw or "").strip()
        key = _normalize_workspace_path_key(s)
        if key is None:
            raise StoreError(
                f"invalid path {raw!r} in sessions.{setting_name}; expected explicit absolute, ~/..., or local file:// path"
            )
        out.append(key)
    return tuple(out)


def _cwd_allowed(
    cwd_or_cwds: str | tuple[str, ...] | list[str] | None,
    *,
    include_prefixes: tuple[str, ...],
    exclude_prefixes: tuple[str, ...],
) -> bool:
    if not include_prefixes and not exclude_prefixes:
        return True
    if isinstance(cwd_or_cwds, str) or cwd_or_cwds is None:
        raw_list: tuple[str, ...] = (cwd_or_cwds,) if cwd_or_cwds else ()
    else:
        raw_list = tuple(cwd_or_cwds)
    if not raw_list:
        # Fail closed whenever workspace boundaries are configured and the session has no recorded cwd.
        return False
    keys: list[str] = []
    for raw in raw_list:
        if raw == UNSAFE_CWD_SENTINEL:
            # A malformed or secret-shaped cwd could not be retained safely -> fail closed under workspace boundaries!
            return False
        cand = _normalize_workspace_path_key(raw)
        if cand is None:
            return False
        keys.append(cand)
    if exclude_prefixes and any(
        _path_key_under_prefix(cand, pref) for cand in keys for pref in exclude_prefixes
    ):
        return False
    if include_prefixes and any(
        not any(_path_key_under_prefix(cand, pref) for pref in include_prefixes) for cand in keys
    ):
        return False
    return True


def _compile_canary_matchers(canary_values: list[str] | tuple[str, ...]) -> list[truth.CanaryMatcher]:
    """Compile whitespace-flexible matchers enforcing unified `truth.canary_boundary_ok` numeric/operator boundaries."""
    patterns: list[truth.CanaryMatcher] = []
    seen: set[str] = set()
    for raw in canary_values:
        s = str(raw or "").strip()
        if not s or s == "[redacted]" or truth.is_trivial_scalar_value(s):
            continue
        parts = s.split()
        if not parts:
            continue
        collapsed = " ".join(parts)
        if len(collapsed) < 2:
            continue
        key = collapsed.lower()
        if key in seen:
            continue
        seen.add(key)
        body_rx = r"\s+".join(re.escape(p) for p in parts)
        use_bounds = not truth.is_long_unbounded_identifier(collapsed)
        patterns.append(truth.CanaryMatcher(re.compile(f"(?i){body_rx}"), collapsed, use_bounds))
    return patterns


def _title_reflects_turn(title: str, turn_content: str) -> bool:
    """True if a session title was clearly derived from or contains a significant span of the scrubbed turn."""
    t_norm = " ".join(wording.fold(str(title or "")).split())
    c_norm = " ".join(wording.fold(str(turn_content or "")).split())
    if not t_norm or not c_norm:
        return False
    t_core = t_norm[:-3].rstrip() if t_norm.endswith("...") else t_norm
    if len(t_core) >= 8 and (t_core in c_norm or c_norm in t_core):
        return True
    return False
