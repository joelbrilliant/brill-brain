"""Optional opt-in local semantic verifier and dense fallback plugin for brill-brain.

Design invariants:
- Pure Python stdlib at import time: zero third-party packages are imported unless a
  concrete local backend is explicitly enabled via `[semantic]` in `brain.toml` or
  passed as `semantic_hook=...` to `recall()` / `preview()`.
- Strictly local: never makes non-loopback network calls (`OllamaEmbedder` enforces
  localhost/127.0.0.1 only).
- Strictly downstream of `truth.py` & `gate.py`: this module NEVER queries SQLite,
  never touches trust boundaries, tombstones, temporal validity, or token packing.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from brill_brain import BrillBrainError
from brill_brain.config import SemanticConfig


class SemanticPluginError(BrillBrainError):
    """Raised when an explicitly requested local semantic backend cannot load."""


@dataclass(frozen=True)
class SemanticCandidateScore:
    """Verification output for one (query, candidate_memory) pair."""
    score: float
    span: str = ""


@runtime_checkable
class SemanticHook(Protocol):
    """Pluggable interface consumed inside `gate.evaluate_vault_recall`."""
    tau_veto: float
    tau_rescue: float
    top_k: int

    def has_embedder(self) -> bool: ...
    def has_verifier(self) -> bool: ...

    def rank_candidates(
        self,
        vault_key: str,
        write_seq: int,
        query: str,
        items: list[tuple[str, str]],
        top_k: int,
    ) -> list[str]: ...

    def rank_candidates_scored(
        self,
        vault_key: str,
        write_seq: int,
        query: str,
        items: list[tuple[str, str]],
        top_k: int,
        *,
        cache_tag: str | None = None,
    ) -> list[tuple[str, float]]:
        return []

    def rank_cached_if_hit(
        self,
        vault_key: str,
        write_seq: int,
        query: str,
        top_k: int,
        *,
        cache_tag: str,
    ) -> list[tuple[str, float]] | None:
        if self._embedder is None or not hasattr(self._embedder, "rank_cached_if_hit"):
            return None
        return self._embedder.rank_cached_if_hit(vault_key, write_seq, query, top_k, cache_tag=cache_tag)

    def clear_vault_cache(self, vault_key: str | None = None) -> None:
        return None

    def verify_candidates(
        self,
        query: str,
        docs: list[str],
    ) -> list[SemanticCandidateScore]: ...


class NoOpSemanticHook:
    """Matched no-ML control hook: never discovers, never vetoes, never rescues."""

    def __init__(self, *, tau_veto: float = -0.5, tau_rescue: float = 3.5, top_k: int = 8) -> None:
        self.tau_veto = float(tau_veto)
        self.tau_rescue = float(tau_rescue)
        self.top_k = int(top_k)

    def has_embedder(self) -> bool:
        return False

    def has_verifier(self) -> bool:
        return False

    def rank_candidates(
        self,
        vault_key: str,
        write_seq: int,
        query: str,
        items: list[tuple[str, str]],
        top_k: int,
    ) -> list[str]:
        return []

    def rank_candidates_scored(
        self,
        vault_key: str,
        write_seq: int,
        query: str,
        items: list[tuple[str, str]],
        top_k: int,
        *,
        cache_tag: str | None = None,
    ) -> list[tuple[str, float]]:
        return []

    def rank_cached_if_hit(
        self,
        vault_key: str,
        write_seq: int,
        query: str,
        top_k: int,
        *,
        cache_tag: str,
    ) -> list[tuple[str, float]] | None:
        if self._embedder is None or not hasattr(self._embedder, "rank_cached_if_hit"):
            return None
        return self._embedder.rank_cached_if_hit(vault_key, write_seq, query, top_k, cache_tag=cache_tag)

    def clear_vault_cache(self, vault_key: str | None = None) -> None:
        return None

    def verify_candidates(
        self,
        query: str,
        docs: list[str],
    ) -> list[SemanticCandidateScore]:
        return []


def _resolve_local_model_dir(model_spec: str) -> Path:
    """Resolve an explicit filesystem path or a local HuggingFace cache snapshot (never downloads)."""
    raw = str(model_spec or "").strip()
    if not raw:
        raise SemanticPluginError("semantic model path or local cache repo id is required")
    direct = Path(raw).expanduser()
    if direct.exists():
        return direct.resolve()
    hub = Path.home() / ".cache" / "huggingface" / "hub"
    snap_root = hub / ("models--" + raw.replace("/", "--")) / "snapshots"
    if snap_root.is_dir():
        snaps = sorted(p for p in snap_root.iterdir() if p.is_dir())
        if snaps:
            return snaps[-1].resolve()
    raise SemanticPluginError(
        f"local semantic model not found at {raw!r} (no network downloads performed). "
        "Download once with: python3 -c \"from huggingface_hub import snapshot_download; "
        "snapshot_download('minishlab/potion-base-8M', local_dir='~/Brains/models/potion-base-8M')\" "
        "and set embedder_model = \"~/Brains/models/potion-base-8M\" under [semantic] in brain.toml"
    )


# ---------------------------------------------------------------------------
# Verifiers (SQuAD 2.0 extractive answerability)
# ---------------------------------------------------------------------------


def _load_hf_tokenizer(
    tok_json: Path,
    *,
    max_length: int | None = None,
    pad_token: str | None = None,
) -> Any:
    """Load a HuggingFace tokenizer.json cleanly across both tokenizers 0.x and 1.x (CompiledTokenizer)."""
    import tokenizers

    tok = tokenizers.Tokenizer.from_file(str(tok_json))
    if max_length is not None:
        if hasattr(tok, "enable_truncation"):
            tok.enable_truncation(max_length=max_length)
        elif hasattr(tokenizers, "Truncation"):
            tok.truncation = tokenizers.Truncation(max_length=max_length)
    if pad_token is not None:
        if hasattr(tok, "enable_padding"):
            tok.enable_padding(pad_id=0, pad_token=pad_token)
        elif hasattr(tokenizers, "Padding"):
            tok.padding = tokenizers.Padding(pad_id=0, pad_token=pad_token)
    if hasattr(tok, "compile") and not hasattr(tok, "encode_batch"):
        tok = tok.compile()
    return tok


class OnnxSquad2Verifier:
    """Zero-PyTorch, pure CPU ONNX Runtime SQuAD 2.0 answerability verifier (~34 MB INT8)."""

    def __init__(self, model_dir: str | Path, *, intra_op_threads: int = 4) -> None:
        try:
            import numpy as np
            import onnxruntime as ort
            from tokenizers import Tokenizer
        except ImportError as exc:
            raise SemanticPluginError(
                "onnx_squad2 requires optional extras: pip install 'brill-brain[semantic]' "
                "(onnxruntime, tokenizers, numpy)"
            ) from exc

        root = _resolve_local_model_dir(str(model_dir))
        if root.is_file() and root.suffix == ".onnx":
            onnx_path = root
            tok_dir = root.parent
        else:
            tok_dir = root
            candidates = (
                root / "model_int8.onnx",
                root / "model_quantized.onnx",
                root / "model.onnx",
            )
            onnx_path = next((p for p in candidates if p.is_file()), Path())
            if not onnx_path.is_file():
                raise SemanticPluginError(f"no ONNX model file found in {root}")

        tok_json = tok_dir / "tokenizer.json"
        if not tok_json.is_file():
            raise SemanticPluginError(f"missing tokenizer.json alongside ONNX model in {tok_dir}")

        self._np = np
        self._tok = _load_hf_tokenizer(tok_json, max_length=256, pad_token="[PAD]")

        opts = ort.SessionOptions()
        opts.intra_op_num_threads = max(1, int(intra_op_threads))
        self._sess = ort.InferenceSession(str(onnx_path), opts, providers=["CPUExecutionProvider"])
        self._input_names = {inp.name for inp in self._sess.get_inputs()}

    def verify_batch(self, query: str, docs: list[str]) -> list[SemanticCandidateScore]:
        if not docs:
            return []
        np = self._np
        encs = self._tok.encode_batch([(query, d) for d in docs])
        input_ids = np.asarray([e.ids for e in encs], dtype=np.int64)
        attention_mask = np.asarray([e.attention_mask for e in encs], dtype=np.int64)
        feeds: dict[str, Any] = {
            "input_ids": input_ids,
            "attention_mask": attention_mask,
        }
        if "token_type_ids" in self._input_names:
            feeds["token_type_ids"] = np.asarray([e.type_ids for e in encs], dtype=np.int64)

        starts, ends = self._sess.run(None, feeds)
        results: list[SemanticCandidateScore] = []
        for idx, enc in enumerate(encs):
            s = starts[idx]
            e = ends[idx]
            null_score = float(s[0] + e[0])
            ctx_idx = [i for i, sid in enumerate(enc.sequence_ids) if sid == 1]
            if not ctx_idx:
                results.append(SemanticCandidateScore(score=-20.0, span=""))
                continue
            c0, c1 = ctx_idx[0], ctx_idx[-1] + 1
            sc = s[c0:c1]
            ec = e[c0:c1]
            mat = sc[:, None] + ec[None, :]
            rows, cols = np.triu_indices(len(sc))
            valid = (cols - rows) < 25
            rv, cv = rows[valid], cols[valid]
            vals = mat[rv, cv]
            best_pos = int(np.argmax(vals))
            best_score = float(vals[best_pos])
            bi, bj = c0 + int(rv[best_pos]), c0 + int(cv[best_pos])
            margin = best_score - null_score
            span = self._tok.decode(enc.ids[bi : bj + 1], skip_special_tokens=True).strip()
            if not re.search(r"[A-Za-z0-9]", span):
                margin = min(margin, -5.0)
                span = ""
            results.append(SemanticCandidateScore(score=margin, span=span))
        return results


class TorchSquad2Verifier:
    """Optional PyTorch/Transformers SQuAD 2.0 verifier (e.g., deberta-v3-base-squad2 on MPS/CPU)."""

    def __init__(self, model_spec: str, *, device: str | None = None) -> None:
        try:
            import numpy as np
            import torch
            from transformers import AutoModelForQuestionAnswering, AutoTokenizer
        except ImportError as exc:
            raise SemanticPluginError("torch_squad2 requires torch and transformers") from exc

        snap = _resolve_local_model_dir(model_spec)
        if device is None:
            device = "mps" if torch.backends.mps.is_available() else "cpu"
        self._np = np
        self._torch = torch
        self._device = device
        self._tok = AutoTokenizer.from_pretrained(str(snap), local_files_only=True)
        self._model = AutoModelForQuestionAnswering.from_pretrained(
            str(snap), local_files_only=True
        ).to(device).eval()

    def verify_batch(self, query: str, docs: list[str]) -> list[SemanticCandidateScore]:
        if not docs:
            return []
        np = self._np
        torch = self._torch
        enc = self._tok(
            [query] * len(docs),
            docs,
            padding=True,
            truncation=True,
            max_length=256,
            return_tensors="pt",
        )
        inp = {k: v.to(self._device) for k, v in enc.items()}
        with torch.no_grad():
            out = self._model(**inp)
        starts = out.start_logits.float().cpu().numpy()
        ends = out.end_logits.float().cpu().numpy()
        input_ids = enc["input_ids"].numpy()

        results: list[SemanticCandidateScore] = []
        for idx in range(len(docs)):
            s = starts[idx]
            e = ends[idx]
            null_score = float(s[0] + e[0])
            ctx_idx = [i for i, sid in enumerate(enc.sequence_ids(idx)) if sid == 1]
            if not ctx_idx:
                results.append(SemanticCandidateScore(score=-20.0, span=""))
                continue
            c0, c1 = ctx_idx[0], ctx_idx[-1] + 1
            sc = s[c0:c1]
            ec = e[c0:c1]
            mat = sc[:, None] + ec[None, :]
            rows, cols = np.triu_indices(len(sc))
            valid = (cols - rows) < 25
            rv, cv = rows[valid], cols[valid]
            vals = mat[rv, cv]
            best_pos = int(np.argmax(vals))
            best_score = float(vals[best_pos])
            bi, bj = c0 + int(rv[best_pos]), c0 + int(cv[best_pos])
            margin = best_score - null_score
            span = self._tok.decode(input_ids[idx][bi : bj + 1], skip_special_tokens=True).strip()
            if not re.search(r"[A-Za-z0-9]", span):
                margin = min(margin, -5.0)
                span = ""
            results.append(SemanticCandidateScore(score=margin, span=span))
        return results


# ---------------------------------------------------------------------------
# Dense Embedders (Stage 1.5 fallback on large vaults, strictly post-truth.py!)
# ---------------------------------------------------------------------------


def _items_cache_digest(items: list[tuple[str, str]]) -> str:
    """Content-sensitive digest so expired fact overrides invalidate cached document embeddings."""
    h = hashlib.sha256()
    for cid, text in items:
        h.update(cid.encode("utf-8", errors="replace"))
        h.update(b"\x1f")
        h.update(text.encode("utf-8", errors="replace"))
        h.update(b"\x00")
    return h.hexdigest()


class PotionEmbedder:
    """30.9 MB static Model2Vec CPU embedder (safetensors + tokenizers + numpy, <0.3 ms)."""

    def __init__(self, model_spec: str = "minishlab/potion-base-8M") -> None:
        try:
            import numpy as np
            from safetensors import safe_open
            from tokenizers import Tokenizer
        except ImportError as exc:
            raise SemanticPluginError("potion embedder requires safetensors, tokenizers, and numpy") from exc

        root = _resolve_local_model_dir(model_spec or "minishlab/potion-base-8M")
        self._np = np
        self._tok = _load_hf_tokenizer(root / "tokenizer.json")
        with safe_open(str(root / "model.safetensors"), framework="numpy") as fh:
            self._emb = fh.get_tensor("embeddings").astype(np.float32, copy=False)
        self._dim = int(self._emb.shape[1])
        self._lock = threading.Lock()
        self._cache: dict[tuple[str, int, str], tuple[list[str], Any]] = {}
        self._adapter_cache: dict[str, tuple[int, int, Any]] = {}
        self._cache_epoch = 0

    def _adapter_workspace_valid(self, vault_dir: Path, adapter_sha256: str) -> bool:
        """Verify `potion_adapter.npy` digest still matches the vault's live workspace boundary configuration."""
        try:
            from brill_brain.config import load_config

            cfg = load_config(vault_dir)
            cur_sig = json.dumps(
                {
                    "adapter_sha256": str(adapter_sha256),
                    "scope": str(getattr(cfg, "scope", "shared") or "shared"),
                    "include": list(cfg.sessions.include_cwd_prefixes or ()),
                    "exclude": list(cfg.sessions.exclude_cwd_prefixes or ()),
                },
                sort_keys=True,
            )
        except Exception:
            return False
        sess_db = vault_dir / "sessions.sqlite3"
        stored_sig: str | None = None
        if sess_db.is_file() and not sess_db.is_symlink():
            import sqlite3

            try:
                con = sqlite3.connect(f"{sess_db.resolve().as_uri()}?mode=ro", uri=True, timeout=1.0)
                try:
                    row = con.execute(
                        "SELECT value FROM maintenance_state WHERE key = 'potion_adapter_ws_sig'"
                    ).fetchone()
                    if row is not None:
                        stored_sig = str(row[0] or "")
                finally:
                    con.close()
            except sqlite3.Error:
                return False
        # Require exact persisted metadata binding (adapter SHA-256 + workspace policy) so pre-training
        # archive snapshots or unmanaged files never silently inject stale weights.
        return stored_sig is not None and stored_sig == cur_sig

    def _load_vault_adapter(self, vault_key: str) -> Any | None:
        """Load optional vault-local `potion_adapter.npy` strictly for this vault (never cross-vault)."""
        if not vault_key or not vault_key.startswith("sessions:"):
            return None
        vault_dir_raw = vault_key[len("sessions:") :]
        if not vault_dir_raw:
            return None
        adapter_cache = getattr(self, "_adapter_cache", None)
        vault_dir = Path(vault_dir_raw)
        adapter_file = vault_dir / "potion_adapter.npy"
        toml_file = vault_dir / "brain.toml"
        sess_db = vault_dir / "sessions.sqlite3"
        try:
            if adapter_file.is_symlink() or not adapter_file.is_file():
                if adapter_cache is not None:
                    with self._lock:
                        adapter_cache.pop(vault_dir_raw, None)
                return None
            st = adapter_file.stat()
            if toml_file.is_symlink() or sess_db.is_symlink():
                return None
            toml_digest = hashlib.sha256(toml_file.read_bytes()).hexdigest() if toml_file.is_file() else ""
            sst = sess_db.stat() if sess_db.is_file() else None
            sess_sig = (sst.st_dev, sst.st_ino, sst.st_mtime_ns, sst.st_size) if sst is not None else (-1, -1, -1, -1)
        except OSError:
            return None
        cache_key_meta = (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size, toml_digest, sess_sig)
        cached = None
        if adapter_cache is not None:
            with self._lock:
                cached = adapter_cache.get(vault_dir_raw)
        if cached is not None and cached[0] == cache_key_meta:
            return cached[1]
        try:
            adapter_sha256 = hashlib.sha256(adapter_file.read_bytes()).hexdigest()
        except OSError:
            return None
        if not self._adapter_workspace_valid(vault_dir, adapter_sha256):
            if adapter_cache is not None:
                with self._lock:
                    adapter_cache.pop(vault_dir_raw, None)
            return None
        np = self._np
        try:
            mat = np.load(str(adapter_file), allow_pickle=False)
            if (
                not isinstance(mat, np.ndarray)
                or mat.dtype != np.float32
                or mat.ndim != 2
                or mat.shape != (self._dim, self._dim)
            ):
                return None
            if not bool(np.isfinite(mat).all()):
                return None
            mat_f32 = mat
        except Exception:
            return None
        if adapter_cache is not None:
            with self._lock:
                if len(adapter_cache) >= 32:
                    adapter_cache.clear()
                adapter_cache[vault_dir_raw] = (cache_key_meta, mat_f32)
        return mat_f32

    def _encode_one(self, text: str) -> Any:
        np = self._np
        ids = self._tok.encode(str(text or ""), add_special_tokens=False).ids
        if not ids:
            return np.zeros(self._dim, dtype=np.float32)
        vec = self._emb[ids].mean(axis=0)
        norm = float(np.linalg.norm(vec))
        return vec / norm if norm > 1e-12 else vec

    def _encode_batch(self, texts: list[str]) -> Any:
        np = self._np
        out = np.zeros((len(texts), self._dim), dtype=np.float32)
        emb = self._emb
        add_reduce = np.add.reduce
        for idx, enc in enumerate(self._tok.encode_batch([str(t or "") for t in texts], add_special_tokens=False)):
            ids = enc.ids
            if ids:
                add_reduce(emb[ids], axis=0, out=out[idx])
        norms = np.linalg.norm(out, axis=1, keepdims=True)
        np.divide(out, norms, out=out, where=norms > 1e-12)
        return out

    def _score_matrix(
        self,
        vault_key: str,
        query: str,
        ids: list[str],
        mat: Any,
        top_k: int,
    ) -> list[tuple[str, float]]:
        np = self._np
        qv = self._encode_one(query)
        adapter_W = self._load_vault_adapter(vault_key)
        if adapter_W is not None:
            proj = qv @ adapter_W
            pnorm = float(np.linalg.norm(proj))
            if pnorm > 1e-12:
                qv = proj / pnorm
        sims = mat @ qv
        if top_k < len(sims) and hasattr(np, "argpartition"):
            part = np.argpartition(-sims, top_k - 1)[:top_k]
            order = sorted((int(i) for i in part), key=lambda idx: (-float(sims[idx]), idx))
        else:
            order = [int(i) for i in np.argsort(-sims)[:top_k]]
        return [(ids[i], float(sims[i])) for i in order]

    def rank_cached_if_hit(
        self,
        vault_key: str,
        write_seq: int,
        query: str,
        top_k: int,
        *,
        cache_tag: str,
    ) -> list[tuple[str, float]] | None:
        """Score directly against the cached matrix on exact key match without rebuilding item payloads."""
        if top_k <= 0 or not cache_tag:
            return None
        ckey = (vault_key, write_seq, cache_tag)
        with self._lock:
            cached = self._cache.get(ckey)
        if cached is None:
            return None
        ids, mat = cached
        if not ids:
            return []
        return self._score_matrix(vault_key, query, ids, mat, min(top_k, len(ids)))

    def rank_scored(
        self,
        vault_key: str,
        write_seq: int,
        query: str,
        items: list[tuple[str, str]],
        top_k: int,
        *,
        cache_tag: str | None = None,
    ) -> list[tuple[str, float]]:
        if not items or top_k <= 0:
            return []
        ids = [it[0] for it in items]
        digest = cache_tag if cache_tag is not None else _items_cache_digest(items)
        ckey = (vault_key, write_seq, digest)
        with self._lock:
            epoch = self._cache_epoch
            cached = self._cache.get(ckey)
        if cached is not None and cached[0] == ids:
            mat = cached[1]
        else:
            mat = self._encode_batch([it[1] for it in items])
            with self._lock:
                if self._cache_epoch == epoch:
                    if len(self._cache) >= 16:
                        self._cache.clear()
                    self._cache[ckey] = (ids, mat)
        return self._score_matrix(vault_key, query, ids, mat, min(top_k, len(ids)))

    def rank(
        self,
        vault_key: str,
        write_seq: int,
        query: str,
        items: list[tuple[str, str]],
        top_k: int,
    ) -> list[str]:
        return [cid for cid, _ in self.rank_scored(vault_key, write_seq, query, items, top_k)]

    def clear_vault_cache(self, vault_key: str | None = None) -> None:
        adapter_cache = getattr(self, "_adapter_cache", None)
        with self._lock:
            self._cache_epoch += 1
            if vault_key is None:
                self._cache.clear()
                if adapter_cache is not None:
                    adapter_cache.clear()
            else:
                prefix = f"{vault_key}:"
                for k in [key for key in self._cache if key[0] == vault_key or key[0].startswith(prefix)]:
                    self._cache.pop(k, None)
                if adapter_cache is not None:
                    if vault_key.startswith("sessions:"):
                        adapter_cache.pop(vault_key[len("sessions:") :], None)
                    else:
                        adapter_cache.pop(vault_key, None)


class OllamaEmbedder:
    """Pure Python stdlib local Ollama `/api/embed` client (loopback-only, zero extra deps)."""

    def __init__(
        self,
        model_name: str = "nomic-embed-text",
        *,
        base_url: str = "http://127.0.0.1:11434",
        timeout_s: float = 5.0,
    ) -> None:
        clean_url = str(base_url or "http://127.0.0.1:11434").rstrip("/")
        if not re.match(r"^https?://(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:/.*)?$", clean_url, re.I):
            raise SemanticPluginError("OllamaEmbedder only permits localhost/127.0.0.1 URLs")
        self._endpoint = f"{clean_url}/api/embed"
        self._model = str(model_name or "nomic-embed-text").strip()
        self._timeout_s = float(timeout_s)
        self._lock = threading.Lock()
        self._cache: dict[tuple[str, int, str], tuple[list[str], list[list[float]]]] = {}
        self._cache_epoch = 0

    def _embed_texts(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        import urllib.error
        import urllib.request

        payload = json.dumps({"model": self._model, "input": texts}).encode("utf-8")
        req = urllib.request.Request(
            self._endpoint,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout_s) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            raise SemanticPluginError(f"local Ollama embed request failed: {exc}") from exc
        embs = data.get("embeddings")
        if not isinstance(embs, list) or len(embs) != len(texts):
            raise SemanticPluginError("unexpected Ollama /api/embed response shape")
        normed: list[list[float]] = []
        for raw in embs:
            vec = [float(x) for x in raw]
            mag = math.sqrt(sum(x * x for x in vec))
            normed.append([x / mag for x in vec] if mag > 1e-12 else vec)
        return normed

    def rank_scored(
        self,
        vault_key: str,
        write_seq: int,
        query: str,
        items: list[tuple[str, str]],
        top_k: int,
        *,
        cache_tag: str | None = None,
    ) -> list[tuple[str, float]]:
        if not items or top_k <= 0:
            return []
        ids = [it[0] for it in items]
        digest = cache_tag if cache_tag is not None else _items_cache_digest(items)
        ckey = (vault_key, write_seq, digest)
        with self._lock:
            epoch = self._cache_epoch
            cached = self._cache.get(ckey)
        if cached is not None and cached[0] == ids:
            doc_vecs = cached[1]
        else:
            doc_vecs = []
            for start in range(0, len(items), 64):
                chunk = [it[1] for it in items[start : start + 64]]
                doc_vecs.extend(self._embed_texts(chunk))
            with self._lock:
                if self._cache_epoch == epoch:
                    if len(self._cache) >= 8:
                        self._cache.clear()
                    self._cache[ckey] = (ids, doc_vecs)
        q_vec = self._embed_texts([query])[0]
        scored = [
            (sum(a * b for a, b in zip(q_vec, d_vec)), cid)
            for cid, d_vec in zip(ids, doc_vecs)
        ]
        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [(cid, float(sc)) for sc, cid in scored[:top_k]]

    def rank(
        self,
        vault_key: str,
        write_seq: int,
        query: str,
        items: list[tuple[str, str]],
        top_k: int,
    ) -> list[str]:
        return [cid for cid, _ in self.rank_scored(vault_key, write_seq, query, items, top_k)]

    def clear_vault_cache(self, vault_key: str | None = None) -> None:
        with self._lock:
            self._cache_epoch += 1
            if vault_key is None:
                self._cache.clear()
            else:
                prefix = f"{vault_key}:"
                for k in [key for key in self._cache if key[0] == vault_key or key[0].startswith(prefix)]:
                    self._cache.pop(k, None)


class ConfiguredSemanticHook:
    """Combines an optional Stage-1.5 dense embedder and an optional Stage-2 verifier."""

    def __init__(
        self,
        *,
        verifier: Any = None,
        embedder: Any = None,
        tau_veto: float = -0.5,
        tau_rescue: float = 3.5,
        top_k: int = 8,
    ) -> None:
        if isinstance(tau_veto, bool) or isinstance(tau_rescue, bool) or isinstance(top_k, bool):
            raise ValueError("semantic hook thresholds and top_k must not be booleans")
        if not isinstance(top_k, int):
            raise ValueError("semantic hook top_k must be an integer")
        try:
            tv = float(tau_veto)
            tr = float(tau_rescue)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError(f"semantic hook thresholds must be finite numbers: {exc}") from exc
        if not math.isfinite(tv) or not math.isfinite(tr):
            raise ValueError("semantic hook tau_veto and tau_rescue must be finite numbers")
        if top_k < 1:
            raise ValueError("semantic hook top_k must be >= 1")
        self._verifier = verifier
        self._embedder = embedder
        self.tau_veto = tv
        self.tau_rescue = tr
        self.top_k = int(top_k)

    def has_embedder(self) -> bool:
        return self._embedder is not None

    def has_verifier(self) -> bool:
        return self._verifier is not None

    def rank_candidates(
        self,
        vault_key: str,
        write_seq: int,
        query: str,
        items: list[tuple[str, str]],
        top_k: int,
    ) -> list[str]:
        if self._embedder is None:
            return []
        return self._embedder.rank(vault_key, write_seq, query, items, top_k)

    def rank_candidates_scored(
        self,
        vault_key: str,
        write_seq: int,
        query: str,
        items: list[tuple[str, str]],
        top_k: int,
        *,
        cache_tag: str | None = None,
    ) -> list[tuple[str, float | None]]:
        if self._embedder is None:
            return []
        if hasattr(self._embedder, "rank_scored"):
            return self._embedder.rank_scored(vault_key, write_seq, query, items, top_k, cache_tag=cache_tag)
        ranked_ids = self._embedder.rank(vault_key, write_seq, query, items, top_k)
        return [(cid, None) for cid in ranked_ids]

    def rank_cached_if_hit(
        self,
        vault_key: str,
        write_seq: int,
        query: str,
        top_k: int,
        *,
        cache_tag: str,
    ) -> list[tuple[str, float]] | None:
        if self._embedder is None or not hasattr(self._embedder, "rank_cached_if_hit"):
            return None
        return self._embedder.rank_cached_if_hit(vault_key, write_seq, query, top_k, cache_tag=cache_tag)

    def clear_vault_cache(self, vault_key: str | None = None) -> None:
        if self._embedder is not None and hasattr(self._embedder, "clear_vault_cache"):
            self._embedder.clear_vault_cache(vault_key)

    def verify_candidates(
        self,
        query: str,
        docs: list[str],
    ) -> list[SemanticCandidateScore]:
        if self._verifier is None:
            return []
        return self._verifier.verify_batch(query, docs)


_HOOK_CACHE_LOCK = threading.Lock()
_HOOK_CACHE: dict[tuple[SemanticConfig, bool, bool], ConfiguredSemanticHook] = {}


def clear_semantic_cache(vault_key: str | None = None) -> None:
    with _HOOK_CACHE_LOCK:
        if vault_key is None:
            for hook in _HOOK_CACHE.values():
                hook.clear_vault_cache(None)
            _HOOK_CACHE.clear()
        else:
            for hook in _HOOK_CACHE.values():
                hook.clear_vault_cache(vault_key)


def load_semantic_hook(
    cfg: SemanticConfig,
    *,
    load_embedder: bool = True,
    load_verifier: bool = True,
) -> ConfiguredSemanticHook | None:
    """Instantiate (and cache) the configured local semantic hook, or return None if disabled."""
    if not cfg.enabled:
        return None
    want_verifier = bool(load_verifier and cfg.verifier != "none")
    want_embedder = bool(load_embedder and cfg.embedder != "none")
    if not want_verifier and not want_embedder:
        return None
    ckey = (cfg, want_embedder, want_verifier)
    with _HOOK_CACHE_LOCK:
        cached = _HOOK_CACHE.get(ckey)
    if cached is not None:
        return cached

    verifier: Any = None
    if want_verifier:
        if cfg.verifier == "onnx_squad2":
            verifier = OnnxSquad2Verifier(cfg.verifier_model)
        elif cfg.verifier == "torch_squad2":
            verifier = TorchSquad2Verifier(cfg.verifier_model)

    embedder: Any = None
    if want_embedder:
        if cfg.embedder == "potion":
            embedder = PotionEmbedder(cfg.embedder_model or "minishlab/potion-base-8M")
        elif cfg.embedder == "ollama":
            embedder = OllamaEmbedder(cfg.embedder_model or "nomic-embed-text", base_url=cfg.ollama_url)

    hook = ConfiguredSemanticHook(
        verifier=verifier,
        embedder=embedder,
        tau_veto=cfg.tau_veto,
        tau_rescue=cfg.tau_rescue,
        top_k=cfg.top_k,
    )
    with _HOOK_CACHE_LOCK:
        _HOOK_CACHE[ckey] = hook
    return hook
