# brill-brain v1.0 Benchmarks

Every result below was measured on local hardware with zero network access during evaluation (`sandbox-exec` offline verification) and zero private or employer data. There is no combined score across tracks because retrieval recall, precision/silence, and physical erasure measure different failure modes.

## Summary

- **LongMemEval-S session retrieval (470 answerable questions):** `brill-brain v1.0.1` with optional local `potion-base-8M` (~30.9 MB CPU model) reached **90.4% `all@5` / 95.3% `all@10` / 98.3% `any@5`**, up from **80.6%** in `v0.3.6` (`48-2`, paired exact McNemar `p = 2.27e-12`) and ahead of MemPalace 3.12.1 (`86.8%`, `25-8`, `p = 0.0046`) while matching `bge-small` + BM25 Hybrid RAG (`89.6%`, `p = 0.62`) at one quarter the model size. Zero-ML FTS5 alone rose from `80.6%` to **83.8%** (`p = 0.0026`).
- **Fresh 72-case held-out gate test (truth, expiry, erasure, traps, silence):** `brill-brain v1.0` scored **65/72 (90.3%)** (`33/36` active, `32/36` silence, `39` wasted silence tokens) against space-filtered `bge-small` + BM25 Hybrid RAG at **12/72** raw top-3/top-5 (`p = 2.30e-14`), **24/72** with clean upsert (`p = 5.89e-11`), and **28/72** with clean upsert plus a 0.55 cosine cutoff (`p = 7.84e-10`).
- **Raw-byte physical erasure on disk (20 unique canaries + 80 ordinary fillers):** `brill-brain v1.0.1` left **0/20** surviving canaries on disk and **0/20** search hits while keeping **80/80** ordinary items across both linked promoted turns and `--everywhere` (`--purge-sessions matching`). In the same test, Chroma 1.5.9 (100 records), Mem0 OSS 2.2.1, and MemPalace 3.12.1 left **20/20** canaries in raw disk bytes even after vendor cleanup commands.
- **Fixed MCP context overhead (`o200k_base`):** Preloading all 9 `brill-brain v1.0.1` MCP tools and instructions costs **1,491 tokens** per request (`1,177` schema + `314` instructions), compared with **7,883 tokens** for MemPalace 3.12.1 (47 tools).

---

## Track 1: LongMemEval-S Retrieval (470 Answerable + 30 Unanswerable)

`all@k` requires every session needed to answer the question to appear in the top `k` results. It is the primary metric (`any@5` is shown as a footnote because plain BM25 already reaches 96.2%). Brackets show 95% bootstrap confidence intervals where recorded in the offline baseline run.

| System | `all@5` | `all@10` | `any@5` | Model size | Warm query p50 |
| --- | ---: | ---: | ---: | ---: | ---: |
| `brill-brain v0.3.6` (FTS5 shipped) | 80.6% (77.0-84.0) | 90.0% | 96.2% | 0 MB | 90 ms |
| BM25 over sessions | 83.6% (80.2-86.8) | 90.0% | 96.2% | 0 MB | 0.63 ms |
| `brill-brain v1.0.1` (FTS5 only, zero ML) | **83.8%** | 92.6% | 97.2% | 0 MB | - |
| MemPalace 3.12.1 (raw benchmark script) | 85.7% (82.6-88.7) | 93.4% | 96.6% | 79 MB | - |
| MemPalace 3.12.1 (product sweep + search) | 86.8% (83.6-89.8) | 94.9% | 98.1% | 79 MB | 21 ms |
| Hybrid RAG (`bge-small` + BM25, RRF) | 89.6% (86.8-92.1) | 95.1% | 98.1% | 133 MB | 4.98 ms |
| **`brill-brain v1.0.1` + `potion-base-8M` (shipped)** | **90.4%** | **95.3%** | **98.3%** | **30.9 MB** | **~0.4 ms model** |
| `bge-small` best turn per session | 91.7% (89.1-94.0) | 96.6% | 98.5% | 133 MB | 5.59 ms |

### Paired Exact McNemar Tests on `all@5` (`n = 470`)

| Comparison | First only | Second only | Exact McNemar `p` |
| --- | ---: | ---: | ---: |
| `brill-brain v1.0.1` FTS5 vs `v0.3.6` FTS5 | 19 | 4 | `0.0026` |
| `brill-brain v1.0.1` + `potion` vs `v0.3.6` FTS5 | 48 | 2 | `2.27e-12` |
| `brill-brain v1.0.1` + `potion` vs MemPalace 3.12.1 product | 25 | 8 | `0.0046` |
| `brill-brain v1.0.1` + `potion` vs Hybrid RAG (`bge-small` + BM25) | 20 | 16 | `0.618` |

### `all@5` Breakdown by Question Type

| System | knowledge-update (`n=72`) | multi-session (`n=121`) | single-assistant (`n=56`) | single-preference (`n=30`) | single-user (`n=64`) | temporal (`n=127`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `brill-brain v0.3.6` (FTS5) | 94.4% | 71.9% | 98.2% | 80.0% | 95.3% | 66.1% |
| `brill-brain v1.0.1` (FTS5) | 95.8% | 71.1% | 100.0% | 86.7% | 95.3% | 75.6% |
| **`brill-brain v1.0.1` + `potion`** | **97.2%** | **85.1%** | **100.0%** | **90.0%** | **100.0%** | **82.7%** |
| MemPalace 3.12.1 (product) | 98.6% | 73.6% | 100.0% | 86.7% | 100.0% | 80.3% |
| Hybrid RAG (`bge-small` + BM25) | 98.6% | 80.2% | 98.2% | 93.3% | 98.4% | 84.3% |

**Honest gap on the 30 unanswerable LongMemEval-S questions:** Every session-search retriever (`brill-brain` session search, BM25, MemPalace, `bge-small`, and Hybrid RAG) returned results on `0/30` abstentions because `search_sessions` is a pull-only archive lookup rather than an automatic per-turn injector. Automatic silence belongs to the ledger recall gate in Track 2.

---

## Track 2: Gate Precision, Temporal Truth, and Verifiable Silence

### A. PrecisionMemBench (Upstream Unmodified Harness)

Read **active passes** alongside **total passes** because turning memory off passes `34/77` total cases (`0/43` active) by staying silent on every negative.

| System | Single-turn active (`n=43`) | Single-turn total (`n=77`) | Silence kept (`n=32`) | Wasted silence tokens | Session turns (`n=12`) | Session drift |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Memory off (control) | 0/43 | 34/77 | 32/32 | 0 | 1/12 | 0.00 |
| `brill-brain v1.0` gated recall | **6/43** | **33/77** | **25/32** | **400** | **3/12 (2/11 active)** | **0.00** |
| `brill-brain` wider `search` fallback | **8/43** | 27/77 | 17/32 | 1,176 | 1/12 | 0.62 |
| BM25 (top 5) | 4/43 | 19/77 | 13/32 | 2,530 | 0/12 | 0.78 |
| Hybrid RAG (`bge-small` + BM25, top 5) | 0/43 | 11/77 | 9/32 | 4,419 | 0/12 | 0.74 |
| Mem0 OSS 2.2.1 (`infer=False`, Ollama) | 0/43 | 11/77 | 9/32 | 16,067 | 0/12 | 0.93 |

Paired exact McNemar on single-turn total passes (`n=77`): `brill-brain` gated recall beat both Hybrid RAG top-5 and Mem0 OSS `22-0` (`p = 4.8e-7`). Gated recall intentionally trades low active recall (`0.18`) for zero session drift (`0.00`), relying on pull-only `search` and `sessions_query` when an agent wants broader recall.

### B. Fresh 72-Case Held-Out Gate Kill Test

To test whether the structured SQLite truth gate beats space-filtered Hybrid RAG (`bge-small` + BM25) on temporal overrides, supersession, erasure, wrong-entity traps, and mechanical silence without penalising RAG for extra items, we ran 72 fresh held-out cases (`6` categories x `12` cases, zero overlap with PrecisionMemBench or unit tests):

| System | Total (`n=72`) | Active (`n=36`) | Silence (`n=36`) | Wasted silence tokens | Answerable | Superseded | Expired override | Forgotten | Wrong-entity trap | Utility silence | Exact McNemar `p` vs `brill-brain` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`brill-brain v1.0` gate** | **65/72 (90.3%)** | **33/36** | **32/36** | **39** | 10/12 | **12/12** | **11/12** | **10/12** | **10/12** | **12/12** | ref |
| Hybrid RAG (clean upsert + cos 0.55) | 28/72 (38.9%) | 24/36 | 4/36 | 463 | 12/12 | 12/12 | 0/12 | 0/12 | 0/12 | 4/12 | `7.84e-10` |
| Hybrid RAG (clean upsert, top 3) | 24/72 (33.3%) | 24/36 | 0/36 | 583 | 12/12 | 12/12 | 0/12 | 0/12 | 0/12 | 0/12 | `5.89e-11` |
| Hybrid RAG (raw, top 3) | 12/72 (16.7%) | 12/36 | 0/36 | 577 | 12/12 | 0/12 | 0/12 | 0/12 | 0/12 | 0/12 | `2.30e-14` |
| Hybrid RAG (raw, top 5) | 12/72 (16.7%) | 12/36 | 0/36 | 912 | 12/12 | 0/12 | 0/12 | 0/12 | 0/12 | 0/12 | `2.30e-14` |

Hybrid RAG matched or beat `brill-brain` on plain answerable lookups (`12/12` vs `10/12`) because embeddings bridge paraphrases effortlessly, while failing completely on expired overrides (`0/12`), forgotten truth (`0/12`), and wrong-entity traps (`0/12`).

---

## Track 3: Raw-Byte Physical Erasure on Disk and Fixed MCP Overhead

Each store held 20 unique canary records mixed with 80 ordinary records. Every canary was deleted through the store's public API, the process exited cleanly, and every file left on disk was scanned for raw UTF-8 canary bytes.

| Store | After public delete | After vendor cleanup | Plaintext bytes left after delete | Ordinary records kept |
| --- | --- | --- | ---: | ---: |
| `brill-brain v0.3.6` ledger only | **0/20 survive** | n/a | 0 | 80/80 |
| `brill-brain v0.3.6` fact also in archived chat | 20/20 survive (72 copies in `sessions.sqlite3`) | n/a | 1,872 | ledger 80, sessions 100 |
| **`brill-brain v1.0.1` linked fact + archived chat** | **0/20 survive** (`verified_zero_bytes=True`) | none needed | **0** | **80/80** |
| **`brill-brain v1.0.1` `--everywhere` (unlinked chat)** | **0/20 survive** (`verified_zero_bytes=True`) | none needed | **0** | **80/80** |
| Chroma 1.5.9 (`PersistentClient`, 100 records) | 20/20 survive (136 copies) | 20/20 survive (`chroma vacuum`) | 3,264 | 80/80 |
| Chroma 1.5.9 (1,220 records, synced HNSW) | 20/20 survive (112 copies) | 0/20 survive (`chroma vacuum`) | 2,688 | 1,200/1,200 |
| Mem0 OSS 2.2.1 (local Qdrant) | 20/20 survive (94 copies) | 20/20 survive (`Memory.reset()` in `history.db`) | 2,256 | 0/80 |
| MemPalace 3.12.1 (default Chroma) | 20/20 survive (135 copies) | 20/20 survive (`mempalace repair --yes`) | 3,240 | 80/80 |

Zero survivors in 20 trials bounds the true single-trial survival rate below 13.9% (95% confidence). Erasure proof applies to the vault's own files (`brain.sqlite3`, `sessions.sqlite3`, WAL/SHM, and `OVERVIEW.md`); external harness logs, prior backups, and SSD wear-levelling are outside single-vault scope.

### Fixed MCP Context Cost (`o200k_base`)

Tokens sent on every request when a harness preloads all MCP tool definitions and server instructions before any memory is recalled:

| MCP server | Tools | Tool schemas | Instructions | Total tokens |
| --- | ---: | ---: | ---: | ---: |
| `brill-brain v1.0.1` | 9 | 1,177 | 314 | **1,491** |
| `brill-brain v0.3.6` | 9 | 1,141 | 351 | 1,492 |
| MemPalace 3.12.1 (default full set) | 47 | 7,883 | 0 | 7,883 |

---

## Track 4: Local LLM Extraction Cost vs Zero-LLM Ingestion

Measured on Apple M3 Ultra (96 GB) running `qwen3.8:27b-q4_K_M` locally via Ollama:

- **Mem0 default LLM extraction:** `81.4 seconds` per session (`5` sessions, `0` errors). At `47.7` sessions per LongMemEval-S question, ingesting 120 questions takes roughly **129 hours** of GPU/unified-memory compute.
- **`brill-brain` zero-LLM session archive ingest:** `~122 ms` median per 490-message haystack (`~233 ms` with `potion-base-8M` pre-encoding), zero LLM calls.

---

## Reproducibility and Audit Trail

- **Offline reproducibility check:** Re-running the full baseline harness from empty stores with OS network sandboxing matched **14 of 16** deterministic outputs SHA-256 bit-for-bit (every `brill-brain`, BM25, `bge-small`, Hybrid RAG, Mem0, and memory-off output). Only Chroma HNSW tie ordering on MemPalace varied across runs while preserving identical `86.8%` `all@5`.
- **What we retired before v1.0:**
  - During the 1 January 2027 audit, we discovered that earlier synthetic suites (`dev-60` and `holdout-100`) had synonym leakage and opened all four synthetic suites permanently rather than claiming them as blind.
  - We retired automatic `semantic_rescue` from `gate.py` in v1.0 after micro-experiments showed automatic dense rescue hurt unanswerable abstention (`12/60` false injections on adversarial negatives). Dense embeddings stay strictly in session search and optional opt-in recall verification.
- **Per-user `potion-base-8M` fine-tuning benchmarks:** See [docs/PER-USER-ADAPTATION.md](PER-USER-ADAPTATION.md) for full results on unsupervised vault-local IDF (did not beat shipped v1.0.1) vs a 256 KiB pure-NumPy per-user query adapter (`+15.0pp` hit@1 on personal jargon, 61 ms CPU train, 54 ms erasure rebuild).
