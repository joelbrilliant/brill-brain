# Per-User Adaptation for Local `potion-base-8M`

`brill-brain` ships with zero ML dependencies by default. When you opt into `[semantic]` with `minishlab/potion-base-8M` (~30.9 MB on disk), you get local CPU hybrid session search that lifts LongMemEval-S `all@5` from `83.8%` (FTS5) to `90.4%`.

Because `potion-base-8M` is a **static Model2Vec lookup table** (`vocab x 256` float32, no transformer layers), every user who installs `brill-brain` can adapt it locally on CPU in **~60 milliseconds using pure NumPy** (no PyTorch, no GPU, no cloud fine-tuning).

This guide documents what we tested, what did and did not improve real production `search_sessions()`, how to keep physical erasure intact, and how to reproduce the experiment yourself.

---

## Why a `256 x 256` Residual Adapter Beats Fine-Tuning Base Weights

Never fine-tune the shared `potion-base-8M` weights directly on a user's personal chats:
1. **Erasure leaks:** Training base token embeddings directly bakes forgotten phrases into shared model weights that survive `brill-brain forget`.
2. **Overfitting and drift:** Updating the vocabulary table on a small personal vault can distort everyday English meanings.

Instead, keep `potion-base-8M` **frozen and immutable**, and learn a tiny vault-local **`256 x 256` float32 residual query projection** (`262,272` bytes = `256 KiB` as a `.npy` file):

```text
q_adapted = normalize(q_base @ W),    where W = I + delta_W
```

- Trained with InfoNCE contrastive loss + L2 regularisation pulling `W` back toward the identity matrix `I` (`l2 * (W - I)`).
- Only transforms the **query vector** (`<0.01 ms` matvec at query time), so cached document/session embeddings do not need to be re-encoded.
- Lives strictly as a **derived cache** inside one vault (`potion_adapter.npy`). Whenever `brill-brain forget` runs, delete the adapter file or rebuild it from remaining live non-forgotten pairs in **~54 ms**, guaranteeing zero forgotten signal remains in weights.

---

## Benchmark Findings (What Worked vs What Didn't)

Every number below runs through `brill-brain v1.0.1`'s real production `search_sessions()` pipeline (SQLite FTS5 + `potion-base-8M` per-message dense scoring + RRF `k=60`).

### 1. Single-User Personal Jargon & Codenames (100 Sessions, 40 Sealed Unseen Paraphrases)

Simulates one user with 20 personal codenames, nicknames, and internal shorthand mixed with 80 generic distractor sessions. Trained on 60 past queries (3 per concept), evaluated on 40 brand-new unseen paraphrase queries with zero codename overlap:

| Method | Held-out `hit@1` (`n=40`) | Held-out `hit@5` (`n=40`) | CPU train time | Adapter size | Exact McNemar `p` (`hit@1` vs base) |
| --- | ---: | ---: | ---: | ---: | ---: |
| FTS5 only (zero ML) | 28/40 (70.0%) | 31/40 (77.5%) | 0 ms | 0 B | - |
| `brill-brain v1.0.1` + frozen `potion-base-8M` | 31/40 (77.5%) | 37/40 (92.5%) | 0 ms | 0 B | ref |
| **Per-user `256 KiB` adapter (`l2=0.02`)** | **37/40 (92.5%, +15.0pp)** | **39/40 (97.5%)** | **61.0 ms** | **256 KiB** | **`0.03125` (`6-0`)** |
| **Per-user `256 KiB` adapter (`l2=0.10`)** | **36/40 (90.0%, +12.5pp)** | **40/40 (100.0%)** | **~60 ms** | **256 KiB** | `0.0625` (`5-0`) |

- **Erasure rebuild:** Removing one forgotten concept (`Kestrel`) from the training pairs and rebuilding the `256 KiB` `.npy` adapter took **54.4 ms** on CPU with `erased_plaintext_in_adapter = false`.

### 2. General English Chat (LongMemEval-S 470, Strictly 5-Fold Out-of-Fold)

We also tested unsupervised vault-local IDF weighting and 5-fold out-of-fold `256 x 256` query adaptation on all 470 answerable LongMemEval-S questions (generic everyday English with no shared user-specific jargon across questions):

| Method | `all@5` | `all@10` | `any@5` | Paired vs `v1.0.1` (`all@5`) | Exact McNemar `p` |
| --- | ---: | ---: | ---: | ---: | ---: |
| `brill-brain v1.0.1` shipped base | 90.43% | 95.32% | 98.30% | ref | - |
| Unsupervised vault-local IDF (`power=1.0`) | 90.00% | 95.32% | 98.30% | `+3/-5` | `0.727` |
| Unsupervised vault-local IDF (`power=0.5`) | 90.43% | 95.32% | 98.30% | `+3/-3` | `1.000` |
| 5-fold OOF `256 x 256` adapter (base) | **91.06%** | **96.38%** | 98.51% | `+8/-5` | `0.581` |
| 5-fold OOF `256 x 256` adapter (`idf=0.5`) | **91.06%** | 95.74% | **99.15%** | `+8/-5` | `0.581` |

**Honest takeaway:**
- **Skip unsupervised vault-local IDF on top of `brill-brain`'s hybrid search.** SQLite FTS5 BM25 already supplies rare-term IDF weighting, so adding IDF to `potion` produced zero gain (`90.00%-90.43%` vs `90.43%`).
- **On generic everyday English**, a `256 x 256` adapter gave only a small directional lift (`+0.63pp` `all@5`, `+1.06pp` `all@10`, `p = 0.58`). Frozen `potion-base-8M` already does the heavy lifting out of the box.
- **Where per-user adaptation shines** is a single user's recurring personal jargon, project codenames, nicknames, and internal acronyms (`+15.0pp` `hit@1`, `p = 0.031`).

### 3. No Catastrophic Forgetting on General Queries (Stratified 60-Question Check)

To verify that training a personal-jargon adapter does not degrade unrelated general English search, we evaluated the exact personal-jargon adapters (`l2=0.02` and `l2=0.10`) on 60 stratified LongMemEval-S questions (`10` from each of the 6 question types):

| Model tested on 60 general LongMemEval-S questions | `all@5` | Warm `search_sessions()` p50 |
| --- | ---: | ---: |
| Frozen `potion-base-8M` (`v1.0.1`) | 54/60 (90.0%) | 129.2 ms |
| Personal-jargon adapter (`l2=0.02`) | **55/60 (91.7%)** | 132.9 ms |
| Personal-jargon adapter (`l2=0.10`) | **54/60 (90.0%)** | - |

No regressions observed on these 60 general English queries (`l2` shrinkage toward `I` keeps untouched directions anchored to base `potion-base-8M`).

---

## Use It Directly in `brill-brain v1.1.0`

`brill-brain v1.1.0` includes native per-vault adapter training and automatic erasure wipe:

```sh
# 0. Install lightweight [potion] extras (numpy, safetensors, tokenizers) into the brill-brain environment
#    and download minishlab/potion-base-8M locally once (~31 MB):
python3 -m pip install "brill-brain[potion] @ git+https://github.com/joelbrilliant/brill-brain.git@v1.1.0"
python3 -c "from huggingface_hub import snapshot_download; snapshot_download('minishlab/potion-base-8M', local_dir='~/Brains/models/potion-base-8M')"

# Enable [semantic] in ~/Brains/personal/brain.toml:
#   [semantic]
#   enabled = true
#   embedder = "potion"
#   embedder_model = "~/Brains/models/potion-base-8M"
#   verifier = "none"

# 1. Record at least 2 live (query, session_id) feedback pairs (secrets and forgotten sessions are rejected)
brill-brain sessions feedback "payment broker pipeline" import:s_kestrel --instance ~/Brains/personal
brill-brain sessions feedback "rental property rainwater" import:s_bramble --instance ~/Brains/personal

# 2. Train the 256 KiB vault-local query adapter (~60 ms on CPU, zero PyTorch)
brill-brain sessions adapt --instance ~/Brains/personal --l2 0.05

# Or supply pairs directly from a JSONL file ({"query": "...", "session_id": "..."} per line):
brill-brain sessions adapt --instance ~/Brains/personal --pairs-file pairs.jsonl --l2 0.05

# 3. Reset back to frozen base potion-base-8M at any time:
brill-brain sessions adapt --reset --instance ~/Brains/personal
```

`PotionEmbedder` automatically loads `<vault>/potion_adapter.npy` strictly for that vault (bound to the adapter file's SHA-256 digest and vault workspace rules, never shared across `personal` and `work` vaults), and `brill-brain forget` automatically purges matching `session_feedback` rows and unlinks `potion_adapter.npy` before `VACUUM` and zero-byte verification.

## Try the Self-Contained Demo Script

Run the self-contained demo script included in this repository (requires `pip install ".[potion]"` and a local copy of `minishlab/potion-base-8M`). It exercises the shipped `record_session_feedback`, `train_vault_potion_adapter`, `PotionEmbedder`, and `ledger.forget` APIs directly, including full 99-session rebuild after forgetting `import:c01`:

```sh
python3 examples/per_user_potion_adapter.py --model ~/Brains/models/potion-base-8M
# Try tighter L2 regularisation:
python3 examples/per_user_potion_adapter.py --model ~/Brains/models/potion-base-8M --l2 0.10
```

## Safe Production Design Checklist (For Power Users & v1.1)

1. **Keep `potion-base-8M` read-only.** Store the adapter separately inside each vault (`<vault>/potion_adapter.npy`), never shared between `personal` and `work` vaults.
2. **Train only on explicit live pairs.** Use confirmed `(query, clicked_session_id)` pairs or confirmed facts + aliases from live non-forgotten items. Never train on quarantined inbox items, secrets, or forgotten rows.
3. **Hook erasure into adapter lifecycle.** On any `forget()`, immediately delete `<vault>/potion_adapter.npy` (and rebuild from only remaining live sessions and pairs in ~54 ms) so erased sessions are excluded from both positive pairs and negative documents.
4. **Keep `l2 >= 0.02` (or `0.10` for small pair counts).** Identity regularisation `l2 * (W - I)` helps keep untouched general directions close to frozen `potion-base-8M` when you only have 20 to 100 training pairs.
