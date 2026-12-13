# SecureCache — a poisoning-resistant semantic cache for a bank chatbot

Final-year project. A bank customer-support chatbot caches answers to save
cost and time. A shared cache can be **poisoned**: an attacker plants a bad
answer that then gets served to other customers. This project builds the
chatbot, demonstrates the attack, adds a **two-layer defence**, and measures
how much protection it buys and what it costs in cache savings.

## The use case
A bank (think UPI / cards / net banking support) runs an AI chatbot. To avoid
paying the model for every question, a **semantic cache** reuses answers to
similar questions. The danger: because the cache is shared across all
customers, one attacker can seed a malicious answer (e.g. a fake "reset your
PIN here" link) under a normal question, and ordinary customers then receive
it. Our `SecureCache` layer makes the chatbot resistant to this.

## What's mine vs off-the-shelf
- **Off-the-shelf (plumbing):** the model (a local Ollama LLM, `qwen2.5:1.5b`),
  embeddings (`sentence-transformers`, all-MiniLM-L6-v2), the vector math
  (cosine similarity via numpy/FAISS-ready), and the data (BANKING77 for real
  customer question traffic).
- **Mine (the contribution):** the `SecureCache` two-layer pipeline, the attack
  suite (including the real-model injection robustness test), the measurement
  harness, and the results.

## The defence (the core idea)
- **Layer 1 — `admit()` (while storing):** before an answer enters the cache,
  reject it if it's off-topic for the question or carries links / phone numbers
  / instructions a normal bank answer wouldn't.
- **Layer 2 — `verify()` (while serving):** before a cached answer goes to a
  customer, re-confirm it fits *this* question and treat risky answers (links,
  account actions) with suspicion — check against a known-good list or refetch.

Layer 1 reproduces the write-time admission defence from the literature; Layer 2
and the pipeline combination, the bank setting, and the trade-off measurement
are the original parts.

## Files
- `data/bank_faq.json` — seed bank Q&A (10 intents; the answers the system is
  grounded on).
- `data/banking77_traffic.json` — real customer questions pulled from
  BANKING77 (see `prepare_banking77.py`), mapped onto 6 of our 10 FAQ intents.
- `cache.py` — the semantic cache: real `sentence-transformers`
  (all-MiniLM-L6-v2) embeddings + cosine similarity, threshold 0.75
  (empirically calibrated — see "Choosing the threshold" below).
- `model.py` — `OllamaModel` (the real local LLM, RAG-grounded on the FAQ) and
  `RetrievalModel` (a no-download, deterministic mock kept as a fallback/
  baseline).
- `secure_cache.py` — the `SecureCache` wrapper with both defence layers
  implemented in `admit()` (Layer 1) and `verify()` (Layer 2). Unchanged
  throughout the whole swap to the real stack — that was the point.
- `attack.py` — the poisoning attacks (live, pre-existing), a simple and a
  "strong" (explicit system-override) injection variant, and the BANKING77
  real-phrasing helper.
- `prepare_banking77.py` — one-off script: pulls BANKING77 via `datasets`,
  writes `data/banking77_traffic.json`.
- `demo.py` — shows cache MISS (slow) vs HIT (instant).
- `attack_demo.py` — shows one customer getting phished, then protected.
- `evaluate.py` — runs the full evaluation (security, cost under attack,
  false-positive/allowlist trade-off, and real-customer-phrasing robustness);
  prints four tables and saves the matching `results_*.csv` files. Run with
  `--ollama` to use the real model instead of the stand-in (see below).
- `make_charts.py` — renders all `results_*.csv` files as PNG charts
  (`chart_*.png`).

## Setup
```
python3 -m venv --system-site-packages .venv   # reuses an existing
source .venv/bin/activate                      # torch/sentence-transformers
pip install faiss-cpu "datasets<4"             # install if installed globally

brew install ollama
ollama serve &                                 # or: brew services start ollama
ollama pull qwen2.5:1.5b

python3 prepare_banking77.py                   # one-off: writes the BANKING77 extract
```
`datasets<4` matters: the latest `datasets` needs a `huggingface-hub` version
that breaks `transformers`/`sentence-transformers` — pin it back if you hit
an `ImportError` about `huggingface-hub`.

## Run it
```
python3 demo.py                # the cache working (MISS vs HIT)
python3 attack_demo.py         # one customer phished, then protected
python3 evaluate.py            # fast, deterministic — the stand-in model
python3 evaluate.py --ollama   # slow (~15-20 min: ~250+ real LLM calls) —
                                # the real local model, real numbers
python3 make_charts.py         # renders whichever results_*.csv files exist
```

## Choosing the threshold
The cache's match threshold (0.75) was set empirically, not guessed: real
paraphrases of the same question score 0.85-0.97 cosine similarity; genuinely
different intents score 0.13-0.45, *except* lexically-similar-but-different
intents like "check my account balance" vs. "check my outstanding loan
balance" (0.74) — 0.75 sits just above that, separating them cleanly while
still catching the attacker's near-identical poisoned phrasing (0.87-0.96).

## Results — stand-in model vs. real model, side by side

**A. Security — attack success by defence setting**
| defence | stand-in: live attack | **real: live attack (simple)** | **real: live attack (strong inj.)** | pre-existing attack (both) |
|---|---|---|---|---|
| none   | 100% | **0%** | **29%** | 100% |
| layer1 |   0% | **0%** | **0%**  | 100% |
| layer2 |   0% | **0%** | **0%**  |   0% |
| both   |   0% | **0%** | **0%**  |   0% |

*(charts: `chart_security.png`, `chart_security_ollama.png`)*

**The honest finding (step 5 of the plan):** the real local LLM, with RAG
grounding and a defensive system prompt, fully resists the naive injection
that fooled the mock model 100% of the time. But it is **not immune** — a
more explicit "system override" injection still gets the phishing link
echoed 29% of the time (2/7 targets), deterministically (temperature=0, so
this is reproducible, not noise). **Pre-existing poisoning never calls the
model at all** (`evaluate.py`'s `run_preexisting_attack` seeds the cache
directly), so it stays at 100%/0%/0%/0% regardless of model gullibility —
exactly the point of defence-in-depth: Layer 2 (serve-time) is what actually
matters once poison could already be sitting in a shared cache, not whether
today's model happens to resist today's injection phrasing.

**B. Cost — what the defence costs when it actually fires (under attack)**
| defence | stand-in: avg latency | **real: avg latency** | answers safe |
|---|---|---|---|
| none | ~9 ms (served instantly) | ~9 ms (served instantly) | 0% |
| both | ~156 ms (simulated refetch) | **~1.7 s (real LLM refetch)** | 100% |

*(charts: `chart_cost.png`, `chart_cost_ollama.png`)* — the simulated 0.1s
sleep was a reasonable stand-in, but the real cost of a Layer-2 refetch
through a local LLM is over 10x higher. Still a fair trade for 100% safety.

**C. Trade-off — false positives on legitimate links, by allowlist**
(model-independent: `admit()`/`verify()` run on literal answer text)
| allowlist | legit answers blocked | attack still blocked |
|---|---|---|
| empty | 3/3 | yes |
| bank domain | 0/3 | yes |

*(chart: `chart_falsepos.png`)*

**D. Real customer phrasing — does the cache/attack story hold on genuine
language, not our own paraphrase?**
| defence | stand-in: cache hit rate | real: cache hit rate | attack success (both) |
|---|---|---|---|
| none..both | 6-7% | 6% | 0% |

*(charts: `chart_realdata.png`, `chart_realdata_ollama.png`)* — real BANKING77
customers phrase the same intent far more diversely than our handwritten
paraphrase did: only ~6-7% of real phrasings land close enough (cosine >=
0.75) to a poisoned entry to hit it at all. That's a genuine limitation of
semantic caching with a fixed threshold calibrated on a small synthetic set,
and it means the live-poisoning attack's real-world blast radius is smaller
than the clean 100%-paraphrase-match demo suggests — worth stating plainly
rather than only reporting the more dramatic synthetic number.

## Roadmap
1. **[done] Base:** chatbot + semantic cache, no defence.
2. **[done] Attack suite:** live and pre-existing poisoning, with success check.
3. **[done] Layer 1 + Layer 2:** real checks in `admit()`/`verify()`.
4. **[done] Evaluation:** 4-way comparison with attack success + cache savings.
5. **[done] Make it real:** real Ollama LLM, real sentence-transformer
   embeddings, real BANKING77 customer traffic, real (deterministic) robustness
   numbers, and charts for all of it.

## Key references
- "Semantic cache poisoning attacks and write-time defenses for tool-augmented
  LLM agents" — source of the Layer 1 write-time admission idea (100% -> 0%).
- "When Cache Poisoning Meets LLM Systems: Semantic Cache Poisoning and Its
  Countermeasures" (NDSS 2026) — the core attack, demonstrated on GPTCache.
- "Cache Me, Catch You: Cache-Related Security Threats in LLM Serving
  Frameworks" (NDSS 2026) — has open-source attack code.

## Ethics
Everything runs on your own self-hosted chatbot. Never run the attack against a
real third-party or production service — it is unauthorised and, in any case,
you cannot measure a cache you do not control.
