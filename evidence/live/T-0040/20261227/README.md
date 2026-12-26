# T-0040 · GRC language model and RAG retrieval (live)

Captured on 2026-12-27 on CT 4114 `trident-grc`. The LLM runs through the blue-soc broker (OpenRouter free model); embeddings run locally on the CT. Synthetic and public text only; no host, user, address or production-firewall data leaves the lab.

## LLM end-to-end (`bash lab/ct/grc-deploy.sh --ai`)

All 43 checks passed. Full capture: [live-20261226.txt](../../../../grc/docs/test-evidence/live-20261226.txt). Highlights:

- Unseen circular reads 4 obligations; a leak notice maps to GDPR Art. 33.
- A planted prompt-injection in an upload is ignored.
- AI mappings do not raise coverage until a human confirms them.
- Three policy tiers drafted; threats carry real dependency paths.
- Every LLM call is recorded in the hash-chained audit; roles (analyst / risk owner / CISO) are enforced on every decision.

## RAG retrieval (`lab/ct/grc-rag-eval.py`)

Full capture: [retrieval.txt](retrieval.txt). The search in use finds at least as much as words alone — **RESULT PASS**.

| Query set | Search | In first 4 | First place | MRR |
|---|---|---|---|---|
| Reviewed mappings (26) | BM25 (words) | 19/26 | 13 | 0.61 |
| | embeddings (meaning) | 21/26 | 13 | 0.65 |
| | as used | 20/26 | 14 | 0.67 |
| Everyday questions (10) | BM25 (words) | 3/10 | 1 | 0.20 |
| | embeddings (meaning) | 9/10 | 8 | 0.83 |
| | as used | 9/10 | 8 | 0.83 |

Everyday questions use meaning-first ordering; clause-against-clause uses fused ranking.
