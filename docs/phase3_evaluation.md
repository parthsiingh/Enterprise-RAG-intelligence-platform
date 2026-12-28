# Phase 3 retrieval evaluation

## Experiment

The checked-in [dataset](../evaluation/phase3_dataset.json) contains 18 synthetic enterprise policies and runbooks, each ingested as exactly one chunk, and 20 predefined queries with graded document relevance (2 directly answers, 1 provides supporting evidence). It includes exact terminology, morphology, paraphrases and questions with multiple relevant documents. Source and chunk names are labels, and the model is fitted on source text only. Query labels are used solely for scoring.

The actual authenticated ingestion and search endpoints ran against a fresh temporary SQLite database. Four modes ran with identical source data, query text and limit of 5. The evaluation issued four warmup searches, then measured 80 sequential HTTP searches, rotating mode order across queries. One measured request per query and mode was used. The scorer calculates macro-averaged Recall, reciprocal rank and graded nDCG at cutoffs 1, 3 and 5, plus local HTTP latency (median and nearest-rank 95th percentile). The full per-query metrics, ranked results, source hashes and environment are available in the [raw results](../evaluation/phase3_results.json).

Reproduce from the project root with Python 3.12 and the pinned requirements:

```powershell
python -m evaluation.run_phase3
```

Environment recorded by the run: Python 3.12.6, Windows 11, NumPy 2.1.2, SciPy 1.14.1, scikit-learn 1.5.2. Dataset version `phase3-enterprise-fixture-v1`, SHA-256 `3ce58bc6ac07e668890b758a8b864d4f3084b87ca0369180879dd9419581c6cd`, ranking method `bm25-lsa-rrf-v1`.

## Actual measured results

| Mode | Recall@3 | Recall@5 | MRR@5 | nDCG@5 | p50 HTTP (ms) | p95 HTTP (ms) |
|---|---:|---:|---:|---:|---:|---:|
| Lexical | 0.925 | 0.925 | 1.000 | 0.9531 | 6.80 | 8.88 |
| Dense | 0.975 | 1.000 | 1.000 | 0.9889 | 113.75 | 137.53 |
| Hybrid | 0.975 | 1.000 | 1.000 | 0.9889 | 119.83 | 145.91 |
| Reranked | 0.975 | 1.000 | 1.000 | 0.9889 | 114.70 | 135.25 |

All modes returned a relevant document at rank one on all 20 queries (MRR@1 = 1.000). Recall@1 is 0.800 because some queries have multiple relevant documents. Dense and hybrid improve Recall@5 by 7.5 percentage points and nDCG@5 by 0.0358 absolute compared with lexical. The lexical channel missed one relevant source in each of q03, q04 and q20. Hybrid matched the dense channel on aggregate metrics. Reranking changed the top-five source ordering on q01, q07, q10 and q15 but did not improve aggregate Recall@k, MRR@k or nDCG@k compared with hybrid on this corpus. The measured difference in hybrid and reranked latency is run variability and cannot establish lower reranking cost.

## Limitations and next evaluation requirements

- This is a small, synthetic, single-chunk-per-document benchmark. Relevant queries have at least one labeled source. It is an implementation and comparative sanity check, not a representative enterprise quality estimate or an independent held-out corpus.
- With only 18 documents, the LSA fit can retain nearly full corpus rank. The separate regression suite exercises a projection with more than 64 documents. No pretrained model was used.
- The reranker has no demonstrated quality lift on this dataset. A larger, held-out multi-chunk corpus and harder ambiguity, no-answer and multilingual queries are needed before selecting a production ranking strategy.
- Local sequential request latency includes model fitting, database access and transport. This is not a throughput, concurrency or large-corpus load benchmark. Persistent embeddings or indexes require their own consistency and scaling tests.
- Search hit evidence offsets are integration-tested against actual stored source text. Answer-generation, citation correctness, agent orchestration and prompt injection experiments are outside Phase 3.

The measurements establish that hybrid retrieval and second-stage reranking execute and can be compared reproducibly. They do not establish production-grade retrieval accuracy or scalability.
