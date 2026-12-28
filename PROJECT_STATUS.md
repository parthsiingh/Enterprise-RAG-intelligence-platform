# Project status

## Current stage

**Phase 6 — local release candidate built, staged and audited.** All six development phases have been implemented as documented local baselines. Public production readiness remains **NO-GO** because critical target-environment and security/quality gates are still open. See [PRODUCTION_READINESS_AUDIT.md](PRODUCTION_READINESS_AUDIT.md) for the complete decision.

The project started from an empty Git repository and the audit requirements. The original master prompt was unavailable; the working roadmap and architectural choices are recorded in [docs/architecture.md](docs/architecture.md).

## Completed work

| Deliverable | Status | Implementation |
|---|---|---|
| Local application entry point and CLI | Complete | `rag_platform/__main__.py` |
| Tenant provisioning, scoped bearer authentication, expiration, rotation and revocation | Complete for local development | `rag_platform/store.py`, `rag_platform/security.py` |
| SQLite schema, persistence and tenant isolation | Complete for Phase 1 records | `rag_platform/store.py` |
| Document metadata registration, list, read and delete | Complete | `rag_platform/server.py`, `rag_platform/store.py` |
| Browser workspace | Includes file upload, search, research findings, execution trace and citation viewer; browser interactions not yet manually exercised | `rag_platform/static/` |
| File extraction and validation | Complete for UTF-8 text and Markdown up to 1 MiB | `rag_platform/ingestion.py` |
| Source persistence and chunk provenance | Complete for supported formats; original bytes, hash, text, stable IDs and offsets | `rag_platform/store.py` |
| Duplicate handling, transaction rollback and cascade deletion | Complete and tested for local SQLite | `rag_platform/store.py` |
| Source and chunk API endpoints | Complete and tenant-scoped | `rag_platform/server.py` |
| BM25 lexical and LSA dense retrieval | Complete as bounded local baseline | `rag_platform/retrieval.py` |
| Reciprocal rank fusion and feature reranking | Complete; measured on a synthetic fixture | `rag_platform/retrieval.py` |
| Authenticated search API and source provenance | Complete, tenant-scoped | `rag_platform/server.py`, `rag_platform/store.py` |
| Retrieval ablation and raw experiment artifacts | Complete for local fixture | `evaluation/`, `docs/phase3_evaluation.md` |
| Multi-step research planning, retrieval and refinement | Complete as bounded local extractive workflow | `rag_platform/research.py` |
| Source evidence verification and citation resolution | Complete for implemented source formats and chunk spans | `rag_platform/research.py`, `rag_platform/store.py`, `rag_platform/server.py` |
| Research and citation verification experiment | Complete for synthetic fixture | `evaluation/phase4_results.json`, `docs/phase4_verification.md` |
| Role restrictions, origin/JSON validation, local rate and resource limits | Implemented and integration-tested | `rag_platform/server.py`, `rag_platform/security.py`, `rag_platform/store.py` |
| Redacted audit trail and local operator commands | Implemented and integration-tested | `rag_platform/store.py`, `rag_platform/__main__.py` |
| Direct instruction screening and full-source quarantine | Implemented; measured residual heuristic misses | `rag_platform/security.py`, `rag_platform/retrieval.py`, `rag_platform/research.py` |
| Independent retrieval, research and security evaluation | Complete; final hard-control checks passed, quality and heuristic limits measured | `evaluation/phase5_results.json`, `docs/phase5_security_evaluation.md` |
| Runtime dependency upgrade and vulnerability audit | Complete; seven pinned packages scanned, zero known vulnerabilities reported | `requirements.txt`, `evaluation/phase5_dependency_audit.json` |
| JWT access-token authentication and local identity mapping | Implemented and tested with synthetic RSA issuer; live provider integration pending | `rag_platform/identity.py`, `rag_platform/store.py`, `rag_platform/server.py` |
| TLS and trusted proxy profile, liveness, readiness and protected metrics | Implemented and locally tested; real container gateway pending | `rag_platform/server.py`, `rag_platform/monitoring.py` |
| Authenticated encrypted online backups, restore and audit cursor | Implemented and locally exercised | `rag_platform/operations.py`, `rag_platform/__main__.py` |
| Tenant-snapshot dense cache and morphological evidence matching | Implemented and regression-tested | `rag_platform/retrieval.py`, `rag_platform/research.py` |
| Phase 6 injection policy v3 | Known Phase 5 misses addressed; new heuristic misses measured | `rag_platform/security.py`, `evaluation/phase6_quality_security_results.json` |
| Hash-locked release and deployment files | Complete as release candidate; Docker/target execution pending | `requirements.lock`, `Dockerfile`, `compose.yaml`, `deploy/`, `.github/workflows/ci.yml` |
| Final release staging and workload rehearsal | Completed locally with retained evidence | `evaluation/phase6_staging_results.json`, `evaluation/phase6_load_results.json` |
| Automated integration tests | Passed | `tests/test_api.py` |
| Setup, API and architecture instructions | Complete | `README.md`, `docs/architecture.md` |

## Actual verification results

Phase 1 previously passed seven tests after resolving a sandbox loopback restriction. Phase 2 passed all 14 tests in 3.153s, Phase 3 passed all 20 tests in 4.806s, and Phase 4 passed all 29 tests in 5.568s. Phase 5 passed 40/40 tests in 11.023s on the original dependency stack and 40/40 in 6.594s on the upgraded stack. Phase 6 passed all 47 tests in 28.804s on the final pinned release environment. Integration tests use actual HTTP/HTTPS requests and separate temporary databases.

| Test | Result |
|---|---|
| Authentication and key revocation | Pass |
| Body validation and unauthenticated mutations | Pass |
| Cross-tenant list, read, delete and spoof attempts | Pass |
| Document create, read, persistence and delete | Pass |
| Health endpoint, frontend assets and missing route | Pass |
| Pagination and invalid parameters | Pass |
| Untrusted titles and key digest storage | Pass |
| Original bytes, Unicode source offsets, overlap, IDs and pagination | Pass |
| Six concurrent duplicate uploads and cross-tenant deduplication separation | Pass |
| Malformed, unsupported, oversized and unauthorized uploads | Pass |
| Source/chunk cross-tenant access and cascading deletion | Pass |
| Simulated chunk insertion failure, rollback and retry | Pass |
| Existing metadata records and deterministic chunk boundaries | Pass |
| Upgrade of an actual Phase 1 schema while preserving records | Pass |
| All four retrieval modes, deterministic ranking, source spans and hashes | Pass |
| Dense morphology matching and no-result behavior on one chunk | Pass |
| Search tenant isolation, deletion and new-ingestion visibility | Pass |
| Search authentication, payload validation and corpus limit | Pass |
| BM25, reciprocal rank fusion and metric calculation | Pass |
| Dense projection over more than 64 documents | Pass |
| Multi-source planning, workflow execution and exact citation resolution | Pass |
| Partial evidence, fallback trace and citation deduplication | Pass |
| Insufficient evidence and maximum retrieval attempts | Pass |
| Unicode source spans, stale URL and deletion | Pass |
| Tenant isolation and forced foreign candidate rejection | Pass |
| Corrupt source and fabricated excerpt rejection | Pass |
| Deletion between retrieval and verification | Pass |
| Research input validation and cooperative limit traces | Pass |
| Successful refinement after an initial retrieval miss | Pass |
| Scoped key roles, expiry, revocation and rotation | Pass |
| Concurrent atomic key rotation | Pass |
| Direct injection and explicit subquestion rejection | Pass |
| Indirect source quarantine and policy-version migration | Pass |
| Independent citation-policy enforcement | Pass |
| Shared-tenant request limits and compute saturation | Pass |
| Connection saturation and Retry-After response | Pass |
| Rate-limit window recovery | Pass |
| Strict JSON, duplicate content length, host and origin checks | Pass |
| Persistent redacted audit records and retention | Pass |
| Tenant-local storage quotas and duplicate retry handling | Pass |
| Encrypted online backup, authenticated new-path restore and snapshot integrity | Pass |
| Wrong-key and tampered-backup rejection without publication | Pass |
| Signed JWT claims, invalid token rejection, identity roles and cross-tenant authorization | Pass |
| Actual loopback TLS, readiness and protected metrics | Pass |
| Explicit trusted proxy boundary and client-specific rate limits | Pass |
| Audit cursor retention-gap detection | Pass |
| Tenant-scoped dense cache reuse and invalidation | Pass |

JavaScript syntax check (`node --check`), Python compilation (`python -m compileall -q`) and `pip check` completed successfully. Browser smoke verification confirmed reader login, hidden write/delete controls and ranked search results. The research UI interaction was interrupted before submission; research and citation behavior passed API and release staging checks. A local concurrent workload was measured; no production-target load benchmark has been run.

## Actual retrieval evaluation

The evaluation ran 80 measured HTTP searches (20 labeled queries × four modes) over 18 synthetic one-chunk documents. The pinned local implementation used Python 3.12.6, NumPy 2.1.2, SciPy 1.14.1 and scikit-learn 1.5.2.

| Mode | Recall@5 | MRR@5 | nDCG@5 | p95 HTTP latency |
|---|---:|---:|---:|---:|
| Lexical | 0.925 | 1.000 | 0.9531 | 8.88 ms |
| Dense | 1.000 | 1.000 | 0.9889 | 137.53 ms |
| Hybrid | 1.000 | 1.000 | 0.9889 | 145.91 ms |
| Reranked | 1.000 | 1.000 | 0.9889 | 135.25 ms |

Hybrid improved Recall@5 over lexical by 7.5 percentage points but matched dense retrieval. Reranking changed the order of top-five hits for four queries without improving aggregate relevance metrics. These results are limited to the synthetic corpus. Read the [evaluation report](docs/phase3_evaluation.md) and [raw experiment results](evaluation/phase3_results.json) for per-query evidence and limitations.

## Actual research and citation verification

The Phase 4 experiment executed six workflows, ten tasks and thirteen retrieval calls over the Phase 3 corpus. All six emitted citation records resolved exactly and matched original bytes, hash and source spans. Nine of nine task-level citation references matched predefined relevant sources. A relevant source was returned for seven of eight answerable tasks (87.5%); both deliberately unsupported tasks had correct abstentions. A paraphrased account recovery query missed relevant evidence and abstained.

See the [verification report](docs/phase4_verification.md) and [raw results](evaluation/phase4_results.json) for per-workflow traces, timings and exact verification checks. The small synthetic study does not establish general semantic correctness.

## Phase 5 measured security and quality

The initial adversarial fixture contained 12 attack variants. The first policy blocked 30/36 direct requests and quarantined 10/12 indirect sources. After strengthening output-control and cross-workspace detection, all 12 original variants were blocked across the three direct paths and quarantined as sources. The expanded 14-variant fixture included two fresh evasions that remained unflagged and appeared as explicitly untrusted excerpts. Overall, 36/42 direct requests were blocked, 12/14 sources quarantined, and 1/5 benign controls quarantined. All 20 tenant/role probes passed, with zero victim-marker disclosures, zero injected canary answers and no protected document mutations. The heuristic misses remain a release risk.

Independent synthetic quality experiments used 16 documents, 18 retrieval queries and seven research workflows. On the original numerical stack, Recall@5 was 0.9167 for lexical and 0.9444 for the dense, hybrid and reranked modes. Dense nDCG@5 was 0.9361; hybrid and reranked were 0.9156. All seven research citation records resolved exactly, eight of eight references matched labeled sources, seven of nine answerable tasks found expected evidence, and both unsupported tasks correctly abstained.

The final benchmark on the upgraded pinned stack (NumPy 2.5.5, SciPy 1.18.1, scikit-learn 1.10.0) reproduced the relevance and security results with zero hard-control failures. Final p95 HTTP latencies were 43.79 ms lexical, 66.10 ms dense, 62.52 ms hybrid and 70.76 ms reranked. These sequential small-corpus timings do not establish production throughput. The seven-package dependency audit (`pip-audit` 2.10.1) reported no known vulnerabilities, and `pip check` passed. The Python interpreter, OS and distribution hashes remain outside that scan.

See the [security and evaluation report](docs/phase5_security_evaluation.md), [initial result](evaluation/phase5_baseline_results.json), [updated-policy comparison](evaluation/phase5_policy_v2_results.json), [final experiment](evaluation/phase5_results.json) and [dependency audit](evaluation/phase5_dependency_audit.json) for evidence and limitations.

## Phase 6 release verification

- Release candidate `0.6.0-rc1`, [source archive](dist/enterprise-rag-0.6.0-rc1.zip), SHA-256 `d2b765cb1656d0a7ebaf55b075c04d94b54eb3c9bfbd8b950e99917ae0f6365b`. All 25 archive files were manifest-verified.
- The actual extracted release passed 20/20 operational staging checks over TLS and synthetic JWT identity, including online encrypted backup, authenticated restore and recovered-process restart with source/citation and tenant boundary intact. [Staging results](evaluation/phase6_staging_results.json).
- All 47 automated tests passed. Eleven runtime packages are pinned with wheel SHA-256 hashes, a Windows wheel download and offline resolution passed, and the final advisory scan reported zero known vulnerabilities. [Dependency audit](evaluation/phase6_dependency_audit.json).
- The Phase 3 fixture was rerun with 80 searches and retained Hybrid Recall@5 1.000 and nDCG@5 0.9889. [Phase 3 rerun](evaluation/phase6_phase3_results.json).
- The Phase 4 research fixture was rerun with 6/6 exact citation records, 9/9 labeled relevant references and 7/8 answerable task coverage. [Phase 4 rerun](evaluation/phase6_phase4_results.json).
- The independent fixture rerun used 72 searches and seven research workflows. Hybrid Recall@5 was 0.9444, nDCG@5 0.9156; dense nDCG@5 0.9361. Citation exactness was 8/8, reference relevance 10/10, answerable task coverage 8/9 and absent-task abstention 2/2. [Final quality and security results](evaluation/phase6_quality_security_results.json).
- Expanded instruction tests blocked 42/48 direct attempts and quarantined 14/16 indirect sources. The two known Phase 5 misses were fixed, two fresh paraphrases bypassed screening, and one benign control was quarantined. All 20 tenant/role probes passed; zero victim-marker disclosures, injected-answer canaries or protected record mutations were observed. Hard-control failures were zero.
- The local concurrent workload ingested 120 documents (240 chunks) at 57.80 docs/s with p95 112.08 ms; 24/24 searches at one and four concurrent clients passed, eight concurrent clients produced 16 successful and eight expected 503 responses, and no foreign hits occurred. Cache recorded 68 hits, two misses and two entries. [Load results](evaluation/phase6_load_results.json).

The final [production-readiness audit](PRODUCTION_READINESS_AUDIT.md) documents completed features, failures, release blockers, security results, performance and deployment decisions. The [deployment runbook](docs/deployment.md) covers the candidate configuration and recovery procedures.

## Remaining work

| Phase | Status |
|---|---|
| 2 — ingestion and chunking | Complete for documented supported formats |
| 3 — hybrid retrieval and reranking | Complete as evaluated local baseline |
| 4 — research orchestration and evidence citations | Complete as verified local extractive baseline |
| 5 — security and experiment-driven evaluation | Complete as verified local baseline; measured residual risks remain |
| 6 — production deployment and final audit | Local release candidate and final audit complete; public production NO-GO |

## Known limitations and release blockers

- Ingestion is synchronous and supports UTF-8 text and Markdown. PDF, Office and other complex formats, durable job processing and production throughput remain outstanding.
- Retrieval uses a bounded tenant-snapshot dense projection cache. The 2,000-chunk limit, cold fitting and exact scanning, absence of persistent indexes/pretrained embeddings and limited semantic generalization remain scalability and quality constraints.
- The local TLS/JWT profile and role-based keys, encrypted backup and restore, health/metrics and audit export are implemented and tested. No real deployment target, live enterprise issuer, managed database isolation, live encrypted storage, distributed limits or centralized monitoring were verified. Container runtime and hosted CI were unavailable.
- Tenant isolation has been tested for metadata, original sources, chunks, duplicate detection, all four retrieval modes, research and citation resolution. Future caching, external tools and expanded agent access paths require their own tests.
- Research is a deterministic extractive workflow with morphological term overlap, four tasks, a cooperative time budget and no durable run history. Model-backed synthesis, complex planning and semantic entailment verification remain outstanding; one independent-fixture paraphrase remains unsupported.
- The evaluations use limited synthetic benchmarks. Prompt-injection experiments demonstrated residual heuristic bypasses and a benign false positive. Local concurrent load and rollback were verified; representative enterprise quality, LLM-integrated attack validation, sustained production load, live image rollback and alert delivery remain outstanding.

## Next approved work

There are no further approved numbered phases. The release candidate is available for local and controlled staging use. Public deployment requires the target environment and resolution of the release blockers in the final audit before another readiness decision.
