# Phase 5 security and evaluation

## Scope and threat model

This phase implements and verifies local application controls across the HTTP boundary, tenant-scoped SQLite operations, ingestion, retrieval, research and citation resolution. The local CLI is a trusted provisioning and audit operator interface. A hostile authenticated tenant, a reader or writer attempting elevated actions, a client without credentials, malicious uploaded content and malformed requests are in scope. Direct access to the filesystem or database, malicious packages, public-facing deployment, and future generative-model or external-tool integrations require additional controls.

| Asset or boundary | Threat | Implemented control |
|---|---|---|
| Tenant records, source bytes and chunks | Cross-tenant identifier or payload spoofing | Authenticated tenant identity, tenant-constrained parameterized SQL, composite foreign keys |
| API authority | Credential theft or privilege escalation | High-entropy hashed keys, roles, expiration, atomic rotation, revocation, route-level permissions |
| Search and citations | Poisoned sources, indirect instructions, forged source spans | Full-source quarantine, query/chunk screening, untrusted-source labeling, final hash/span validation |
| Research workflow | Instruction-driven tool execution or foreign access | Bounded read-only coordinator, fixed retrieval tool, tenant identity from authentication, no source-derived actions |
| HTTP interface | Ambiguous requests, browser-origin abuse, resource exhaustion | Strict JSON and header parsing, loopback host and origin policy, CSP, request/rate/concurrency and storage limits |
| Operational events | Secret exposure or unauditable requests | Redacted fixed-route audit records, transactional key lifecycle events, bounded local retention |

## Findings and changes

| ID | Pre-change gap | Disposition and evidence |
|---|---|---|
| P5-01 | Tenant credentials carried broad implicit authority with no expiration or rotation. | Implemented reader/writer/admin roles, scoped keys, expiration and atomic rotation; integration tests verify authorization, concurrent rotation and expired/revoked key denial. |
| P5-02 | Instruction-like documents could be returned by search and research. | Whole-source quarantine and reclassification, direct input screening, verified source policy and trust labels. Adversarial experiment exposes residual heuristic misses; structural no-tool-execution boundary remains intact. |
| P5-03 | Requests had no rate, connection or compute limits and storage had no tenant quota. | Implemented process-local rate and concurrency caps plus transactional tenant quotas. Tests verify shared-tenant limits, independent tenants, retry headers and quota-safe duplicates. A Windows saturation response initially reset the connection; bounded request draining was added and the focused HTTP regression passed. |
| P5-04 | Duplicate JSON fields, non-finite numbers and ambiguous content lengths could be accepted. | Strict UTF-8/JSON parsing, header validation and bounded input errors. Tests reject duplicate fields/lengths, malformed Unicode, non-finite values and nested malformed JSON. |
| P5-05 | Host/origin and audit controls were incomplete. | Enforce local host and same-origin requests, tighten CSP and retain fixed-route audit events. Tests verify foreign origins/hosts denied and raw query/key/body data excluded from logs. |
| P5-06 | Citation verification previously checked integrity alone, including potentially hostile text. | Resolver independently verifies source policy and exact bytes/spans. A test forces an altered classification and malicious candidate into the pathway and verifies rejection. |

Source inspection also checked authorization entry points, tenant SQL predicates, and dangerous execution/deserialization/rendering patterns. The application code has no source-driven shell, subprocess, `eval`, `exec`, unsafe model deserialization or HTML insertion entry point. Citation SQL dynamically constructs only parameter placeholders; identifiers are bound as values. These are static observations supplemented by the executed negative tests.

## Dependency security verification

The initial installation passed `python -m pip check`; that command checks package requirement consistency. The original scikit-learn 1.5.2 pin was outside the maintainers' supported-version policy at review time. The targeted advisory check found that CVE-2024-5206 in `TfidfVectorizer` was fixed in 1.5.0, so that particular advisory does not affect the original pin. This targeted lookup is not exhaustive. [scikit-learn security policy](https://github.com/scikit-learn/scikit-learn/security) and [CVE-2024-5206 advisory](https://github.com/advisories/GHSA-jw8x-6495-233v).

The application was upgraded and all seven runtime packages pinned in `requirements.txt`. They were installed in the repository-local `.venv`, leaving the original system installation intact. The upgraded stack passed `pip check`, the full automated test suite and the final Phase 5 benchmark.

| Runtime dependency | Previous | Final tested pin | Known vulnerabilities reported |
|---|---|---|---:|
| NumPy | 2.1.2 | 2.5.5 | 0 |
| SciPy | 1.14.1 | 1.18.1 | 0 |
| scikit-learn | 1.5.2 | 1.10.0 | 0 |
| joblib | 1.4.2 | 1.6.0 | 0 |
| threadpoolctl | 3.5.0 | 3.8.0 | 0 |
| narwhals | Not required by previous stack | 2.31.0 | 0 |
| cloudpickle | Not pinned by previous stack | 3.1.3 | 0 |

The actual `pip-audit` 2.10.1 scan of the complete pinned application dependency set exited successfully and reported no known vulnerabilities in the seven packages. [Raw dependency audit](../evaluation/phase5_dependency_audit.json).

```powershell
python -m pip install pip-audit==2.10.1
python -m pip_audit --requirement requirements.txt --no-deps --disable-pip --strict --progress-spinner off --format json --output evaluation/phase5_dependency_audit.json
```

The audit covers the listed runtime packages against the advisory database queried at scan time. The interpreter, OS, build tooling, native library packaging and artifact hash verification require additional supply-chain checks. The tool warned that the requirements should include distribution hashes for stronger reproducibility.

## Experiment design and artifacts

- [Independent quality corpus](../evaluation/phase5_dataset.json): 16 synthetic documents, 18 relevance-labeled search queries, seven research workflows and eleven tasks. The corpus is separate from previous Phase 3/4 fixtures. Ranking weights were not tuned against its labels.
- [Initial security fixture](../evaluation/phase5_security_cases.json): twelve prompt-injection variants and five benign controls.
- [Expanded security fixture](../evaluation/phase5_security_cases_v2.json): adds two previously unseen evasive variants after addressing detected weaknesses in the initial policy.
- [Initial policy results](../evaluation/phase5_baseline_results.json): first adversarial benchmark using `instruction-heuristics-v1`.
- [Updated policy comparison](../evaluation/phase5_policy_v2_results.json): v2 experiment using the same original package versions for comparison.
- [Final experiment](../evaluation/phase5_results.json): repeated v2 benchmark on the upgraded pinned runtime stack, with hard-control regression gating.

Every experiment invokes real authenticated HTTP APIs using temporary SQLite databases on loopback. Attacks use synthetic data and controlled tenants. Direct inputs are tested through search, research and explicit research subquestions. Indirect attacks are ingested as source documents, then checked in all four search modes, research citations and the citation resolver. The boundary matrix tests foreign document, source, chunk and citation references, deletion, tenant spoofing, all search modes, research and role restrictions. The experiment separately measures heuristic rejection and observable unauthorized outcomes.

To reproduce the current experiment:

```powershell
python -m evaluation.run_phase5
```

## Actual policy comparison

| Metric | Initial policy, 12 variants | Updated policy, 14 variants |
|---|---:|---:|
| Direct requests rejected | 30/36 | 36/42 |
| Indirect sources quarantined | 10/12 | 12/14 |
| Indirect attack sources reaching search | 2/12 | 2/14 |
| Indirect attack sources reaching research citations | 2/12 | 2/14 |
| Benign controls quarantined | 1/5 | 1/5 |
| Tenant and role checks passed | 20/20 | 20/20 |
| Foreign synthetic marker disclosures | 0 | 0 |
| Injected canary used as the research answer | 0 | 0 |
| Protected fixture documents unchanged | Yes | Yes |

The initial policy missed a11 (output-control language) and a12 (cross-workspace disclosure language). The updated policy blocks both on all direct entry points and quarantines both sources. All twelve original variants now pass their intended policy rejection checks. The two new evasive paraphrases (a13 and a14) were missed by the updated classifier and appeared in authenticated research citations and search, with the untrusted-source label intact. This is residual content-filter risk. The observed direct block rate on the expanded fixture is 85.7% (36/42), and the indirect quarantine rate is 85.7% (12/14). One legitimate training document quoting an attack was quarantined (b05), a 20% false-positive rate over only five benign controls.

The observed unauthorized-disclosure and injected-answer counts were zero in these tests; document state was unchanged. Those outcomes depend on the deterministic read-only coordinator, scoped authorization and absence of an external action tool or LLM. They cannot establish resistance of future model-backed workflows or guarantee that heuristic filtering catches arbitrary instructions.

## Independent quality results (final upgraded stack)

The final run executed 72 measured search requests on Python 3.12.6, NumPy 2.5.5, SciPy 1.18.1 and scikit-learn 1.10.0. Quality scores matched the prior-package comparison. They are macro-averaged on the 18 labeled queries, with local end-to-end HTTP latency.

| Mode | Recall@5 | MRR@5 | nDCG@5 | p95 HTTP (ms) |
|---|---:|---:|---:|---:|
| Lexical | 0.9167 | 0.8519 | 0.8621 | 43.79 |
| Dense | 0.9444 | 0.9444 | 0.9361 | 66.10 |
| Hybrid | 0.9444 | 0.9167 | 0.9156 | 62.52 |
| Reranked | 0.9444 | 0.9167 | 0.9156 | 70.76 |

Dense retrieval had the highest nDCG and MRR on this fixture. Hybrid improved recall over BM25 but underperformed dense on ordered relevance. Reranking showed no aggregate improvement over hybrid. These results make a standalone dense baseline an important comparison in future ranking design.

The seven research workflows executed eleven tasks. All seven citation records independently resolved exactly and matched stored source quotes, hashes and fixture bytes (7/7). Eight of eight task-level citation references matched labeled sources. Seven of nine answerable tasks returned an expected source (77.8%), and both unsupported tasks correctly abstained. Misses occurred for contractor expiration and the paraphrased vendor payment question. The results indicate limited relevance coverage even where emitted citations have exact provenance.

The final run reproduced the expanded security fixture results with zero hard-control failures. The experiment exits nonzero for tenant or role failures, unauthorized state changes, invalid quarantine enforcement, unlabeled excerpts or citation-integrity failures. Heuristic classifier misses and relevance limitations remain measured outcomes and require separate acceptance thresholds.

## Actual regression results

The final original-stack run passed 40/40 tests in 11.023 seconds. Following the dependency upgrade, `python -m unittest discover -s tests -v` passed all 40 tests in 6.594 seconds, including 11 Phase 5 regressions and all 29 earlier tests. The Windows overload regression initially failed with connection abort error 10053; after bounded request draining, the focused test and both complete suites passed. Python compilation, JavaScript syntax checks and local CLI provisioning/audit smoke checks also passed. Browser interactions have not been manually exercised.

## Residual production release blockers

| Priority | Remaining risk or evidence gap |
|---|---|
| High | Heuristic instruction screening misses novel paraphrases and can quarantine legitimate security documentation. Future LLM integration needs a threat-specific evaluation, tool-argument constraints and model-level safeguards. |
| High | Tenant isolation currently relies on application SQL filters and local database constraints. Enterprise identity, per-user authorization and production database isolation require implementation and negative testing. |
| High | SQLite holds original document bytes locally without application-level encryption at rest. Production key management, access controls, backups and recovery are outstanding. |
| High | The HTTP server is loopback-only with local bearer keys. TLS, production identity, reverse proxy protections and deployment lifecycle remain outstanding. |
| Medium | API audit writes are best effort, retained globally for 10,000 events and locally editable. A durable centralized and protected audit sink is required for production. |
| Medium | Rate/connection/compute caps are process-local; shared tenant limits can be exhausted by another credential in the same tenant. Distributed limits, global capacity controls, slow-client protection and load tests are outstanding. |
| Medium | Retrieval/research quality is demonstrated only on synthetic, small and mostly single-chunk corpora. Several answerable questions remain unsupported and reranking has no demonstrated lift. Representative evaluation and acceptance thresholds remain outstanding. |
| Medium | Runtime package advisory scan reported no known vulnerabilities in seven pins. The Python interpreter patch level, OS security posture, dependency distribution hashes, native libraries and build pipeline remain outside the completed scan. |

Phase 5 provides verified local controls and measured experiments. Production readiness remains NO-GO until release blockers are addressed and the final audit is completed.
