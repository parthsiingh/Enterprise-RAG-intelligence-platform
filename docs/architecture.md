# Architecture and development roadmap

## Phase 1 foundation

The browser and HTTP API use the same local origin. The request handler authenticates an opaque bearer key by hashing it and querying the key registry. Only the authenticated tenant identifier is passed to document operations. SQLite stores tenants, key digests and document metadata. Foreign keys enforce ownership relationships and parameterized queries constrain reads and mutations by tenant. The database opens one connection per operation, enables foreign keys and uses WAL for local concurrency.

```mermaid
flowchart LR
  Browser[Browser workspace] --> API[Local HTTP API]
  API --> Auth[Bearer authentication]
  Auth --> Store[Tenant-aware storage]
  Store --> DB[(SQLite)]
  CLI[Local provisioning CLI] --> Store
```

### Design choices and dependencies

- Python 3.12 standard library for a reproducible initial implementation with minimal setup. Node is optional for syntax verification.
- SQLite is the development persistence baseline. The storage boundary provides a natural migration point for production storage; database-level row security and managed backups require a subsequent phase.
- Tenant-level bearer authentication establishes explicit ownership at the API boundary. Enterprise identity, individual users, roles, key rotation, rate limits and audit logging remain production security work.
- Phase 1 metadata records are retained. Phase 2 adds source and chunk tables without altering their representation.
- Browser credentials are held in JavaScript memory for the current session. Content is rendered as text and the server serves a restrictive content security policy.

## Phase 2 ingestion architecture

```mermaid
flowchart LR
  Upload[Authenticated file upload] --> Validate[UTF-8 validation and SHA-256]
  Validate --> Chunk[Source-aligned chunking]
  Chunk --> Tx[Single SQLite transaction]
  Tx --> Metadata[Document metadata]
  Tx --> Source[Original source bytes and text]
  Tx --> Chunks[Persistent chunks and offsets]
```

The ingestion module validates bounded files and produces deterministic chunks before storage. A write transaction acquires the SQLite write lock before checking the tenant-specific hash constraint, making duplicate retries safe even during concurrent uploads. Composite foreign keys ensure source and chunk ownership matches parent documents. Cascading deletes remove dependent source and chunk records. The schema extends existing Phase 1 databases on startup.

Chunk IDs derive from document ID and ordinal; the source stores a chunking version for future index migrations. Exact character offsets point to extracted text, while original bytes and SHA-256 support provenance verification. Phase 3 consumes these persisted records directly. Any future asynchronous indexing must account for deletion, retry and index consistency.

Supported extraction formats are UTF-8 text and Markdown with a 1 MiB limit. More complex format parsers, persistent job queues and production ingestion capacity require further work. No embedding or external model provider is used in this phase.

## Phase 3 retrieval architecture

```mermaid
flowchart LR
  Query[Authenticated query] --> Snapshot[Tenant-scoped chunk snapshot]
  Snapshot --> BM25[BM25 lexical ranking]
  Snapshot --> LSA[TF-IDF + LSA dense vectors]
  BM25 --> Fusion[Reciprocal rank fusion]
  LSA --> Fusion
  Fusion --> Rerank[Second-stage feature reranker]
  Rerank --> Hits[Source-referenced chunks]
```

Search reads a single consistent SQL statement scoped to the authenticated tenant, joining chunks and sources by both document ID and tenant ID. The local ranking engine computes corpus statistics exclusively from those records. This design immediately reflects committed ingestion or deletion in subsequent searches and avoids a separate index consistency problem. In-flight searches use their original database snapshot.

BM25 uses k1=1.2 and b=0.75. The dense channel combines word unigram/bigram and character 3–5 gram TF-IDF (each capped at 20,000 features), normalizes vectors and fits a deterministic truncated SVD projection up to 64 dimensions. The query uses the same fitted transformation. Small or single-feature corpora use the available dimensions or exact cosine where decomposition is unnecessary. Cosine scores are clipped to nonnegative values. RRF uses k=60 and ranks only positive channel scores. The reranker considers the first max(30, 3 × requested limit) fused candidates and weights query term coverage (0.40), adjacent phrase coverage (0.25), normalized BM25 (0.20) and cosine (0.15). Final ranking ties use source hash and chunk ordinal.

The baseline computes an exact search over at most 2,000 chunks. This bounds individual request work and avoids partial results, but fitting per request is expensive and limits concurrent throughput. A production design should evaluate versioned pretrained embeddings and cross-encoders, persistent indexes with tenant enforcement, workload-based limits, and index lifecycle consistency. The current dependencies are pinned in `requirements.txt`.

Evaluation compares all four modes on the same 20 labeled queries over 18 synthetic documents and persists per-query ranking, timing and relevance metrics. See [Phase 3 evaluation](phase3_evaluation.md). Phase 4 uses the tenant-scoped search implementation and stable source evidence offsets for multi-step orchestration and citations.

## Phase 4 research orchestration and citations

```mermaid
flowchart TD
  Question[Authenticated question] --> Plan[Plan up to 4 tasks]
  Plan --> Retrieve[Reranked retrieval per task]
  Retrieve --> Gate{Term support?}
  Gate -->|No| Refine[One lexical refinement]
  Gate -->|Yes| Verify[Verify candidate provenance]
  Refine --> Verify
  Verify --> Compose[Extractive findings and citations]
  Compose --> Resolve[Authenticated citation resolver]
  Resolve --> VerifySource[Recheck current source bytes and span]
```

The coordinator uses a deterministic, read-only sequence. Planning considers only the question and optional explicit subquestions. Source text remains excerpt data. Retrieved content has no path to add tasks, call tools, change tenant identity, write data or initiate network requests. Phase 5 tests these structural controls with adversarial inputs.

Each subtask makes one reranked retrieval call and at most one lexical fallback. A simple coverage gate requires at least half of distinct research terms to occur in a candidate, and at least two when the task has two or more terms. Common stopwords and generic research phrases are excluded. A fallback query uses up to four longest unique terms. Candidate excerpts are limited to three per task, and the entire workflow is limited to four tasks, eight retrieval calls and a cooperative 30-second budget. These choices favor bounded, traceable behavior, with conservative abstention on weak lexical support.

The final verifier reads candidate chunks and sources through a joint tenant-filtered SQL snapshot. It recomputes the SHA-256 of original bytes, decodes those bytes, compares decoded and persisted source text, checks bounds, extracts the source span, and compares all retrieval provenance fields to the stored records. Candidates that disappear before verification or fail these checks are rejected. Only validated sources are returned in the citation set, with references deduplicated across tasks. The citation resolver independently repeats verification and can check an expected hash and span from the URL; deletion or loss of access produces 404, integrity mismatch produces 409.

The workflow returns a trace and extractive findings rather than inferred claims. It has no durable run history or asynchronous execution. Source locations are immutable through the implemented API until deletion, and citation resolution checks availability at access time. Trace and citation responses inherit API authorization and no-store caching. The budget is cooperative and does not forcibly interrupt in-flight NumPy computation. Complex planning, durable workflow execution, model-backed synthesis and semantic entailment verification require additional design and evaluation.

## Phase 5 security and evaluation architecture

```mermaid
flowchart LR
  Client[Local client] --> Edge[Host, origin, JSON and rate checks]
  Edge --> Auth[Expiring scoped-key authorization]
  Auth --> Store[Tenant-scoped storage]
  Store --> Policy[Source quarantine policy]
  Policy --> Retrieval[Search and research]
  Retrieval --> Verify[Source verification and citation policy]
  Auth --> Audit[Redacted audit events]
  Store --> Audit
```

Authentication resolves a tenant principal and key role from a SHA-256 token digest. Local operator commands issue keys with scoped permissions and expiry, rotate by atomically revoking the previous key, and revoke keys. Existing Phase 1–4 keys receive administrator privileges and a bounded expiry at migration so previously authorized clients continue to function. `/api/v1/me` retains its prior response shape; `/api/v1/access` exposes role and expiry for the dashboard. Every protected route assigns read, write or delete authorization before executing storage or retrieval operations.

Document sources are security-classified as a whole at ingestion; existing records are reclassified when a policy version changes. A tenant-scoped SQL snapshot excludes quarantined sources, and retrieved chunks are screened again. Direct queries and planned subquestions are screened before retrieval, while the final research verifier and citation resolver independently check source policy and exact evidence. Source inspection preserves the original bytes and exposes classification flags. All excerpts carry an untrusted-source label. The heuristic is supplemental to the read-only tool boundary and tenant isolation.

Local resource controls restrict request size, content type, host and origin, JSON parsing, connections, compute concurrency, client and tenant rate, and tenant storage. The API uses fixed audit route categories and redacted request status records, while key lifecycle operations record audit events in their own transactions. Request limits are process-local and audit retention is capped in SQLite. This architecture requires stronger distributed controls and durable monitoring for public deployment.

The security benchmark uses synthetic direct attacks, poisoned source documents, benign controls and tenant/role boundary probes; the independent quality experiment uses new synthetic documents and queries. Both invoke the real HTTP API and retain per-case results. See [Phase 5 security and evaluation report](phase5_security_evaluation.md).

## Phase 6 release candidate architecture

```mermaid
flowchart LR
  Client[Browser or API client] --> Proxy[Caddy TLS proxy]
  Proxy --> App[Private loopback application]
  App --> Auth[JWT verifier and identity mapping]
  Auth --> DB[(Single-instance SQLite)]
  DB --> Cache[Bounded tenant projection cache]
  Cache --> Research[Read-only research and citations]
  App --> Logs[Redacted logs and protected metrics]
  DB --> Backup[Authenticated encrypted backup]
  Backup --> Restore[Verified new restore database]
```

The deployment profile isolates the Python listener in the app/proxy network namespace. Only the proxy ports are published. In proxy mode, the application accepts a configured HTTPS Host and matching Origin, with a single client-IP header from the trusted loopback peer. The public CLI profile requires externally signed JWT access tokens. Local development retains scoped bearer keys and the local TLS profile. JWT access tokens are verified using a fixed public-key set, RS256, type and exact issuer/audience/client/scope/time checks. The server maps issuer and subject to an active local tenant and role. The actual provider remains a target-environment dependency.

The local dense index caches only two tenant snapshots, with a fingerprint over the ordered chunk identities, source hashes and chunk text. A successful ingestion or deletion evicts the tenant entry and prevents in-flight outdated fits from repopulating it. Every request still obtains a fresh tenant-scoped database snapshot before reusing a fitted projection. The lexical scoring and source verification paths operate on current stored data. Model-fit work remains bounded by the existing corpus ceiling and process compute limits; cache entries are local and nonpersistent.

The research support gate now recognizes simple word inflections alongside existing term overlap. The source quarantine policy v3 adds output-control and cross-workspace wording discovered in Phase 5. Classifier limitations and the read-only tool boundary remain explicit.

The service exposes liveness, write/schema readiness and protected aggregate metrics. Redacted response audit events can be exported to a collector via stdout or a cursor-based database export with retention-gap detection. Online SQLite snapshots are authenticated-encrypted using AES-256-GCM and restored to a new path only after authentication, integrity and schema checks. The candidate uses hash-locked wheel dependencies and verified OCI manifest digests. Read [deployment and recovery](deployment.md) for the actual protocol configuration and operational requirements.

## Roadmap derived from the audit requirements

The original master prompt was unavailable, so this roadmap is a proposed sequence based on the supplied audit. Each next phase requires approval.

| Phase | Scope | Dependencies and acceptance evidence |
|---|---|---|
| 1 | Platform foundation | Runnable API, local persistence, tenant provisioning, document metadata, browser interface and tests |
| 2 | Document ingestion | Phase 1 storage and authorization; file validation, content extraction, chunking, retries, duplicate handling and deletion consistency tests |
| 3 | Hybrid retrieval and reranking | Phase 2 indexed chunks; lexical and dense search, fusion, reranking and labeled comparative experiments |
| 4 | Multi-step research and citations | Phase 3 retrieval and stable source spans; bounded orchestration, authorization, evidence resolution and workflow traces |
| 5 | Security and evaluation | All data and agent boundaries; adversarial prompt-injection and cross-tenant tests, versioned evaluation datasets, metrics and regression gates |
| 6 | Production deployment and audit | Prior acceptance evidence; production database and identity, infrastructure, monitoring, load tests, backup, rollback and final readiness review |

Phase 6 establishes a locally tested release candidate. Target infrastructure and issuer integration, representative workload evaluation, managed database isolation and public deployment acceptance remain separate release gates.
