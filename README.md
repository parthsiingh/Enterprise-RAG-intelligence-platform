# Enterprise RAG Intelligence Platform

Phase 6 provides a tenant-aware document library, ingestion service, hybrid retrieval, reranking, bounded research with verified citations, security controls and a single-instance deployment candidate. The project uses Python 3.12 and SQLite with a browser interface served by the same process. Runtime dependencies are version- and wheel-hash-locked. The browser needs no JavaScript build dependencies.

## Quick start

From the repository root:

```powershell
python -m venv .venv
& .\.venv\Scripts\python.exe -m pip install --require-hashes --only-binary=:all: -r requirements.lock
& .\.venv\Scripts\python.exe -m rag_platform create-tenant "Research Team"
& .\.venv\Scripts\python.exe -m rag_platform serve
```

Tenant creation prints a tenant identifier and API key once. Store the key securely. Open `http://127.0.0.1:8000` and enter the key to upload UTF-8 text or Markdown files, search source evidence, run multi-step research, verify citations, inspect source text, delete documents and register metadata-only records.

Use `python -m rag_platform --db path/to/database.sqlite3 serve --port 8001` to select a database and port. `RAG_DB` also selects the database. Tenant creation and the server must use the same database. Revoke a key with `python -m rag_platform revoke-key`, which prompts for the secret.

## Access control and local security policy

The initial tenant key has administrator permissions. New keys expire after 90 days by default; a local operator can issue scoped keys with a 1–365 day lifetime, rotate active keys atomically, and revoke keys. Existing keys are upgraded to administrator keys with a 90-day expiration when their database is first opened by Phase 5.

```powershell
python -m rag_platform issue-key <tenant-id> --role reader --ttl-days 30
python -m rag_platform rotate-key --ttl-days 90
python -m rag_platform revoke-key
python -m rag_platform audit --tenant <tenant-id> --limit 100
```

Use the project virtual environment's Python for all commands. Key rotation and revocation prompt for the current key. The local CLI accesses database files directly and is reserved for trusted operators. Keys are printed once and only their digests are persisted.

| Role | Permissions |
|---|---|
| `reader` | Read metadata and sources, search, research and resolve citations |
| `writer` | Reader operations and document creation/ingestion |
| `admin` | Writer operations and document deletion |

Local limits include 120 protected API requests per minute per tenant across its keys, 600 HTTP requests per minute per client address, 30 failed authentication requests per minute per client address, 32 active connections, and four concurrent search/research operations. Rate limits return 429 with `Retry-After`; saturated compute capacity returns 503. A tenant may have up to 5,000 document records and 100 MiB of original source bytes. The search engine's existing 2,000-chunk limit still applies. Duplicate uploads return the existing record without consuming storage quota.

API audit events retain the latest 10,000 entries in SQLite with request ID, timestamp, tenant, role, fixed route category, method and response status. Raw keys, bodies, queries and source content are excluded. A local operator can inspect events using the CLI. API logging is best effort and the local audit store is not tamper-resistant; production audit export and retention remain required.

The prompt-injection policy normalizes Unicode and checks for instruction override, role impersonation, secret disclosure, tool and tenant manipulation, encoded instructions, output control and active markup. Direct suspicious search and research inputs return 403. Entire suspicious documents, including their other chunks, are quarantined from all four search modes and citation use. The original source remains accessible to authorized readers for inspection and deletion. Ingestion and source responses expose `security_flags` and the `policy_version`. A source that passes screening is still explicitly marked `untrusted_source` when returned as search evidence or a citation. Screening is heuristic and can miss paraphrases or quarantine legitimate security discussions; the research coordinator's read-only tool boundary and authenticated tenant scope are independent controls.

The candidate also supports an explicit JWT-only authentication profile using a trusted local JWKS, issuer, resource audience, client ID, scope and operator-managed identity-to-tenant/role mappings. Signature and access-token type, claims and expiry are verified; local opaque keys are denied in JWT mode. See [deployment and recovery](docs/deployment.md) for configuration, TLS, protected metrics, encrypted backups and restore instructions.

## API

All `/api/v1` routes require `Authorization: Bearer <credential>`. Local mode accepts an issued tenant key; JWT mode accepts a verified mapped access token. JSON request bodies use `Content-Type: application/json`. Tenant identity is resolved server-side. Document identifiers are UUIDs.

| Method | Path | Success |
|---|---|---|
| GET | `/health` | 200, process liveness |
| GET | `/ready` | 200, existing writable database and schema readiness; 503 otherwise |
| GET | `/metrics` | 200, protected aggregate operational metrics if enabled |
| GET | `/api/v1/me` | 200, tenant ID and name |
| GET | `/api/v1/access` | 200, key role, permissions and expiry timestamp |
| GET | `/api/v1/documents?limit=50&offset=0` | 200, paginated records (maximum 100 per page) |
| POST | `/api/v1/documents` | 201, new record from `{"title":"Example"}` |
| GET | `/api/v1/documents/{id}` | 200, record |
| DELETE | `/api/v1/documents/{id}` | 200, deletion confirmation |
| POST | `/api/v1/ingestion` | 201, ingested document summary; 200, duplicate retry |
| GET | `/api/v1/documents/{id}/source` | 200, source metadata, extracted text and original base64 bytes |
| GET | `/api/v1/documents/{id}/chunks?limit=50&offset=0` | 200, paginated source chunks |
| POST | `/api/v1/search` | 200, ranked evidence chunks |
| POST | `/api/v1/research` | 200, research findings, verified citations and execution trace |
| GET | `/api/v1/citations/{id}` | 200, verified current citation |

Errors contain an `error` string. Unknown or out-of-tenant records return 404; invalid credentials return 401. Client-supplied tenant IDs are rejected by the creation endpoint.

## Ingestion contract

Upload `.txt`, `.md` or `.markdown` files using the browser or send JSON to the ingestion API. For example, `{"filename":"notes.txt","content_base64":"SGVsbG8="}` ingests the UTF-8 text `Hello`.

- Each file is limited to 1 MiB of decoded bytes. Invalid base64, malformed UTF-8, empty or NUL-containing text, unsupported extensions and path-like filenames are rejected. Oversized HTTP request bodies return 413. Other invalid file payloads return 400.
- Original bytes, SHA-256 hash, extracted text and chunking version are retained. Optional UTF-8 BOMs are excluded from extracted text; line endings and other Unicode characters are preserved.
- Chunks use up to 800 Unicode code points with 120-code-point overlap and nearby whitespace boundaries. `start_offset` and `end_offset` are half-open offsets into the extracted source text. Each chunk has a stable ID and ordinal.
- Identical original bytes within one tenant return the existing document and chunk count, even when submitted under a new filename. A different tenant can ingest the same bytes independently.
- Metadata, source and chunks are committed together. Failed writes roll back, requests can be retried, and document deletion cascades to its source and chunks. Existing Phase 1 metadata-only records remain accessible and return 404 for source and chunk endpoints.
- Ingestion is synchronous. PDF and Office extraction remain outstanding. Persistent chunks feed the local retrieval engine.

## Retrieval contract

POST `/api/v1/search` with `{"query":"database backup","mode":"reranked","limit":5}`. The mode and limit are optional and default to `reranked` and 5. Queries contain 1–500 characters including at least one searchable term. Limits are integers from 1 to 20.

| Mode | Ranking algorithm |
|---|---|
| `lexical` | Okapi BM25 on case-folded word tokens |
| `dense` | Word and character TF-IDF, corpus-trained LSA vectors up to 64 dimensions and cosine similarity |
| `hybrid` | Reciprocal rank fusion of BM25 and dense rankings |
| `reranked` | Hybrid candidate reranking using term coverage, adjacent query phrases, normalized BM25 and cosine similarity |

Each hit includes its document and chunk ID, source filename and SHA-256, chunk ordinal, exact character offsets, excerpt, rank, final score and component scores. The response also identifies the mode and ranking method version. Component scores for a disabled retrieval channel are zero. Scores are ranking signals and are not calibrated probabilities. A source can contribute multiple chunks. To verify an excerpt, fetch the document's source text and slice it using the returned offsets.

The engine builds each ranking from a single tenant-scoped snapshot of committed chunks. Fitted dense projections are reused in a bounded two-tenant, process-local cache keyed to the exact snapshot fingerprint; successful ingestion and deletion invalidate that tenant's cached model. No external embedding provider, global search index or cross-tenant statistics are used. Empty corpora and nonmatching queries may return an empty list. Queries containing no searchable words return 400. A tenant with more than 2,000 eligible chunks receives a 503 rather than a silently truncated search; ingestion and source inspection remain available. Cold corpus fitting and exact scanning limit scalability. LSA is a statistical baseline, with weaker general paraphrase understanding than pretrained semantic models. See the [evaluation report](docs/phase3_evaluation.md) for measured comparisons and limitations.

## Research and citation contract

POST `/api/v1/research` with an authenticated JSON request:

```json
{
  "question": "Compare backup and disaster recovery policies",
  "subquestions": ["Nightly database backup snapshots", "Recovery time objective"]
}
```

`subquestions` is optional. If omitted, the planner splits the question on conjunctions (`and`, `and then`), question marks, semicolons and line breaks. Supply explicit subquestions when a comparison or compound sentence needs more precise decomposition. The planner accepts up to four unique research tasks, each at most 500 characters.

The read-only workflow retrieves reranked results for each task. When no candidate meets a conservative term-overlap check, it tries one compact lexical refinement. Up to three supported chunks per task proceed to verification against current source storage. The workflow executes at most eight retrieval calls and uses a cooperative 30-second time budget checked between operations. An operation already running is not forcibly interrupted.

The response contains:

- `status`: `evidence_found`, `partial_evidence` or `insufficient_evidence` according to task coverage.
- `answer`: a concise coverage summary. Actual extractive findings are the source quotes associated with each task through its `citation_ids`.
- `findings`: planned questions, evidence status and citation references for each task.
- `citations`: deduplicated verified chunks with stable citation and document IDs, filename, SHA-256, exact source offsets, quote and a resolver URL pinned to the hash and span.
- `trace`: plan, retrieval/refinement, verification and composition events, including candidate and rejection counts.

Follow a citation's `url` with the same bearer authentication. Resolution rechecks original bytes, source hash, decoded source text, stored offsets and extracted quote. Missing, deleted or out-of-tenant citations return 404. Corrupt evidence or a mismatched expected hash/span returns 409. A workflow that encounters the corpus ceiling or cooperative time budget returns 503 with a stop trace; malformed requests return 400.

This implementation uses a deterministic extractive coordinator, not a configured LLM. Its term-overlap threshold can miss relevant paraphrases or select merely related evidence, and it does not assert that an excerpt entails an answer. It provides a verified source-reading workflow with a reproducible execution path. More advanced reasoning and full adversarial evaluation remain subsequent work.

## Verification

```powershell
python -m unittest discover -s tests -v
python -m compileall -q rag_platform
node --check rag_platform/static/app.js
python -m evaluation.run_phase3 --output evaluation/phase6_phase3_results.json
python -m evaluation.run_phase4 --output evaluation/phase6_phase4_results.json
python -m evaluation.run_phase5 --security-fixture evaluation/phase6_security_cases.json --output evaluation/phase6_quality_security_results.json
python -m evaluation.run_phase6_load
python -m evaluation.run_phase6_staging
```

Node is optional and used only for the JavaScript syntax check. Integration tests and evaluations open ephemeral loopback ports and temporary databases. The release rehearsal builds and verifies the source archive and runs an extracted copy. Results are retained in `evaluation/` and the source release in `dist/`. See [project status](PROJECT_STATUS.md) for actual results and [architecture](docs/architecture.md) for phase dependencies. The source archive includes runtime and deployment documentation; audit results and evaluation fixtures are retained in the project repository.

The [Phase 5 security and evaluation report](docs/phase5_security_evaluation.md) records the earlier adversarial experiments and known release blockers. The optional dependency audit uses `pip-audit==2.10.1` and the eleven pinned runtime packages; it is not part of the application runtime requirements.

## Deployment status

The [deployment runbook](docs/deployment.md) describes the single-instance TLS/proxy candidate, token authentication, recovery and release gates. The codebase is not approved for public production release until the target infrastructure, enterprise issuer, database isolation, storage encryption, monitoring, rollback and representative quality and load requirements are validated. See the final audit in the source repository for the readiness disposition.
