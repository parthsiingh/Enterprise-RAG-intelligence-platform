# Release candidate deployment and recovery

## Scope and prerequisites

The Phase 6 deployment candidate is a single-instance, loopback-bound Python application behind a Caddy HTTPS reverse proxy. A Docker Compose manifest, digest-pinned base/proxy images and wheel-hash-locked Python dependencies are supplied. The application supports a direct TLS mode for a local staging rehearsal and an explicit trusted reverse-proxy profile. The source release archive can run with the same pinned dependencies outside Docker.

The supplied setup is a deployment candidate. A live public release requires a verified Docker host, approved target domain, DNS and certificate issuance, a compatible enterprise identity provider, protected volume and backup storage, and centralized monitoring. The application uses SQLite and process-local limits; keep exactly one application instance with a local filesystem. Managed multi-user database isolation, high availability and distributed rate limits require additional architecture and verification.

## Prepare the release

On a host with Python 3.12, install the exact wheel lock:

```powershell
python -m venv .venv
& .\.venv\Scripts\python.exe -m pip install --require-hashes --only-binary=:all: -r requirements.lock
& .\.venv\Scripts\python.exe -m pip check
& .\.venv\Scripts\python.exe -m unittest discover -s tests -v
& .\.venv\Scripts\python.exe scripts/build_release.py
```

The lock includes the seven previous runtime pins plus cryptography, cffi, pycparser and PyJWT. Container images use verified OCI index digests in `Dockerfile`, `compose.yaml` and `deploy/images.json`. The source archive includes only runtime code, deployment files, dependency locks, documentation and a SHA-256 manifest. Source data, credentials, virtual environments and backups are excluded.

## Configure identity and secrets

The public reverse-proxy profile requires JWT bearer authentication. Configure a trusted identity provider to issue signed OAuth 2.0 JWT access tokens with `typ=at+jwt`, `alg=RS256`, an approved signing key of at least 2048 bits, the configured issuer, audience, client ID and required access scope. Tokens require subject, issued-at, expiry and JWT ID claims, have a maximum lifetime of one hour, and are verified locally against a trusted JWKS file. ID tokens and local opaque keys are rejected in JWT mode. No token-provided key locations or algorithms are used. Rotate the administrator-provided JWKS file and restart the application during issuer signing-key rotation.

The resource server uses a trusted operator mapping from issuer and subject to its own tenant and role. Tenant and role claims in a token are not authorization inputs. The browser accepts the issued access token in the existing connection form; a provider-native login/refresh flow is outstanding. Mapping revocation is checked on each authenticated request and immediately denies subsequent requests from that identity.

Create the configuration from `deploy/.env.example`. Replace placeholder issuer, audience and client values with the real resource registration. Save the trusted public JWKS in a protected input file obtained from the issuer through an authenticated administrative process. Generate an independent random metrics bearer token (at least 32 URL-safe characters) in `secrets/metrics-token`; keep it out of version control. Ensure the files and data directory are readable by the application user (UID 10001 in the image). Protect the data and backup volumes with host encryption and restrictive ACLs.

For local direct-TLS staging with test-only certificates, use a certificate/key pair trusted by the test client:

```powershell
python -m rag_platform --db data/staging.sqlite3 serve --port 8443 --tls-cert secrets/tls-cert.pem --tls-key secrets/tls-key.pem --metrics-token-file secrets/metrics-token
```

This listener binds to loopback. JWT mode can additionally be selected with `--auth-mode jwt --jwt-issuer <issuer> --jwt-audience <audience> --jwt-client-id <client-id> --jwt-jwks <trusted-jwks-file>`. The ordinary local HTTP profile and scoped local keys remain available for development.

## Container deployment rehearsal

The default Compose host binding is loopback. For staging, set `RAG_PUBLIC_ORIGIN=https://localhost:8443` and `RAG_HTTPS_PORT=8443`. Caddy and the application share one network namespace. The application binds only to `127.0.0.1:8000`, and the published ports belong to Caddy. Caddy preserves the configured public Host, overwrites the internal client-address header, terminates TLS, caps request bodies and timeouts, and denies public metrics access. The application verifies the public HTTPS origin and accepts the forwarded client address only in this explicitly configured local-proxy profile.

```sh
cp deploy/.env.example .env
# Populate approved identity configuration and secret files before starting.
docker compose config --quiet
docker compose build --pull
docker compose up -d
docker compose ps
docker compose exec app python -m rag_platform doctor
```

For a real domain after release approval, align `RAG_PUBLIC_ORIGIN`, `RAG_HTTPS_PORT` (normally 443), `RAG_HTTP_PORT` (normally 80) and `RAG_BIND_ADDRESS` with the approved host network and DNS. Configure certificate trust and confirm renewal. Keep backend port 8000 private. Do not place the public listener behind an additional proxy unless trusted-client-IP handling is redesigned and tested for that topology. Verify the pinned images using the applicable container vulnerability scanner and apply approved digest upgrades before relying on them operationally.

Provision a tenant and map an identity from a trusted operator shell:

```sh
docker compose exec app python -m rag_platform create-tenant "Research Team"
docker compose exec app python -m rag_platform map-identity --issuer https://id.example.com --subject '<issuer-subject>' --tenant '<tenant-id>' --role admin
docker compose exec app python -m rag_platform revoke-identity --issuer https://id.example.com --subject '<issuer-subject>'
```

The tenant bootstrap command prints a scoped local key once. The JWT deployment does not accept it. Treat all commands that directly access SQLite as trusted operator operations. Provider-side token revocation and session handling depend on the actual issuer; short token lifetime and local identity revocation bound residual access.

## Monitoring and readiness

`GET /health` is a lightweight liveness response. `GET /ready` checks the existing database, required schema and immediate write-lock availability. `doctor` performs a full SQLite integrity and foreign-key check. Use `ready` for container health; transient database contention can cause a temporary 503.

`GET /metrics` returns Prometheus-format aggregate request counters, cumulative duration sums, audit-write errors, connection rejections and process uptime. It requires a distinct operator bearer token and is blocked by the public Caddy route. Scrape locally in the isolated service namespace, from an approved collector. Labels are fixed categories and status codes, with no query text, identifiers, credentials or source material. Metrics are process-local and reset on restart.

Enable `--audit-stdout` (the Compose profile does) for structured redacted HTTP audit records that can be forwarded by the platform log collector. For database event export, including local key and identity lifecycle events, use:

```sh
docker compose exec app python -m rag_platform audit --after-id 0 --limit 1000
```

Persist `next_after_id` in an external collector for incremental collection and alert on `retention_gap=true`. The Compose log driver rotates locally; configure durable protected log export and retention on the deployment platform. Power-loss recovery, production alerting delivery and distributed tracing require live-environment verification.

## Encrypted backup and recovery

Use the trusted local operator interface. A backup uses SQLite's online backup API for a consistent snapshot, authenticated AES-256-GCM encryption with a fresh nonce, and an exclusive atomic publication to a new file. It verifies the snapshot's schema, database integrity and foreign keys before encryption. A restore authenticates the ciphertext, validates the decrypted SQLite snapshot and publishes a new database file. Existing destination files and sidecars are rejected. Temporary plaintext exists on the database or restore volume; those volumes must be encrypted and access-restricted. The backup key is separate from the database and encrypted archive and must be escrowed in an approved secret manager. Loss of that key makes recovery impossible.

```powershell
python -m rag_platform backup-key --output secrets/backup.key
python -m rag_platform --db data/platform.sqlite3 backup --output backups/platform.erag --key-file secrets/backup.key
python -m rag_platform restore --input backups/platform.erag --destination data/restored.sqlite3 --key-file secrets/backup.key
python -m rag_platform --db data/restored.sqlite3 doctor
```

Within containers, use an approved protected backup mount and a separately managed key-file mount. The default Compose profile does not mount a backup destination or key. Choose a backup interval and retention based on the approved RPO/RTO, copy encrypted archives off-host, and routinely perform recovery drills. Retain current and prior image digests and a verified encrypted database snapshot before any upgrade. Schema migration from earlier phases is additive; the backup utility accepts Phase 5 and current snapshots.

For rollback, stop the affected instance, restore its verified pre-upgrade archive into a fresh path, and point the candidate or prior compatible image at that path. Verify the restored database, health, tenant access, source hash, citation resolution and expected version before switching traffic. Never overwrite a running database or copy SQLite's main file while WAL writes are in progress. This repository tests recovery to a new path and an actual restarted local process; image-level rollback and traffic switching require the target environment.

## Release gates

- All unit/integration tests and evaluation control invariants pass on pinned dependencies.
- Dependency and container scans, patched interpreter/OS, protected secrets and encrypted persistent storage are verified.
- Actual enterprise issuer integration, role mapping, key rotation and revocation are validated using non-production identities.
- Deployment, readiness, backup/restore, rollback and alert delivery are rehearsed in the target environment.
- Representative retrieval/research relevance, injection resistance, capacity and service-level targets are agreed and met.

No public deployment should be approved while the final audit has a NO-GO disposition.
