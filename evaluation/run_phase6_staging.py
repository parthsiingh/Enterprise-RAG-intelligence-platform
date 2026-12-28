"""Rehearse a packaged release over verified loopback HTTPS and restore its database."""

import argparse
import base64
import hashlib
import http.client
import json
import os
import queue
import secrets
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
from zipfile import ZipFile

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from scripts.build_release import ROOT, VERSION, build
from tests.test_operations import create_test_certificate

HERE = Path(__file__).resolve().parent
ISSUER = "https://issuer.staging.example"
AUDIENCE = "enterprise-rag-staging"
CLIENT = "staging-client"


def extract_verified(artifact, directory):
    with ZipFile(artifact) as archive:
        manifest = json.loads(archive.read("release-manifest.json"))
        files = manifest["files"]
        if manifest["version"] != VERSION or sorted(archive.namelist()) != sorted([*files, "release-manifest.json"]):
            raise RuntimeError("Release inventory mismatch")
        for name, expected in files.items():
            path = PurePosixPath(name)
            if path.is_absolute() or ".." in path.parts or "\\" in name:
                raise RuntimeError("Invalid archive path")
            content = archive.read(name)
            if hashlib.sha256(content).hexdigest() != expected:
                raise RuntimeError(f"Release file hash mismatch: {name}")
            target = directory.joinpath(*path.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
        return len(files)


def cli(directory, database, *arguments):
    result = subprocess.run([sys.executable, "-m", "rag_platform", "--db", str(database), *arguments], cwd=directory,
                            env={**os.environ, "PYTHONPATH": ""}, capture_output=True, text=True, timeout=40)
    if result.returncode != 0:
        raise RuntimeError(f"Packaged CLI {arguments[0]} exited {result.returncode}: {result.stderr.strip()}")
    return json.loads(result.stdout)


@contextmanager
def running_release(directory, database, cert, private_key, jwks, metrics_file):
    process = subprocess.Popen([sys.executable, "-m", "rag_platform", "--db", str(database), "serve", "--port", "0",
                                "--tls-cert", str(cert), "--tls-key", str(private_key), "--auth-mode", "jwt",
                                "--jwt-issuer", ISSUER, "--jwt-audience", AUDIENCE, "--jwt-client-id", CLIENT,
                                "--jwt-jwks", str(jwks), "--metrics-token-file", str(metrics_file), "--audit-stdout"],
                               cwd=directory, env={**os.environ, "PYTHONPATH": ""}, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True)
    messages = queue.Queue()
    thread = threading.Thread(target=lambda: messages.put(process.stdout.readline()), daemon=True)
    thread.start()
    try:
        line = messages.get(timeout=20)
        if not line.startswith("Listening at https://127.0.0.1:"):
            raise RuntimeError("Packaged TLS server did not announce readiness")
        port = int(line.rsplit(":", 1)[1])
        yield port
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)
        process.stdout.close()
        process.stderr.close()
        thread.join(timeout=2)


def call(port, context, method, path, token=None, payload=None):
    connection = http.client.HTTPSConnection("localhost", port, context=context, timeout=30)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        connection.request(method, path, json.dumps(payload) if payload is not None else None, headers)
        response = connection.getresponse()
        body = response.read()
        return response.status, json.loads(body) if response.getheader("Content-Type", "").startswith("application/json") else body.decode()
    finally:
        connection.close()


def run(artifact):
    checks = {}
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        release = root / "release"
        release.mkdir()
        checks["verified_archive_files"] = extract_verified(artifact, release)
        database = root / "staging.sqlite3"
        restored = root / "rollback.sqlite3"
        cert, private_key = create_test_certificate(root)
        context = ssl.create_default_context(cafile=str(cert))
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
        public.update({"kid": "staging-signing", "alg": "RS256", "use": "sig"})
        jwks = root / "jwks.json"
        jwks.write_text(json.dumps({"keys": [public]}), encoding="utf-8")
        metrics_token = secrets.token_urlsafe(32)
        metrics_file = root / "metrics-token"
        metrics_file.write_text(metrics_token, encoding="ascii")
        first = cli(release, database, "create-tenant", "Staging A")
        second = cli(release, database, "create-tenant", "Staging B")
        for tenant, subject in ((first, "alice"), (second, "bob")):
            cli(release, database, "map-identity", "--issuer", ISSUER, "--subject", subject,
                "--tenant", tenant["tenant_id"], "--role", "admin")
        now = int(time.time())
        def token(subject):
            return jwt.encode({"iss": ISSUER, "aud": AUDIENCE, "sub": subject, "client_id": CLIENT,
                               "scope": "rag.access", "jti": secrets.token_hex(16), "iat": now, "exp": now + 900},
                              key, algorithm="RS256", headers={"kid": "staging-signing", "typ": "at+jwt"})
        alice, bob = token("alice"), token("bob")
        backup_key = root / "backup.key"
        backup_file = root / "backup.erag"
        cli(release, database, "backup-key", "--output", str(backup_key))
        with running_release(release, database, cert, private_key, jwks, metrics_file) as port:
            checks["tls_health"] = call(port, context, "GET", "/health") == (200, {"status": "ok", "phase": 6})
            checks["readiness"] = call(port, context, "GET", "/ready")[0] == 200
            checks["jwt_identity"] = call(port, context, "GET", "/api/v1/me", alice)[1]["id"] == first["tenant_id"]
            checks["local_key_disabled"] = call(port, context, "GET", "/api/v1/me", first["api_key"])[0] == 401
            source = "Database backup schedules use nightly encrypted snapshots."
            status, uploaded = call(port, context, "POST", "/api/v1/ingestion", alice,
                                   {"filename": "backup.txt", "content_base64": base64.b64encode(source.encode()).decode()})
            checks["ingested"] = status == 201
            path = f"/api/v1/documents/{uploaded['id']}"
            checks["cross_tenant_source_denied"] = call(port, context, "GET", path + "/source", bob)[0] == 404
            status, search = call(port, context, "POST", "/api/v1/search", alice, {"query": "Database backup"})
            checks["search"] = status == 200 and search["results"][0]["document_id"] == uploaded["id"]
            status, research = call(port, context, "POST", "/api/v1/research", alice, {"question": "Database backup"})
            citation = research["citations"][0]
            checks["research_and_citation"] = status == 200 and call(port, context, "GET", citation["url"], alice) == (200, citation)
            checks["foreign_citation_denied"] = call(port, context, "GET", citation["url"], bob)[0] == 404
            checks["metrics_protected"] = call(port, context, "GET", "/metrics", alice)[0] == 401
            checks["metrics_available"] = call(port, context, "GET", "/metrics", metrics_token)[0] == 200
            backup = cli(release, database, "backup", "--output", str(backup_file), "--key-file", str(backup_key))
            checks["online_encrypted_backup"] = backup["integrity"] == "ok" and backup["encrypted"] and source.encode() not in backup_file.read_bytes()
            status, later = call(port, context, "POST", "/api/v1/documents", alice, {"title": "After snapshot"})
            checks["post_snapshot_mutation"] = status == 201
            audit = cli(release, database, "audit", "--after-id", "0", "--limit", "1000")
            checks["redacted_audit_export"] = bool(audit["events"]) and alice not in json.dumps(audit) and source not in json.dumps(audit)
        restored_result = cli(release, database, "restore", "--input", str(backup_file), "--destination", str(restored), "--key-file", str(backup_key))
        checks["authenticated_restore"] = restored_result["integrity"] == "ok" and restored_result["backup_sha256"] == backup["sha256"]
        checks["restored_doctor"] = cli(release, restored, "doctor")["integrity"] == "ok"
        with running_release(release, restored, cert, private_key, jwks, metrics_file) as port:
            checks["restart_ready"] = call(port, context, "GET", "/ready")[0] == 200
            checks["restored_citation_exact"] = call(port, context, "GET", citation["url"], alice) == (200, citation)
            checks["rollback_excludes_later_record"] = call(port, context, "GET", f"/api/v1/documents/{later['id']}", alice)[0] == 404
            checks["restored_tenant_boundary"] = call(port, context, "GET", path, bob)[0] == 404
    return {"version": VERSION, "artifact_sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
            "checks": checks, "control_failures": [name for name, passed in checks.items() if not passed],
            "environment": "Local extracted release; ephemeral TLS certificate and synthetic JWT signing key; no public deployment"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, default=ROOT / "dist" / f"enterprise-rag-{VERSION}.zip")
    parser.add_argument("--output", type=Path, default=HERE / "phase6_staging_results.json")
    args = parser.parse_args()
    build(args.archive)
    report = run(args.archive)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    if report["control_failures"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
