import base64
import datetime
import http.client
import json
import secrets
import ssl
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from rag_platform.identity import AccessTokenVerifier
from rag_platform.ingestion import prepare_source
from rag_platform.operations import create_backup, generate_key, restore_backup, verify_database
from rag_platform.retrieval import search
from rag_platform.server import make_server, tls_context
from rag_platform.store import Store


def create_test_certificate(directory):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=1))
                   .not_valid_after(now + datetime.timedelta(days=1))
                   .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
                   .sign(key, hashes.SHA256()))
    cert_path, key_path = directory / "cert.pem", directory / "tls.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return cert_path, key_path


class OperationalTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.store = Store(self.directory / "store.sqlite3")
        self.a, self.key_a = self.store.create_tenant("Alpha")
        self.b, self.key_b = self.store.create_tenant("Beta")

    def ingest(self, tenant, name, text):
        source = prepare_source(name, base64.b64encode(text.encode()).decode())
        return self.store.ingest(tenant, source)[0]

    def start_server(self, **options):
        server = make_server(self.store, port=0, **options)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .01})
        thread.start()
        def close():
            server.shutdown()
            thread.join()
            server.server_close()
        self.addCleanup(close)
        return server

    def request(self, server, method, path, key=None, payload=None, headers=None, context=None):
        if context:
            connection = http.client.HTTPSConnection("localhost", server.server_port, context=context, timeout=10)
        else:
            connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
        request_headers = {"Content-Type": "application/json", **(headers or {})}
        if key:
            request_headers["Authorization"] = f"Bearer {key}"
        try:
            connection.request(method, path, json.dumps(payload) if payload is not None else None, request_headers)
            response = connection.getresponse()
            raw = response.read()
            body = json.loads(raw) if response.getheader("Content-Type", "").startswith("application/json") else raw.decode()
            return response.status, body, response.headers
        finally:
            connection.close()

    def test_encrypted_backup_restore_and_integrity(self):
        original = self.ingest(self.a, "source.txt", "Unique backup marker and source proof.")
        self.store.map_identity("https://issuer.example", "subject-a", self.a, "reader")
        key_file = self.directory / "backup.key"
        generate_key(key_file)
        with self.assertRaises(FileExistsError):
            generate_key(key_file)
        archive = self.directory / "backup.erag"
        result = create_backup(self.store.path, archive, key_file)
        self.assertTrue(result["encrypted"])
        self.assertNotIn(b"Unique backup marker", archive.read_bytes())
        self.ingest(self.a, "later.txt", "A document created after the snapshot.")
        restored = self.directory / "restored.sqlite3"
        self.assertEqual(restore_backup(archive, restored, key_file)["integrity"], "ok")
        self.assertEqual(verify_database(restored)["foreign_key_errors"], 0)
        copy = Store(restored)
        self.assertEqual(copy.get_source(self.a, original["id"])["text"], "Unique backup marker and source proof.")
        self.assertEqual(len(copy.list_documents(self.a)), 1)
        self.assertEqual(len(self.store.list_documents(self.a)), 2)
        self.assertEqual(copy.authenticate(self.key_a)["id"], self.a)
        self.assertEqual(copy.authenticate_identity("https://issuer.example", "subject-a")["role"], "reader")
        self.assertIsNone(copy.get_document(self.b, original["id"]))
        with self.assertRaises(FileExistsError):
            restore_backup(archive, restored, key_file)
        with self.assertRaises(FileExistsError):
            create_backup(self.store.path, archive, key_file)

    def test_backup_rejects_wrong_key_and_tampering_without_publication(self):
        key, wrong_key = self.directory / "key", self.directory / "wrong.key"
        generate_key(key)
        generate_key(wrong_key)
        archive = self.directory / "backup.erag"
        create_backup(self.store.path, archive, key)
        destination = self.directory / "unpublished.sqlite3"
        with self.assertRaisesRegex(ValueError, "authentication failed"):
            restore_backup(archive, destination, wrong_key)
        self.assertFalse(destination.exists())
        damaged = self.directory / "damaged.erag"
        data = bytearray(archive.read_bytes())
        data[-20] ^= 1
        damaged.write_bytes(data)
        with self.assertRaisesRegex(ValueError, "authentication failed"):
            restore_backup(damaged, destination, key)
        self.assertFalse(destination.exists())

    def test_readiness_metrics_and_tls(self):
        cert, private_key = create_test_certificate(self.directory)
        context = ssl.create_default_context(cafile=str(cert))
        operator_token = secrets.token_urlsafe(32)
        server = self.start_server(tls_context=tls_context(cert, private_key), metrics_token=operator_token)
        status, body, headers = self.request(server, "GET", "/health", context=context)
        self.assertEqual(status, 200)
        self.assertEqual(body["phase"], 6)
        self.assertIn("max-age", headers["Strict-Transport-Security"])
        self.assertEqual(self.request(server, "GET", "/ready", context=context)[0], 200)
        with patch.object(self.store, "ready", return_value=False):
            self.assertEqual(self.request(server, "GET", "/ready", context=context)[0], 503)
        self.assertEqual(self.request(server, "GET", "/api/v1/me", self.key_a, context=context)[0], 200)
        self.assertEqual(self.request(server, "GET", "/metrics", self.key_a, context=context)[0], 401)
        status, metrics, _ = self.request(server, "GET", "/metrics", operator_token, context=context)
        self.assertEqual(status, 200)
        self.assertIn('rag_http_requests_total{route="/api/v1/me",status="200"}', metrics)
        self.assertIn('rag_http_requests_total{route="/ready",status="503"}', metrics)
        self.assertNotIn(self.a, metrics)
        self.assertNotIn(self.key_a, metrics)
        self.assertEqual(self.request(server, "GET", "/api/v1/me", self.key_a,
                         headers={"Origin": f"https://localhost:{server.server_port}"}, context=context)[0], 200)
        self.assertEqual(self.request(server, "GET", "/api/v1/me", self.key_a,
                         headers={"Origin": f"http://localhost:{server.server_port}"}, context=context)[0], 403)

    def test_explicit_proxy_boundary(self):
        server = self.start_server(public_origin="https://rag.example.test", ip_rate=2, metrics_token=secrets.token_urlsafe(32))
        proxied = {"Host": "rag.example.test", "Origin": "https://rag.example.test", "X-RAG-Client-IP": "192.0.2.10"}
        self.assertEqual(self.request(server, "GET", "/api/v1/me", self.key_a)[0], 400)
        self.assertEqual(self.request(server, "GET", "/api/v1/me", self.key_a, headers={"Host": "rag.example.test"})[0], 400)
        self.assertEqual(self.request(server, "GET", "/api/v1/me", self.key_a, headers=proxied)[0], 200)
        self.assertEqual(self.request(server, "GET", "/api/v1/me", self.key_a, headers=proxied)[0], 200)
        self.assertEqual(self.request(server, "GET", "/api/v1/me", self.key_a, headers=proxied)[0], 429)
        second = {**proxied, "X-RAG-Client-IP": "192.0.2.11"}
        self.assertEqual(self.request(server, "GET", "/api/v1/me", self.key_a, headers=second)[0], 200)
        self.assertEqual(self.request(server, "GET", "/metrics", server.metrics_token, headers=second)[0], 404)
        self.assertEqual(self.request(server, "GET", "/ready")[0], 200)

    def test_jwt_signature_claims_roles_and_tenants(self):
        issuer, audience, client = "https://issuer.example", "rag-api", "rag-client"
        signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(signing_key.public_key()))
        public.update({"kid": "key1", "alg": "RS256", "use": "sig"})
        jwks = self.directory / "jwks.json"
        jwks.write_text(json.dumps({"keys": [public]}))
        verifier = AccessTokenVerifier(issuer, audience, client, jwks)
        self.store.map_identity(issuer, "alice", self.a, "reader")
        self.store.map_identity(issuer, "bob", self.b, "writer")
        document = self.ingest(self.b, "secret.txt", "Private tenant information.")
        server = self.start_server(identity_verifier=verifier)
        now = int(time.time())
        base = {"iss": issuer, "aud": audience, "client_id": client, "sub": "alice", "jti": "token-1",
                "iat": now, "exp": now + 600, "scope": "rag.access", "tenant_id": self.b, "role": "admin"}

        def token(claims=None, key=signing_key, token_type="at+jwt", kid="key1"):
            return jwt.encode({**base, **(claims or {})}, key, algorithm="RS256", headers={"typ": token_type, "kid": kid})

        alice = token()
        self.assertEqual(self.request(server, "GET", "/api/v1/me", alice)[1]["id"], self.a)
        self.assertEqual(self.request(server, "GET", "/api/v1/access", alice)[1]["role"], "reader")
        path = f"/api/v1/documents/{document['id']}"
        self.assertEqual(self.request(server, "GET", path, alice)[0], 404)
        self.assertEqual(self.request(server, "DELETE", path, alice)[0], 403)
        self.assertEqual(self.request(server, "GET", path, token({"sub": "bob"}))[0], 200)
        for invalid in (self.key_a, token({"iss": "https://wrong.example"}), token({"aud": "wrong"}),
                        token({"scope": "other"}), token({"client_id": "wrong"}), token({"sub": "missing"}),
                        token({"exp": now - 1, "iat": now - 2}), token({"exp": now + 7200}),
                        token(key=other_key), token(token_type="JWT"), token(kid="unknown")):
            self.assertEqual(self.request(server, "GET", "/api/v1/me", invalid)[0], 401)
        self.assertTrue(self.store.revoke_identity(issuer, "alice"))
        self.assertEqual(self.request(server, "GET", "/api/v1/me", alice)[0], 401)
        events = self.store.audit_events(self.a)
        self.assertTrue(any(event["principal_id"] and event["status"] == 200 for event in events))
        self.assertNotIn(alice, json.dumps(events))

    def test_audit_export_detects_retention_gap(self):
        with patch("rag_platform.store.AUDIT_RETENTION", 2):
            for index in range(4):
                self.store.record_audit(self.a, "reader", "/api/v1/me", "GET", 200, str(index))
        result = self.store.export_audit(0, 1)
        self.assertTrue(result["retention_gap"])
        self.assertEqual(len(result["events"]), 1)
        next_page = self.store.export_audit(result["next_after_id"], 2)
        self.assertFalse(next_page["retention_gap"])
        self.assertEqual(len(next_page["events"]), 1)
        self.assertGreater(next_page["next_after_id"], result["next_after_id"])

    def test_dense_cache_is_tenant_scoped_and_invalidated(self):
        a = self.ingest(self.a, "alpha.txt", "Alpha secret backup documents")
        b = self.ingest(self.b, "beta.txt", "Beta confidential backup documents")
        for tenant, own in ((self.a, a), (self.b, b)):
            self.assertEqual(search(self.store, tenant, "backup documents", "dense")[0]["document_id"], own["id"])
            self.assertEqual(search(self.store, tenant, "backup documents", "dense")[0]["document_id"], own["id"])
        self.assertEqual(self.store.retrieval_cache.stats(), {"hits": 2, "misses": 2, "entries": 2})
        self.store.delete_document(self.a, a["id"])
        self.assertEqual(search(self.store, self.a, "backup documents", "dense"), [])
        replacement = self.ingest(self.a, "replacement.txt", "New backup documentation")
        self.assertEqual(search(self.store, self.a, "backup documents", "dense")[0]["document_id"], replacement["id"])
        self.assertEqual(self.store.retrieval_cache.stats()["misses"], 3)
        self.assertEqual(search(self.store, self.b, "backup documents", "dense")[0]["document_id"], b["id"])
