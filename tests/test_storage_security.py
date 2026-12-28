import base64
import hashlib
import http.client
import json
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from rag_platform.identity import AccessTokenVerifier
from rag_platform.ingestion import prepare_source
from rag_platform.operations import generate_key
from rag_platform.research import research, resolve_citation
from rag_platform.retrieval import search
from rag_platform.server import make_server
from rag_platform.storage_crypto import StorageIntegrityError
from rag_platform.storage_migration import migrate_storage
from rag_platform.store import Store


def source(name, text):
    return prepare_source(name, base64.b64encode(text.encode()).decode())


class StorageSecurityTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.key_file = self.directory / "storage.key"
        self.new_key_file = self.directory / "new.key"
        generate_key(self.key_file)
        generate_key(self.new_key_file)

    def encrypted(self):
        return Store(self.directory / "encrypted.sqlite3", key_file=self.key_file)

    def test_encrypted_documents_round_trip_dedup_search_and_citations(self):
        store = self.encrypted()
        a, _ = store.create_tenant("Alpha")
        b, _ = store.create_tenant("Beta")
        text = "Unique confidential marker ZEBRA842. Database backup snapshots run nightly. Café 🧪."
        filename = "private-title-ZEBRA842.txt"
        first, created = store.ingest(a, source(filename, text))
        self.assertTrue(created)
        self.assertEqual(store.ingest(a, source("renamed.txt", text)), (first, False))
        second, _ = store.ingest(b, source(filename, text))
        self.assertNotEqual(first["id"], second["id"])
        self.assertEqual(first["sha256"], hashlib.sha256(text.encode()).hexdigest())
        self.assertEqual(first["byte_size"], len(text.encode()))
        self.assertEqual(store.get_source(a, first["id"])["raw"], text.encode())
        self.assertEqual(store.get_document(a, first["id"])["title"], filename)
        self.assertIsNone(store.get_source(b, first["id"]))
        self.assertEqual(search(store, a, "Database backup", "hybrid")[0]["document_id"], first["id"])
        result = research(store, a, "Database backup")
        self.assertEqual(result["status"], "evidence_found")
        citation = result["citations"][0]
        self.assertEqual(resolve_citation(store, a, citation["citation_id"]), citation)
        self.assertIsNone(resolve_citation(store, b, citation["citation_id"]))
        with store.connect() as db:
            rows = db.execute("SELECT sha256, raw, text, filename, source_hash FROM document_sources ORDER BY tenant_id").fetchall()
            self.assertNotEqual(rows[0]["sha256"], rows[1]["sha256"])
            for row in rows:
                self.assertNotEqual(row["sha256"], first["sha256"])
                for field in ("raw", "text", "filename", "source_hash"):
                    self.assertIsInstance(row[field], bytes)
                    self.assertNotIn(b"ZEBRA842", row[field])
        for path in self.directory.glob("encrypted.sqlite3*"):
            self.assertNotIn(b"ZEBRA842", path.read_bytes())
        reopened = Store(store.path, key_file=self.key_file)
        self.assertTrue(reopened.ready())
        self.assertEqual(reopened.get_source(a, first["id"])["text"], text)

    def test_missing_wrong_key_and_ciphertext_substitution_rejected(self):
        store = self.encrypted()
        a, key = store.create_tenant("Alpha")
        b, _ = store.create_tenant("Beta")
        first = store.ingest(a, source("alpha.txt", "Private alpha backup"))[0]
        other = store.ingest(b, source("beta.txt", "Private beta backup"))[0]
        with self.assertRaises(ValueError):
            Store(store.path)
        with self.assertRaises(ValueError):
            Store(store.path, key_file=self.new_key_file)
        with store.connect() as db:
            db.execute("UPDATE document_sources SET raw = (SELECT raw FROM document_sources WHERE document_id = ?) WHERE document_id = ?",
                       (other["id"], first["id"]))
        with self.assertRaises(StorageIntegrityError):
            store.get_source(a, first["id"])
        with make_server(store, port=0) as server:
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .01})
            thread.start()
            try:
                client = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
                try:
                    client.request("GET", f"/api/v1/documents/{first['id']}/source", headers={"Authorization": f"Bearer {key}"})
                    response = client.getresponse()
                    self.assertEqual(response.status, 409)
                    self.assertNotIn(b"Private beta", response.read())
                finally:
                    client.close()
            finally:
                server.shutdown()
                thread.join()

    def test_tenant_view_authorizer_and_mutation_guards(self):
        store = self.encrypted()
        a, _ = store.create_tenant("Alpha")
        b, _ = store.create_tenant("Beta")
        one = store.create_document(a, "Alpha")
        two = store.create_document(b, "Beta")
        with store.connect(a) as db:
            self.assertEqual([row["id"] for row in db.execute("SELECT id FROM tenant_documents")], [one["id"]])
            for sql in ("SELECT * FROM main.documents", "SELECT * FROM api_keys", "PRAGMA query_only = OFF"):
                with self.subTest(sql=sql), self.assertRaises(sqlite3.DatabaseError):
                    db.execute(sql).fetchall()
        for sql, params in (("DELETE FROM documents WHERE id = ?", (two["id"],)),
                            ("UPDATE documents SET tenant_id = ? WHERE id = ?", (b, one["id"])),
                            ("INSERT INTO documents VALUES (?, ?, ?, ?)", ("bad", b, "bad", 1)),
                            ("DELETE FROM documents", ())):
            with self.subTest(sql=sql), self.assertRaises(sqlite3.IntegrityError):
                with store.connect(a, write=True) as db:
                    db.execute(sql, params)
        self.assertEqual(store.get_document(a, one["id"])["title"], "Alpha")
        self.assertEqual(store.get_document(b, two["id"])["title"], "Beta")

    def test_plaintext_migration_and_rekey_preserve_source_and_identity(self):
        legacy = Store(self.directory / "legacy.sqlite3")
        tenant, key = legacy.create_tenant("Alpha")
        identity = legacy.map_identity("https://issuer.example", "alice", tenant, "reader")
        text = "Unencrypted migration marker 739 and database backup."
        result = legacy.ingest(tenant, source("migration.txt", text))[0]
        citation_id = legacy.get_chunks(tenant, result["id"])[0]["id"]
        before = legacy.path.read_bytes()
        with self.assertRaises(ValueError):
            Store(legacy.path, key_file=self.key_file)
        encrypted_path = self.directory / "migrated.sqlite3"
        migrated = migrate_storage(legacy.path, encrypted_path, self.key_file)
        self.assertEqual(migrated["sources"], 1)
        self.assertEqual(legacy.path.read_bytes(), before)
        self.assertNotIn(b"Unencrypted migration marker 739", encrypted_path.read_bytes())
        encrypted = Store(encrypted_path, key_file=self.key_file)
        self.assertEqual(encrypted.authenticate(key)["id"], tenant)
        self.assertEqual(encrypted.authenticate_identity("https://issuer.example", "alice")["principal_id"], identity)
        self.assertEqual(resolve_citation(encrypted, tenant, citation_id)["quote"], text)
        rotated_path = self.directory / "rotated.sqlite3"
        migrate_storage(encrypted_path, rotated_path, self.new_key_file, self.key_file)
        rotated = Store(rotated_path, key_file=self.new_key_file)
        self.assertEqual(rotated.get_source(tenant, result["id"])["text"], text)
        with self.assertRaises(ValueError):
            Store(rotated_path, key_file=self.key_file)
        with self.assertRaises(FileExistsError):
            migrate_storage(legacy.path, encrypted_path, self.key_file)
        failed = self.directory / "failed.sqlite3"
        with self.assertRaises(ValueError):
            migrate_storage(encrypted_path, failed, self.key_file, self.new_key_file)
        self.assertFalse(failed.exists())

    def test_jwks_reload_rotation_and_invalid_replacement_fail_closed(self):
        issuer = "https://issuer.example"
        first = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        second = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        path = self.directory / "jwks.json"

        def replace(key, kid):
            jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
            jwk.update({"kid": kid, "alg": "RS256", "use": "sig"})
            temp = path.with_suffix(".next")
            temp.write_text(json.dumps({"keys": [jwk]}), encoding="utf-8")
            temp.replace(path)

        now = int(time.time())

        def token(key, kid):
            return jwt.encode({"iss": issuer, "aud": "rag", "sub": "alice", "client_id": "client", "scope": "rag.access",
                               "iat": now, "exp": now + 600, "jti": "test"}, key, algorithm="RS256",
                              headers={"typ": "at+jwt", "kid": kid})

        replace(first, "old")
        verifier = AccessTokenVerifier(issuer, "rag", "client", path)
        self.assertIsNotNone(verifier.verify(token(first, "old")))
        replace(second, "new")
        self.assertIsNone(verifier.verify(token(first, "old")))
        self.assertIsNotNone(verifier.verify(token(second, "new")))
        path.write_text("invalid", encoding="utf-8")
        self.assertIsNone(verifier.verify(token(second, "new")))
        replace(second, "new")
        self.assertIsNotNone(verifier.verify(token(second, "new")))
        path.unlink()
        self.assertIsNone(verifier.verify(token(second, "new")))
