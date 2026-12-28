import hashlib
import json
import secrets
import sqlite3
import time
import uuid
from contextlib import closing, contextmanager
from pathlib import Path

from .ingestion import CHUNK_VERSION, chunk_text
from .retrieval import RetrievalCache
from .operations import read_key
from .storage_crypto import ENCRYPTED_MODE, PLAIN_MODE, StorageCipher, open_profile
from .tenant_scope import scope_connection
from .security import (AUDIT_RETENTION, DEFAULT_KEY_TTL_DAYS, MAX_TENANT_DOCUMENTS,
                       MAX_TENANT_SOURCE_BYTES, POLICY_VERSION, ROLES, StorageLimitError, instruction_flags, key_expiry)


class Store:
    def __init__(self, path, key_file=None):
        self.path = Path(path)
        self.retrieval_cache = RetrievalCache()
        self.cipher = None
        existing = self.path.is_file() and self.path.stat().st_size > 0
        new_key = read_key(key_file) if key_file and not existing else None
        # Verify a pre-existing profile before creating or migrating any schema.
        if existing:
            with closing(sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
                db.row_factory = sqlite3.Row
                tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
                profile = db.execute("SELECT * FROM storage_profile WHERE id = 1").fetchone() if "storage_profile" in tables else None
                if profile is None and "documents" in tables and db.execute("SELECT 1 FROM documents WHERE typeof(title) = 'blob' LIMIT 1").fetchone():
                    raise ValueError("Storage profile is missing from encrypted data")
                self.cipher = open_profile(profile, key_file)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.execute("PRAGMA journal_mode = WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS tenants (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS api_keys (
                    digest TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL REFERENCES tenants(id),
                    revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1))
                );
                CREATE TABLE IF NOT EXISTS documents (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL REFERENCES tenants(id),
                    title TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS documents_tenant_created
                    ON documents(tenant_id, created_at DESC, id DESC);
                CREATE UNIQUE INDEX IF NOT EXISTS documents_id_tenant
                    ON documents(id, tenant_id);
                CREATE TABLE IF NOT EXISTS document_sources (
                    document_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    media_type TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    raw BLOB NOT NULL,
                    text TEXT NOT NULL,
                    chunk_version TEXT NOT NULL,
                    UNIQUE(tenant_id, sha256),
                    UNIQUE(document_id, tenant_id),
                    FOREIGN KEY(document_id, tenant_id) REFERENCES documents(id, tenant_id) ON DELETE CASCADE
                );
                CREATE TABLE IF NOT EXISTS document_chunks (
                    id TEXT PRIMARY KEY,
                    document_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
                    start_offset INTEGER NOT NULL CHECK(start_offset >= 0),
                    end_offset INTEGER NOT NULL CHECK(end_offset > start_offset),
                    text TEXT NOT NULL,
                    UNIQUE(document_id, ordinal),
                    FOREIGN KEY(document_id, tenant_id) REFERENCES document_sources(document_id, tenant_id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS chunks_tenant_document
                    ON document_chunks(tenant_id, document_id, ordinal);
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_id TEXT NOT NULL,
                    occurred_at INTEGER NOT NULL,
                    tenant_id TEXT,
                    role TEXT,
                    operation TEXT NOT NULL,
                    method TEXT NOT NULL,
                    status INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS audit_tenant_id ON audit_events(tenant_id, id DESC);
                CREATE TABLE IF NOT EXISTS external_identities (
                    id TEXT PRIMARY KEY,
                    issuer TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    tenant_id TEXT NOT NULL REFERENCES tenants(id),
                    role TEXT NOT NULL CHECK(role IN ('reader','writer','admin')),
                    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0, 1)),
                    UNIQUE(issuer, subject)
                );
                CREATE TABLE IF NOT EXISTS storage_profile (
                    id INTEGER PRIMARY KEY CHECK(id = 1), mode TEXT NOT NULL,
                    salt BLOB, key_check BLOB
                );
            """)
            db.execute("BEGIN IMMEDIATE")
            profile = db.execute("SELECT * FROM storage_profile WHERE id = 1").fetchone()
            if profile is None:
                if key_file:
                    if existing or db.execute("SELECT 1 FROM documents LIMIT 1").fetchone():
                        raise ValueError("Existing plaintext database requires migration to a new encrypted file")
                    salt = secrets.token_bytes(32)
                    self.cipher = StorageCipher(new_key, salt)
                    db.execute("INSERT INTO storage_profile VALUES (1, ?, ?, ?)", (ENCRYPTED_MODE, salt, self.cipher.check_value()))
                else:
                    db.execute("INSERT INTO storage_profile VALUES (1, ?, NULL, NULL)", (PLAIN_MODE,))
            else:
                self.cipher = open_profile(profile, key_file)
            key_columns = {row["name"] for row in db.execute("PRAGMA table_info(api_keys)")}
            if "role" not in key_columns:
                db.execute("ALTER TABLE api_keys ADD COLUMN role TEXT NOT NULL DEFAULT 'admin' CHECK(role IN ('reader','writer','admin'))")
            if "expires_at" not in key_columns:
                db.execute("ALTER TABLE api_keys ADD COLUMN expires_at INTEGER")
            audit_columns = {row["name"] for row in db.execute("PRAGMA table_info(audit_events)")}
            if "principal_id" not in audit_columns:
                db.execute("ALTER TABLE audit_events ADD COLUMN principal_id TEXT")
            db.execute("UPDATE api_keys SET expires_at = ? WHERE expires_at IS NULL", (key_expiry(DEFAULT_KEY_TTL_DAYS),))
            source_columns = {row["name"] for row in db.execute("PRAGMA table_info(document_sources)")}
            if "security_flags" not in source_columns:
                db.execute("ALTER TABLE document_sources ADD COLUMN security_flags TEXT NOT NULL DEFAULT '[]'")
            if "policy_version" not in source_columns:
                db.execute("ALTER TABLE document_sources ADD COLUMN policy_version TEXT NOT NULL DEFAULT ''")
            if "source_hash" not in source_columns:
                db.execute("ALTER TABLE document_sources ADD COLUMN source_hash BLOB")
            if "raw_size" not in source_columns:
                db.execute("ALTER TABLE document_sources ADD COLUMN raw_size INTEGER")
            if not self.cipher:
                db.execute("UPDATE document_sources SET raw_size = length(raw) WHERE raw_size IS NULL")
            while True:
                outdated = db.execute("SELECT tenant_id, document_id, filename, text FROM document_sources WHERE policy_version != ? LIMIT 25",
                                      (POLICY_VERSION,)).fetchall()
                if not outdated:
                    break
                for row in outdated:
                    tenant, document = row["tenant_id"], row["document_id"]
                    flags = instruction_flags(self.open_value(tenant, document, "filename", row["filename"]) + "\n" +
                                              self.open_value(tenant, document, "source_text", row["text"]))
                    db.execute("UPDATE document_sources SET security_flags = ?, policy_version = ? WHERE document_id = ?",
                               (json.dumps(flags), POLICY_VERSION, row["document_id"]))

    @contextmanager
    def connect(self, tenant_id=None, write=False):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        try:
            if tenant_id is not None:
                scope_connection(db, tenant_id, write)
            with db:
                yield db
        finally:
            db.close()

    def seal_value(self, tenant_id, record_id, field, value):
        return self.cipher.seal(tenant_id, record_id, field, value) if self.cipher else value

    def open_value(self, tenant_id, record_id, field, value, binary=False):
        return self.cipher.open(tenant_id, record_id, field, value, binary) if self.cipher else value

    def visible_hash(self, tenant_id, document_id, row):
        return self.open_value(tenant_id, document_id, "source_hash", row["source_hash"]) if self.cipher else row["sha256"]

    def ready(self):
        # Check an existing writable database and required schema without creating a new file.
        try:
            with closing(sqlite3.connect(self.path.resolve().as_uri() + "?mode=rw", uri=True, timeout=1)) as db:
                tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
                if not {"tenants", "api_keys", "documents", "document_sources", "document_chunks", "audit_events", "external_identities", "storage_profile"}.issubset(tables):
                    return False
                profile = db.execute("SELECT mode, salt, key_check FROM storage_profile WHERE id = 1").fetchone()
                if not profile or profile[0] != (ENCRYPTED_MODE if self.cipher else PLAIN_MODE):
                    return False
                if self.cipher:
                    if profile[1] != self.cipher.salt:
                        return False
                    self.cipher.check(profile[2])
                db.execute("BEGIN IMMEDIATE")
                db.rollback()
                return True
        except (sqlite3.Error, ValueError):
            return False

    @staticmethod
    def digest(key):
        return hashlib.sha256(key.encode("utf-8")).hexdigest()

    def create_tenant(self, name):
        if not isinstance(name, str) or not 1 <= len(name.strip()) <= 200 or any(0xD800 <= ord(c) <= 0xDFFF for c in name):
            raise ValueError("Tenant name must contain 1–200 characters")
        tenant_id = str(uuid.uuid4())
        key = secrets.token_urlsafe(32)
        with self.connect() as db:
            db.execute("INSERT INTO tenants VALUES (?, ?)", (tenant_id, name.strip()))
            db.execute("INSERT INTO api_keys (digest, tenant_id, role, expires_at) VALUES (?, ?, 'admin', ?)",
                       (self.digest(key), tenant_id, key_expiry(DEFAULT_KEY_TTL_DAYS)))
            self.write_audit(db, tenant_id, "admin", "tenant.create", "CLI", 201, str(uuid.uuid4()))
        return tenant_id, key

    def authenticate(self, key):
        principal = self.authenticate_principal(key)
        return {"id": principal["id"], "name": principal["name"]} if principal else None

    def authenticate_principal(self, key):
        with self.connect() as db:
            row = db.execute("""
                SELECT t.id, t.name, k.role, k.expires_at FROM api_keys k JOIN tenants t ON t.id = k.tenant_id
                WHERE k.digest = ? AND k.revoked = 0 AND k.expires_at > ?
            """, (self.digest(key), int(time.time()))).fetchone()
        return dict(row) if row else None

    def map_identity(self, issuer, subject, tenant_id, role):
        if not isinstance(role, str) or role not in ROLES:
            raise ValueError("Unknown identity role")
        for value in (issuer, subject):
            if not isinstance(value, str) or not 1 <= len(value) <= 512 or any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF for c in value):
                raise ValueError("Invalid issuer or subject")
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("SELECT 1 FROM tenants WHERE id = ?", (tenant_id,)).fetchone():
                raise ValueError("Unknown tenant")
            db.execute("""INSERT INTO external_identities (id, issuer, subject, tenant_id, role)
                VALUES (?, ?, ?, ?, ?) ON CONFLICT(issuer, subject) DO UPDATE SET
                tenant_id = excluded.tenant_id, role = excluded.role, active = 1""",
                (str(uuid.uuid4()), issuer, subject, tenant_id, role))
            identity_id = db.execute("SELECT id FROM external_identities WHERE issuer = ? AND subject = ?", (issuer, subject)).fetchone()[0]
            self.write_audit(db, tenant_id, role, "identity.map", "CLI", 200, str(uuid.uuid4()), identity_id)
        return identity_id

    def revoke_identity(self, issuer, subject):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT id, tenant_id, role FROM external_identities WHERE issuer = ? AND subject = ? AND active = 1",
                             (issuer, subject)).fetchone()
            if not row:
                return False
            db.execute("UPDATE external_identities SET active = 0 WHERE id = ?", (row["id"],))
            self.write_audit(db, row["tenant_id"], row["role"], "identity.revoke", "CLI", 200, str(uuid.uuid4()), row["id"])
            return True

    def authenticate_identity(self, issuer, subject):
        with self.connect() as db:
            row = db.execute("""SELECT t.id, t.name, e.role, e.id AS principal_id FROM external_identities e
                JOIN tenants t ON t.id = e.tenant_id WHERE e.issuer = ? AND e.subject = ? AND e.active = 1""",
                (issuer, subject)).fetchone()
        return dict(row) if row else None

    def issue_key(self, tenant_id, role, ttl_days=DEFAULT_KEY_TTL_DAYS):
        if not isinstance(role, str) or role not in ROLES:
            raise ValueError("Unknown key role")
        expiry = key_expiry(ttl_days)
        key = secrets.token_urlsafe(32)
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("SELECT 1 FROM tenants WHERE id = ?", (tenant_id,)).fetchone():
                raise ValueError("Unknown tenant")
            db.execute("INSERT INTO api_keys (digest, tenant_id, role, expires_at) VALUES (?, ?, ?, ?)",
                       (self.digest(key), tenant_id, role, expiry))
            self.write_audit(db, tenant_id, role, "key.issue", "CLI", 201, str(uuid.uuid4()))
        return key

    def rotate_key(self, key, ttl_days=DEFAULT_KEY_TTL_DAYS):
        expiry = key_expiry(ttl_days)
        new_key = secrets.token_urlsafe(32)
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT tenant_id, role FROM api_keys WHERE digest = ? AND revoked = 0 AND expires_at > ?",
                             (self.digest(key), int(time.time()))).fetchone()
            if not row:
                raise ValueError("Unknown, expired or revoked key")
            db.execute("INSERT INTO api_keys (digest, tenant_id, role, expires_at) VALUES (?, ?, ?, ?)",
                       (self.digest(new_key), row["tenant_id"], row["role"], expiry))
            db.execute("UPDATE api_keys SET revoked = 1 WHERE digest = ?", (self.digest(key),))
            self.write_audit(db, row["tenant_id"], row["role"], "key.rotate", "CLI", 200, str(uuid.uuid4()))
        return new_key

    def revoke(self, key):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT tenant_id, role FROM api_keys WHERE digest = ? AND revoked = 0", (self.digest(key),)).fetchone()
            if not row:
                return False
            db.execute("UPDATE api_keys SET revoked = 1 WHERE digest = ?", (self.digest(key),))
            self.write_audit(db, row["tenant_id"], row["role"], "key.revoke", "CLI", 200, str(uuid.uuid4()))
            return True

    @staticmethod
    def write_audit(db, tenant_id, role, operation, method, status, request_id, principal_id=None):
        db.execute("""INSERT INTO audit_events(request_id, occurred_at, tenant_id, role, operation, method, status, principal_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)""", (request_id, int(time.time()), tenant_id, role, operation, method, status, principal_id))
        db.execute("DELETE FROM audit_events WHERE id <= (SELECT max(id) - ? FROM audit_events)", (AUDIT_RETENTION,))

    def record_audit(self, tenant_id, role, operation, method, status, request_id, principal_id=None):
        with self.connect() as db:
            self.write_audit(db, tenant_id, role, operation, method, status, request_id, principal_id)

    def export_audit(self, after_id, limit=1000):
        if type(after_id) is not int or after_id < 0 or type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("Invalid audit cursor or limit")
        with self.connect() as db:
            db.execute("BEGIN")
            oldest = db.execute("SELECT min(id) FROM audit_events").fetchone()[0]
            rows = db.execute("SELECT * FROM audit_events WHERE id > ? ORDER BY id LIMIT ?", (after_id, limit)).fetchall()
        events = [dict(row) for row in rows]
        return {"events": events, "next_after_id": events[-1]["id"] if events else after_id,
                "oldest_available_id": oldest, "retention_gap": oldest is not None and oldest > after_id + 1}

    def audit_events(self, tenant_id=None, limit=100):
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("Audit limit must be 1–1000")
        with self.connect() as db:
            if tenant_id is None:
                rows = db.execute("SELECT * FROM audit_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            else:
                rows = db.execute("SELECT * FROM audit_events WHERE tenant_id = ? ORDER BY id DESC LIMIT ?",
                                  (tenant_id, limit)).fetchall()
        return [dict(row) for row in rows]

    def create_document(self, tenant_id, title):
        if not isinstance(title, str) or not 1 <= len(title.strip()) <= 200:
            raise ValueError("Title must contain 1–200 characters")
        document = {"id": str(uuid.uuid4()), "title": title.strip(),
                    "created_at": int(time.time())}
        with self.connect(tenant_id, write=True) as db:
            db.execute("BEGIN IMMEDIATE")
            self.check_document_quota(db, tenant_id)
            db.execute("INSERT INTO documents (id, tenant_id, title, created_at) VALUES (?, ?, ?, ?)",
                       (document["id"], tenant_id, self.seal_value(tenant_id, document["id"], "title", document["title"]), document["created_at"]))
        return document

    @staticmethod
    def check_document_quota(db, tenant_id):
        count = db.execute("SELECT count(*) FROM tenant_documents WHERE tenant_id = ?", (tenant_id,)).fetchone()[0]
        if count >= MAX_TENANT_DOCUMENTS:
            raise StorageLimitError("Tenant document quota exceeded")

    def list_documents(self, tenant_id, limit=50, offset=0):
        with self.connect(tenant_id) as db:
            rows = db.execute("""
                SELECT id, title, created_at FROM tenant_documents WHERE tenant_id = ?
                ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?
            """, (tenant_id, limit, offset)).fetchall()
        return [{**dict(row), "title": self.open_value(tenant_id, row["id"], "title", row["title"])} for row in rows]

    def get_document(self, tenant_id, document_id):
        with self.connect(tenant_id) as db:
            row = db.execute("SELECT id, title, created_at FROM tenant_documents WHERE tenant_id = ? AND id = ?",
                             (tenant_id, document_id)).fetchone()
        return {**dict(row), "title": self.open_value(tenant_id, row["id"], "title", row["title"])} if row else None

    def delete_document(self, tenant_id, document_id):
        with self.connect(tenant_id, write=True) as db:
            deleted = db.execute("DELETE FROM documents WHERE tenant_id = ? AND id = ?",
                                 (tenant_id, document_id)).rowcount == 1
        if deleted:
            self.retrieval_cache.invalidate(tenant_id)
        return deleted

    def ingest(self, tenant_id, source):
        chunks = chunk_text(source["text"])
        flags = instruction_flags(source["filename"] + "\n" + source["text"])
        fingerprint = self.cipher.fingerprint(tenant_id, source["sha256"]) if self.cipher else source["sha256"]
        with self.connect(tenant_id, write=True) as db:
            # Serialize duplicate detection and insertion across concurrent retries.
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute("SELECT document_id FROM tenant_sources WHERE tenant_id = ? AND sha256 = ?",
                                  (tenant_id, fingerprint)).fetchone()
            if existing:
                return self.source_summary(db, tenant_id, existing["document_id"]), False
            self.check_document_quota(db, tenant_id)
            used = db.execute("SELECT coalesce(sum(raw_size), 0) FROM tenant_sources WHERE tenant_id = ?",
                              (tenant_id,)).fetchone()[0]
            if used + len(source["raw"]) > MAX_TENANT_SOURCE_BYTES:
                raise StorageLimitError("Tenant source storage quota exceeded")
            document_id = str(uuid.uuid4())
            db.execute("INSERT INTO documents VALUES (?, ?, ?, ?)",
                       (document_id, tenant_id, self.seal_value(tenant_id, document_id, "title", source["filename"]), int(time.time())))
            db.execute("""INSERT INTO document_sources
                (document_id, tenant_id, filename, media_type, sha256, raw, text, chunk_version, security_flags, policy_version, source_hash, raw_size)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (document_id, tenant_id, self.seal_value(tenant_id, document_id, "filename", source["filename"]), source["media_type"],
                 fingerprint, self.seal_value(tenant_id, document_id, "raw", source["raw"]),
                 self.seal_value(tenant_id, document_id, "source_text", source["text"]), CHUNK_VERSION, json.dumps(flags), POLICY_VERSION,
                 self.seal_value(tenant_id, document_id, "source_hash", source["sha256"]) if self.cipher else None, len(source["raw"])))
            chunk_rows = []
            for chunk in chunks:
                chunk_id = str(uuid.uuid5(uuid.UUID(document_id), str(chunk["ordinal"])))
                chunk_rows.append((chunk_id, document_id, tenant_id, chunk["ordinal"], chunk["start_offset"], chunk["end_offset"],
                                   self.seal_value(tenant_id, chunk_id, "chunk_text", chunk["text"])))
            db.executemany("""INSERT INTO document_chunks
                (id, document_id, tenant_id, ordinal, start_offset, end_offset, text)
                VALUES (?, ?, ?, ?, ?, ?, ?)""",
                chunk_rows)
            result = self.source_summary(db, tenant_id, document_id)
        self.retrieval_cache.invalidate(tenant_id)
        return result, True

    def source_summary(self, db, tenant_id, document_id):
        row = db.execute("""SELECT s.document_id AS id, d.title, d.created_at, s.filename,
                s.media_type, s.sha256, s.source_hash, s.raw_size AS byte_size, s.chunk_version, s.security_flags, s.policy_version,
                (SELECT count(*) FROM tenant_chunks c WHERE c.tenant_id = s.tenant_id
                    AND c.document_id = s.document_id) AS chunk_count
            FROM tenant_sources s JOIN tenant_documents d ON d.id = s.document_id AND d.tenant_id = s.tenant_id
            WHERE s.tenant_id = ? AND s.document_id = ?""", (tenant_id, document_id)).fetchone()
        if not row:
            return None
        summary = dict(row)
        summary["title"] = self.open_value(tenant_id, document_id, "title", row["title"])
        summary["filename"] = self.open_value(tenant_id, document_id, "filename", row["filename"])
        summary["sha256"] = self.visible_hash(tenant_id, document_id, row)
        summary.pop("source_hash")
        summary["security_flags"] = json.loads(summary["security_flags"])
        return summary

    def get_source(self, tenant_id, document_id):
        with self.connect(tenant_id) as db:
            row = db.execute("""SELECT filename, media_type, sha256, source_hash, text, raw, security_flags, policy_version FROM tenant_sources
                WHERE tenant_id = ? AND document_id = ?""", (tenant_id, document_id)).fetchone()
        if not row:
            return None
        source = dict(row)
        source["filename"] = self.open_value(tenant_id, document_id, "filename", row["filename"])
        source["sha256"] = self.visible_hash(tenant_id, document_id, row)
        source["text"] = self.open_value(tenant_id, document_id, "source_text", row["text"])
        source["raw"] = self.open_value(tenant_id, document_id, "raw", row["raw"], binary=True)
        source.pop("source_hash")
        source["security_flags"] = json.loads(source["security_flags"])
        return source

    def get_chunks(self, tenant_id, document_id, limit=50, offset=0):
        with self.connect(tenant_id) as db:
            db.execute("BEGIN")
            if not self.source_summary(db, tenant_id, document_id):
                return None
            rows = db.execute("""SELECT id, ordinal, start_offset, end_offset, text FROM tenant_chunks
                WHERE tenant_id = ? AND document_id = ? ORDER BY ordinal LIMIT ? OFFSET ?""",
                (tenant_id, document_id, limit, offset)).fetchall()
            return [{**dict(row), "text": self.open_value(tenant_id, row["id"], "chunk_text", row["text"])} for row in rows]

    def retrieval_chunks(self, tenant_id, limit):
        with self.connect(tenant_id) as db:
            rows = db.execute("""SELECT c.id AS chunk_id, c.document_id, c.ordinal,
                    c.start_offset, c.end_offset, c.text, s.filename, s.sha256, s.source_hash
                FROM tenant_chunks c JOIN tenant_sources s
                    ON s.document_id = c.document_id AND s.tenant_id = c.tenant_id
                WHERE c.tenant_id = ? AND s.security_flags = '[]' AND s.policy_version = ?
                ORDER BY s.sha256, c.ordinal LIMIT ?""",
                (tenant_id, POLICY_VERSION, limit)).fetchall()
        return sorted((self.open_hit(tenant_id, row) for row in rows), key=lambda row: (row["sha256"], row["ordinal"]))

    def open_hit(self, tenant_id, row):
        hit = dict(row)
        document_id = row["document_id"]
        hit["text"] = self.open_value(tenant_id, row["chunk_id"], "chunk_text", row["text"])
        hit["filename"] = self.open_value(tenant_id, document_id, "filename", row["filename"])
        hit["sha256"] = self.visible_hash(tenant_id, document_id, row)
        hit.pop("source_hash")
        return hit

    def citation_rows(self, tenant_id, chunk_ids):
        if not chunk_ids:
            return {}
        placeholders = ",".join("?" for _ in chunk_ids)
        with self.connect(tenant_id) as db:
            rows = db.execute(f"""SELECT c.id AS chunk_id, c.document_id, c.ordinal,
                    c.start_offset, c.end_offset, c.text, s.filename, s.sha256, s.source_hash,
                    s.raw, s.text AS source_text, s.security_flags, s.policy_version
                FROM tenant_chunks c JOIN tenant_sources s
                    ON s.document_id = c.document_id AND s.tenant_id = c.tenant_id
                WHERE c.tenant_id = ? AND c.id IN ({placeholders})""",
                (tenant_id, *chunk_ids)).fetchall()
        results = {}
        for row in rows:
            hit = self.open_hit(tenant_id, row)
            hit["raw"] = self.open_value(tenant_id, row["document_id"], "raw", row["raw"], binary=True)
            hit["source_text"] = self.open_value(tenant_id, row["document_id"], "source_text", row["source_text"])
            results[row["chunk_id"]] = hit
        return results
