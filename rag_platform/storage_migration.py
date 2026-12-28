"""Copy a legacy or encrypted database into a new encrypted storage profile."""

import hashlib
import json
import os
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

from .operations import ensure_new_path, publish, verify_database
from .security import POLICY_VERSION, instruction_flags
from .storage_crypto import open_profile
from .store import Store


def migrate_storage(source, destination, key_file, source_key_file=None):
    source = Path(source).resolve()
    destination = ensure_new_path(destination)
    if not source.is_file() or source == destination:
        raise ValueError("Storage migration requires an existing source and a new destination")
    with tempfile.TemporaryDirectory(dir=destination.parent) as directory:
        temporary = Path(directory) / "encrypted.sqlite3"
        target = Store(temporary, key_file=key_file)
        with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True, timeout=10)) as original:
            original.row_factory = sqlite3.Row
            original.execute("BEGIN")
            tables = {row[0] for row in original.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
            if not {"tenants", "api_keys", "documents", "document_sources", "document_chunks", "external_identities", "audit_events"}.issubset(tables):
                raise ValueError("Migrate an existing Phase 6 database with the current schema")
            if original.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise ValueError("Source database has foreign-key violations")
            profile = original.execute("SELECT * FROM storage_profile WHERE id = 1").fetchone() if "storage_profile" in tables else None
            if profile is None and original.execute("SELECT 1 FROM documents WHERE typeof(title) = 'blob' LIMIT 1").fetchone():
                raise ValueError("Storage profile is missing from encrypted data")
            old_cipher = open_profile(profile, source_key_file)

            def decode(tenant, record, field, value, binary=False):
                return old_cipher.open(tenant, record, field, value, binary) if old_cipher else value

            counts = {"documents": 0, "sources": 0, "chunks": 0}
            with target.connect() as db:
                db.execute("BEGIN IMMEDIATE")
                for table, columns in (
                    ("tenants", "id, name"),
                    ("api_keys", "digest, tenant_id, revoked, role, expires_at"),
                    ("external_identities", "id, issuer, subject, tenant_id, role, active"),
                    ("audit_events", "id, request_id, occurred_at, tenant_id, role, operation, method, status, principal_id"),
                ):
                    placeholders = ",".join("?" for _ in columns.split(","))
                    db.executemany(f"INSERT INTO {table} ({columns}) VALUES ({placeholders})",
                                   original.execute(f"SELECT {columns} FROM {table}"))
                for row in original.execute("SELECT * FROM documents"):
                    tenant, document = row["tenant_id"], row["id"]
                    title = decode(tenant, document, "title", row["title"])
                    db.execute("INSERT INTO documents VALUES (?, ?, ?, ?)", (document, tenant,
                               target.seal_value(tenant, document, "title", title), row["created_at"]))
                    counts["documents"] += 1
                for row in original.execute("SELECT * FROM document_sources"):
                    tenant, document = row["tenant_id"], row["document_id"]
                    filename = decode(tenant, document, "filename", row["filename"])
                    raw = decode(tenant, document, "raw", row["raw"], binary=True)
                    text = decode(tenant, document, "source_text", row["text"])
                    source_hash = decode(tenant, document, "source_hash", row["source_hash"]) if old_cipher else row["sha256"]
                    if hashlib.sha256(raw).hexdigest() != source_hash or raw.decode("utf-8-sig") != text:
                        raise ValueError("Source integrity verification failed during migration")
                    flags = instruction_flags(filename + "\n" + text)
                    db.execute("""INSERT INTO document_sources (document_id, tenant_id, filename, media_type, sha256,
                        raw, text, chunk_version, security_flags, policy_version, source_hash, raw_size)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""", (
                        document, tenant, target.seal_value(tenant, document, "filename", filename), row["media_type"],
                        target.cipher.fingerprint(tenant, source_hash), target.seal_value(tenant, document, "raw", raw),
                        target.seal_value(tenant, document, "source_text", text), row["chunk_version"], json.dumps(flags),
                        POLICY_VERSION, target.seal_value(tenant, document, "source_hash", source_hash), len(raw)))
                    counts["sources"] += 1
                    for chunk in original.execute("SELECT * FROM document_chunks WHERE tenant_id = ? AND document_id = ? ORDER BY ordinal", (tenant, document)):
                        chunk_id = chunk["id"]
                        excerpt = decode(tenant, chunk_id, "chunk_text", chunk["text"])
                        start, end = chunk["start_offset"], chunk["end_offset"]
                        if not 0 <= start < end <= len(text) or text[start:end] != excerpt:
                            raise ValueError("Chunk integrity verification failed during migration")
                        db.execute("INSERT INTO document_chunks VALUES (?, ?, ?, ?, ?, ?, ?)", (chunk_id, document, tenant,
                                   chunk["ordinal"], start, end, target.seal_value(tenant, chunk_id, "chunk_text", excerpt)))
                        counts["chunks"] += 1
                if counts["chunks"] != original.execute("SELECT count(*) FROM document_chunks").fetchone()[0]:
                    raise ValueError("Source chunk inventory mismatch")
            original.rollback()
        with target.connect() as db:
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            db.execute("PRAGMA journal_mode=DELETE")
        verification = verify_database(temporary)
        os.chmod(temporary, 0o600)
        publish(temporary, destination)
    return {"destination": str(destination), "encrypted": True, **counts, **verification}
