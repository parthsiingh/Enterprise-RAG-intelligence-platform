"""Local release operations: authenticated backups and database verification."""

import base64
import hashlib
import os
import secrets
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

BACKUP_MAGIC = b"ERAGBK1\x00"
NONCE_SIZE = 12
TAG_SIZE = 16
BLOCK_SIZE = 1024 * 1024
SCHEMA_TABLES = {"tenants", "api_keys", "documents", "document_sources", "document_chunks", "audit_events", "external_identities"}


def read_key(path):
    with Path(path).open("rb") as stream:
        encoded = stream.read(129)
    try:
        key = base64.b64decode(encoded.strip(), validate=True)
    except ValueError as error:
        raise ValueError("Invalid backup key file") from error
    if len(encoded) > 128 or len(key) != 32:
        raise ValueError("Backup key must contain a base64-encoded 32-byte key")
    return key


def generate_key(path):
    path = ensure_new_path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(base64.b64encode(secrets.token_bytes(32)) + b"\n")
        stream.flush()
        os.fsync(stream.fileno())


def verify_database(path, require_current=True):
    """Read-only integrity verification with no implicit database creation."""
    path = Path(path).resolve()
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5)) as db:
        integrity = db.execute("PRAGMA integrity_check").fetchall()
        foreign_errors = db.execute("PRAGMA foreign_key_check").fetchall()
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        required = SCHEMA_TABLES if require_current else SCHEMA_TABLES - {"external_identities"}
        if integrity != [("ok",)] or foreign_errors or not required.issubset(tables):
            raise ValueError("Database integrity or schema verification failed")
        return {"integrity": "ok", "foreign_key_errors": 0, "schema_tables": sorted(required & tables)}


def ensure_new_path(path):
    requested = Path(path).absolute()
    if requested.is_symlink():
        raise FileExistsError(f"Destination already exists: {requested}")
    path = requested.resolve()
    if any(candidate.exists() or candidate.is_symlink() for candidate in
           (path, Path(str(path) + "-wal"), Path(str(path) + "-shm"))):
        raise FileExistsError(f"Destination already exists: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def publish(source, destination):
    # Both paths are on the destination filesystem. A hard link atomically publishes
    # completed bytes without replacing any pre-existing destination.
    os.link(source, destination)
    if os.name != "nt":
        descriptor = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def encrypt_snapshot(snapshot, output, key):
    nonce = secrets.token_bytes(NONCE_SIZE)
    header = BACKUP_MAGIC + nonce
    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(header)
    descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with snapshot.open("rb") as source, os.fdopen(descriptor, "wb") as target:
        target.write(header)
        while block := source.read(BLOCK_SIZE):
            target.write(encryptor.update(block))
        target.write(encryptor.finalize())
        target.write(encryptor.tag)
        target.flush()
        os.fsync(target.fileno())


def decrypt_snapshot(archive, output, key):
    with archive.open("rb") as source:
        header = source.read(len(BACKUP_MAGIC) + NONCE_SIZE)
        size = os.fstat(source.fileno()).st_size
        if not header.startswith(BACKUP_MAGIC) or len(header) != len(BACKUP_MAGIC) + NONCE_SIZE or size <= len(header) + TAG_SIZE:
            raise ValueError("Invalid encrypted backup format")
        source.seek(-TAG_SIZE, os.SEEK_END)
        tag = source.read(TAG_SIZE)
        source.seek(len(header))
        remaining = size - len(header) - TAG_SIZE
        decryptor = Cipher(algorithms.AES(key), modes.GCM(header[len(BACKUP_MAGIC):], tag)).decryptor()
        decryptor.authenticate_additional_data(header)
        digest = hashlib.sha256(header)
        descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as target:
            while remaining:
                block = source.read(min(BLOCK_SIZE, remaining))
                if not block:
                    raise ValueError("Truncated backup")
                digest.update(block)
                target.write(decryptor.update(block))
                remaining -= len(block)
            try:
                target.write(decryptor.finalize())
            except InvalidTag as error:
                raise ValueError("Backup authentication failed") from error
            target.flush()
            os.fsync(target.fileno())
        digest.update(tag)
        return digest.hexdigest()


def file_digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def create_backup(database, output, key_file):
    database = Path(database).resolve()
    output = ensure_new_path(output)
    key = read_key(key_file)
    if not database.is_file():
        raise ValueError("Source database does not exist")
    # The transient plaintext snapshot stays on the same protected volume as the live database.
    with tempfile.TemporaryDirectory(dir=database.parent) as snapshot_dir, tempfile.TemporaryDirectory(dir=output.parent) as encrypted_dir:
        snapshot = Path(snapshot_dir) / "snapshot.sqlite3"
        encrypted = Path(encrypted_dir) / "backup.erag"
        with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=10)) as source:
            with closing(sqlite3.connect(snapshot)) as target:
                source.backup(target, pages=128, sleep=.05)
                target.execute("PRAGMA journal_mode=DELETE")
        verification = verify_database(snapshot, require_current=False)
        encrypt_snapshot(snapshot, encrypted, key)
        digest = file_digest(encrypted)
        publish(encrypted, output)
    return {"output": str(output), "sha256": digest, "encrypted": True, **verification}


def restore_backup(archive, destination, key_file):
    archive = Path(archive).resolve()
    destination = ensure_new_path(destination)
    key = read_key(key_file)
    with tempfile.TemporaryDirectory(dir=destination.parent) as directory:
        snapshot = Path(directory) / "restored.sqlite3"
        digest = decrypt_snapshot(archive, snapshot, key)
        # Never open or publish the plaintext until the AEAD tag has authenticated it.
        verification = verify_database(snapshot, require_current=False)
        publish(snapshot, destination)
    return {"destination": str(destination), "backup_sha256": digest, **verification}
