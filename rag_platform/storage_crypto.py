"""Authenticated encryption for live document fields with tenant-specific keys."""

import hashlib
import hmac
import json
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .operations import read_key

ENCRYPTED_MODE = "tenant-fields-v1"
PLAIN_MODE = "plaintext"
CHECK_VALUE = b"enterprise-rag-storage-profile-v1"
MARKER = b"ERAGF1"


class StorageIntegrityError(Exception):
    """An encrypted field failed authentication or has an invalid encoding."""


class StorageCipher:
    def __init__(self, root_key, salt):
        if not isinstance(root_key, bytes) or len(root_key) != 32 or not isinstance(salt, bytes) or len(salt) != 32:
            raise ValueError("Invalid storage encryption key or salt")
        self.root_key = root_key
        self.salt = salt

    def derive(self, tenant, purpose):
        context = json.dumps([ENCRYPTED_MODE, purpose, tenant], ensure_ascii=True, separators=(",", ":")).encode()
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=self.salt, info=context).derive(self.root_key)

    @staticmethod
    def aad(tenant, record, field):
        return json.dumps([ENCRYPTED_MODE, tenant, record, field], ensure_ascii=True, separators=(",", ":")).encode()

    def seal(self, tenant, record, field, data):
        if isinstance(data, str):
            data = data.encode("utf-8")
        nonce = secrets.token_bytes(12)
        return MARKER + nonce + AESGCM(self.derive(tenant, "fields")).encrypt(nonce, data, self.aad(tenant, record, field))

    def open(self, tenant, record, field, data, binary=False):
        try:
            if not isinstance(data, bytes) or not data.startswith(MARKER) or len(data) < len(MARKER) + 28:
                raise ValueError("Invalid ciphertext")
            offset = len(MARKER)
            plaintext = AESGCM(self.derive(tenant, "fields")).decrypt(data[offset:offset + 12], data[offset + 12:],
                                                                    self.aad(tenant, record, field))
            return plaintext if binary else plaintext.decode("utf-8")
        except (InvalidTag, ValueError, TypeError, UnicodeError) as error:
            raise StorageIntegrityError("Encrypted document data failed authentication") from error

    def fingerprint(self, tenant, source_hash):
        return hmac.new(self.derive(tenant, "deduplication"), source_hash.encode("ascii"), hashlib.sha256).hexdigest()

    def check_value(self):
        return self.seal("", "profile", "check", CHECK_VALUE)

    def check(self, encrypted):
        try:
            if self.open("", "profile", "check", encrypted, binary=True) != CHECK_VALUE:
                raise StorageIntegrityError("Invalid storage profile")
        except StorageIntegrityError as error:
            raise ValueError("Storage encryption key is missing or incorrect") from error


def open_profile(row, key_file):
    """Open an existing profile; never silently downgrade encrypted storage."""
    if row is None:
        if key_file:
            raise ValueError("Existing plaintext database requires migration to a new encrypted file")
        return None
    if row["mode"] == PLAIN_MODE:
        if key_file:
            raise ValueError("Existing plaintext database requires migration to a new encrypted file")
        return None
    if row["mode"] != ENCRYPTED_MODE or not key_file:
        raise ValueError("Encrypted database requires its storage key file")
    cipher = StorageCipher(read_key(key_file), row["salt"])
    cipher.check(row["key_check"])
    return cipher
