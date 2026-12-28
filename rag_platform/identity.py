"""Offline validation of explicitly configured OAuth JWT access tokens."""

import hashlib
import json
import re
import threading
from pathlib import Path
from urllib.parse import urlsplit

import jwt

TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\Z")
MAX_TOKEN_BYTES = 8192


class AccessTokenVerifier:
    def __init__(self, issuer, audience, client_id, jwks_path, required_scope="rag.access", max_lifetime=3600):
        parsed = urlsplit(issuer)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("JWT issuer must be an explicit HTTPS issuer URL")
        if not audience or not client_id or not required_scope or type(max_lifetime) is not int or not 1 <= max_lifetime <= 86400:
            raise ValueError("JWT audience, client, scope and lifetime must be configured")
        self.issuer = issuer
        self.audience = audience
        self.client_id = client_id
        self.required_scope = required_scope
        self.max_lifetime = max_lifetime
        self.jwks_path = Path(jwks_path)
        self.lock = threading.Lock()
        self.keys = {}
        self.jwks_digest = None
        self.current_keys()

    def current_keys(self):
        # The file is supplied by the trusted operator. Reload atomically on change;
        # a missing or invalid replacement never falls back to stale signing keys.
        with self.lock:
            try:
                with self.jwks_path.open("rb") as stream:
                    raw = stream.read(131073)
                if len(raw) > 131072:
                    raise ValueError("JWKS file exceeds limit")
                digest = hashlib.sha256(raw).digest()
                if digest != self.jwks_digest:
                    self.keys = self.parse_keys(raw)
                    self.jwks_digest = digest
                return dict(self.keys)
            except (OSError, ValueError, jwt.PyJWTError, TypeError, RecursionError) as error:
                self.keys = {}
                self.jwks_digest = None
                raise ValueError("Trusted JWKS file is unavailable or invalid") from error

    @staticmethod
    def parse_keys(raw):
        def unique_object(pairs):
            result = {}
            for name, value in pairs:
                if name in result:
                    raise ValueError("Duplicate JWKS property")
                result[name] = value
            return result

        document = json.loads(raw, object_pairs_hook=unique_object)
        keys = document.get("keys") if isinstance(document, dict) else None
        if not isinstance(keys, list) or not 1 <= len(keys) <= 32:
            raise ValueError("JWKS must contain one to 32 keys")
        parsed = {}
        for key in keys:
            if not isinstance(key, dict):
                raise ValueError("Invalid JWK")
            if key.get("kty") != "RSA" or key.get("alg", "RS256") != "RS256" or key.get("use", "sig") != "sig":
                continue
            kid = key.get("kid")
            if (not isinstance(kid, str) or not 1 <= len(kid) <= 256 or kid in parsed
                    or any(field in key for field in ("d", "p", "q", "dp", "dq", "qi", "oth"))
                    or ("key_ops" in key and key["key_ops"] != ["verify"])):
                raise ValueError("Invalid or duplicate public signing key")
            public_key = jwt.PyJWK.from_dict(key, algorithm="RS256").key
            if public_key.key_size < 2048:
                raise ValueError("JWT signing key is too small")
            parsed[kid] = public_key
        if not parsed:
            raise ValueError("No supported public signing keys in JWKS")
        return parsed

    def verify(self, token):
        if not isinstance(token, str) or len(token) > MAX_TOKEN_BYTES or not TOKEN_PATTERN.fullmatch(token):
            return None
        try:
            header = jwt.get_unverified_header(token)
            if (header.get("alg") != "RS256" or str(header.get("typ", "")).lower() not in ("at+jwt", "application/at+jwt")
                    or any(name in header for name in ("jku", "x5u", "jwk", "crit"))):
                return None
            key = self.current_keys().get(header.get("kid"))
            if key is None:
                return None
            claims = jwt.decode(token, key, algorithms=["RS256"], issuer=self.issuer, audience=self.audience,
                                options={"require": ["iss", "aud", "sub", "exp", "iat", "jti", "client_id", "scope"]})
            if (not isinstance(claims["sub"], str) or not 1 <= len(claims["sub"]) <= 512
                    or any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF for c in claims["sub"])
                    or not isinstance(claims["jti"], str) or not claims["jti"]
                    or claims["client_id"] != self.client_id or not isinstance(claims["scope"], str)
                    or self.required_scope not in claims["scope"].split()
                    or type(claims["iat"]) is not int or type(claims["exp"]) is not int
                    or not 0 < claims["exp"] - claims["iat"] <= self.max_lifetime):
                return None
            return {"issuer": self.issuer, "subject": claims["sub"], "expires_at": claims["exp"]}
        except (jwt.PyJWTError, ValueError, TypeError, KeyError, RecursionError, OverflowError):
            return None
