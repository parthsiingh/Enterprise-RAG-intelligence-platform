import argparse
import getpass
import json
import logging
import os
import signal
import sqlite3
import threading
from pathlib import Path

from .server import make_server, tls_context
from .store import Store
from .security import DEFAULT_KEY_TTL_DAYS, ROLES
from .identity import AccessTokenVerifier
from .operations import create_backup, generate_key, restore_backup, verify_database
from .storage_crypto import StorageIntegrityError


def main():
    parser = argparse.ArgumentParser(description="Enterprise RAG platform")
    parser.add_argument("--db", default=os.environ.get("RAG_DB", "data/platform.sqlite3"))
    parser.add_argument("--storage-key-file", default=os.environ.get("RAG_STORAGE_KEY_FILE"))
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve")
    serve.add_argument("--port", type=int, default=os.environ.get("RAG_PORT", "8000"))
    serve.add_argument("--compute-concurrency", type=int, default=os.environ.get("RAG_COMPUTE_CONCURRENCY", "4"))
    serve.add_argument("--tls-cert", default=os.environ.get("RAG_TLS_CERT"))
    serve.add_argument("--tls-key", default=os.environ.get("RAG_TLS_KEY"))
    serve.add_argument("--public-origin", default=os.environ.get("RAG_PUBLIC_ORIGIN"))
    serve.add_argument("--metrics-token-file", default=os.environ.get("RAG_METRICS_TOKEN_FILE"))
    serve.add_argument("--audit-stdout", action="store_true", default=os.environ.get("RAG_AUDIT_STDOUT") == "1")
    serve.add_argument("--auth-mode", choices=("keys", "jwt"), default=os.environ.get("RAG_AUTH_MODE", "keys"))
    serve.add_argument("--jwt-issuer", default=os.environ.get("RAG_JWT_ISSUER"))
    serve.add_argument("--jwt-audience", default=os.environ.get("RAG_JWT_AUDIENCE"))
    serve.add_argument("--jwt-client-id", default=os.environ.get("RAG_JWT_CLIENT_ID"))
    serve.add_argument("--jwt-jwks", default=os.environ.get("RAG_JWT_JWKS"))
    serve.add_argument("--jwt-scope", default=os.environ.get("RAG_JWT_SCOPE", "rag.access"))
    tenant = commands.add_parser("create-tenant")
    tenant.add_argument("name")
    commands.add_parser("revoke-key")
    issue = commands.add_parser("issue-key")
    issue.add_argument("tenant_id")
    issue.add_argument("--role", choices=sorted(ROLES), required=True)
    issue.add_argument("--ttl-days", type=int, default=DEFAULT_KEY_TTL_DAYS)
    rotate = commands.add_parser("rotate-key")
    rotate.add_argument("--ttl-days", type=int, default=DEFAULT_KEY_TTL_DAYS)
    audit = commands.add_parser("audit")
    audit.add_argument("--tenant")
    audit.add_argument("--limit", type=int, default=100)
    audit.add_argument("--after-id", type=int)
    mapping = commands.add_parser("map-identity")
    mapping.add_argument("--issuer", required=True)
    mapping.add_argument("--subject", required=True)
    mapping.add_argument("--tenant", required=True)
    mapping.add_argument("--role", required=True, choices=sorted(ROLES))
    revoke_identity = commands.add_parser("revoke-identity")
    revoke_identity.add_argument("--issuer", required=True)
    revoke_identity.add_argument("--subject", required=True)
    keygen = commands.add_parser("backup-key")
    keygen.add_argument("--output", required=True)
    storage_key = commands.add_parser("storage-key")
    storage_key.add_argument("--output", required=True)
    migrate = commands.add_parser("migrate-storage")
    migrate.add_argument("--destination", required=True)
    migrate.add_argument("--new-key-file", required=True)
    backup = commands.add_parser("backup")
    backup.add_argument("--output", required=True)
    backup.add_argument("--key-file", required=True)
    restore = commands.add_parser("restore")
    restore.add_argument("--input", required=True)
    restore.add_argument("--destination", required=True)
    restore.add_argument("--key-file", required=True)
    commands.add_parser("doctor")
    args = parser.parse_args()
    try:
        if args.command in ("backup-key", "storage-key"):
            generate_key(args.output)
            print(json.dumps({"key_file": str(Path(args.output).resolve())}))
            return
        if args.command == "migrate-storage":
            from .storage_migration import migrate_storage
            print(json.dumps(migrate_storage(args.db, args.destination, args.new_key_file, args.storage_key_file)))
            return
        if args.command == "backup":
            print(json.dumps(create_backup(args.db, args.output, args.key_file)))
            return
        if args.command == "restore":
            print(json.dumps(restore_backup(args.input, args.destination, args.key_file)))
            return
        if args.command == "doctor":
            print(json.dumps(verify_database(args.db)))
            return
    except (ValueError, OSError, sqlite3.Error, StorageIntegrityError) as error:
        parser.error(str(error))
    try:
        if args.command == "serve" and args.public_origin and not args.storage_key_file:
            raise ValueError("Public proxy profile requires an encrypted storage key file")
        store = Store(args.db, key_file=args.storage_key_file)
    except (ValueError, OSError, sqlite3.Error) as error:
        parser.error(str(error))
    if args.command == "create-tenant":
        tenant_id, key = store.create_tenant(args.name)
        print(json.dumps({"tenant_id": tenant_id, "api_key": key}))
    elif args.command == "revoke-key":
        if not store.revoke(getpass.getpass("API key: ")):
            parser.error("Unknown API key")
        print("Key revoked")
    elif args.command == "issue-key":
        try:
            key = store.issue_key(args.tenant_id, args.role, args.ttl_days)
        except ValueError as error:
            parser.error(str(error))
        print(json.dumps({"tenant_id": args.tenant_id, "role": args.role, "api_key": key}))
    elif args.command == "rotate-key":
        try:
            key = store.rotate_key(getpass.getpass("Current API key: "), args.ttl_days)
        except ValueError as error:
            parser.error(str(error))
        print(json.dumps({"api_key": key}))
    elif args.command == "audit":
        try:
            if args.after_id is not None and args.tenant:
                parser.error("Audit cursor export is global; omit --tenant")
            result = store.export_audit(args.after_id, args.limit) if args.after_id is not None else store.audit_events(args.tenant, args.limit)
            print(json.dumps(result, indent=2))
        except ValueError as error:
            parser.error(str(error))
    elif args.command == "map-identity":
        try:
            identity_id = store.map_identity(args.issuer, args.subject, args.tenant, args.role)
            print(json.dumps({"identity_id": identity_id, "tenant_id": args.tenant, "role": args.role}))
        except ValueError as error:
            parser.error(str(error))
    elif args.command == "revoke-identity":
        if not store.revoke_identity(args.issuer, args.subject):
            parser.error("Unknown identity")
        print("Identity revoked")
    else:
        try:
            if bool(args.tls_cert) != bool(args.tls_key):
                raise ValueError("TLS requires both certificate and private key")
            context = tls_context(args.tls_cert, args.tls_key) if args.tls_cert else None
            if args.public_origin and args.auth_mode != "jwt":
                raise ValueError("Public proxy profile requires JWT access-token authentication")
            if args.auth_mode == "jwt" and not all((args.jwt_issuer, args.jwt_audience, args.jwt_client_id, args.jwt_jwks)):
                raise ValueError("JWT mode requires issuer, audience, client ID and a trusted JWKS file")
            verifier = AccessTokenVerifier(args.jwt_issuer, args.jwt_audience, args.jwt_client_id, args.jwt_jwks,
                                           args.jwt_scope) if args.auth_mode == "jwt" else None
            if args.metrics_token_file:
                with Path(args.metrics_token_file).open("r", encoding="ascii") as stream:
                    metrics_token = stream.read(257).strip()
            else:
                metrics_token = None
            server = make_server(store, port=args.port, tls_context=context, public_origin=args.public_origin,
                                 metrics_token=metrics_token, identity_verifier=verifier, audit_stdout=args.audit_stdout,
                                 compute_concurrency=args.compute_concurrency)
        except (ValueError, OSError) as error:
            parser.error(str(error))
        if args.audit_stdout:
            logging.basicConfig(level=logging.INFO, format="%(message)s")
        with server:
            signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=server.shutdown, daemon=True).start())
            scheme = "https" if context else "http"
            print(f"Listening at {scheme}://127.0.0.1:{server.server_port}", flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass


if __name__ == "__main__":
    main()
