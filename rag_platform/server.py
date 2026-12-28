import base64
import hmac
import ipaddress
import json
import logging
import re
import socket
import ssl
import threading
import time
import uuid
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .ingestion import MAX_INGEST_BODY, prepare_source
from .monitoring import Metrics
from .retrieval import CorpusLimitError, METHOD_VERSION, search
from .research import EvidenceIntegrityError, WorkflowUnavailable, research, resolve_citation
from .security import POLICY_VERSION, ROLES, SlidingWindow, StorageLimitError, UnsafeInstruction
from .storage_crypto import StorageIntegrityError

STATIC = Path(__file__).parent / "static"
MAX_BODY = 8192
KEY_FORMAT = re.compile(r"[A-Za-z0-9_-]{1,256}\Z")


def strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError("Non-finite JSON number")


class RequestError(Exception):
    def __init__(self, status, message):
        self.status = status
        self.message = message


class Handler(BaseHTTPRequestHandler):
    server_version = "EnterpriseRAG"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(15)

    def log_message(self, format, *args):
        logging.debug("HTTP request processed")

    def respond(self, status, payload, content_type="application/json; charset=utf-8"):
        body = json.dumps(payload, ensure_ascii=False).encode() if isinstance(payload, (dict, list)) else payload
        if self.audit_operation:
            principal = self.principal or {}
            persisted = True
            try:
                self.server.store.record_audit(principal.get("id"), principal.get("role"), self.audit_operation,
                                               self.command, status, self.request_id, principal.get("principal_id"))
            except Exception:
                persisted = False
                self.server.metrics.failed_audit()
                logging.error("Audit event persistence failed")
            if self.server.audit_stdout:
                logging.getLogger("rag_platform.audit").info(json.dumps({"event": "api_request", "request_id": self.request_id,
                    "occurred_at": int(time.time()), "tenant_id": principal.get("id"), "role": principal.get("role"),
                    "principal_id": principal.get("principal_id"), "operation": self.audit_operation,
                    "method": self.command, "status": status, "persisted": persisted}))
        self.server.metrics.observe(self.audit_operation or self.metric_route, status, time.monotonic() - self.request_started)
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        self.send_header("X-Request-ID", self.request_id)
        if self.secure_origin:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        if self.retry_after:
            self.send_header("Retry-After", str(self.retry_after))
        if status == 401:
            self.send_header("WWW-Authenticate", 'Bearer error="invalid_token"' if self.server.identity_verifier and self.audit_operation else "Bearer")
        self.end_headers()
        self.wfile.write(body)

    def body(self, max_size=MAX_BODY):
        if self.headers.get_all("Transfer-Encoding"):
            raise RequestError(400, "Unsupported transfer encoding")
        if len(self.headers.get_all("Content-Type", [])) != 1:
            raise RequestError(400, "Expected one content type")
        if self.headers.get_content_type() != "application/json":
            raise RequestError(415, "Expected application/json")
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,10}", lengths[0]):
            raise RequestError(400, "Invalid content length")
        size = int(lengths[0])
        if size > max_size:
            raise RequestError(413, "Request body exceeds limit")
        try:
            raw = self.rfile.read(size)
            if len(raw) != size:
                raise ValueError("Incomplete request body")
            data = json.loads(raw.decode("utf-8"), object_pairs_hook=strict_object, parse_constant=reject_constant)
            json.dumps(data, ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (ValueError, UnicodeError, RecursionError):
            raise RequestError(400, "Invalid JSON")
        if not isinstance(data, dict):
            raise RequestError(400, "Expected JSON object")
        return data

    def pagination(self):
        query = parse_qs(urlsplit(self.path).query)
        try:
            limit = int(query.get("limit", ["50"])[0])
            offset = int(query.get("offset", ["0"])[0])
            if not 1 <= limit <= 100 or not 0 <= offset <= 1_000_000:
                raise ValueError
        except ValueError:
            raise RequestError(400, "Invalid pagination")
        return limit, offset

    def consume(self, limiter, identity):
        retry = limiter.consume(identity)
        if retry:
            self.retry_after = retry
            raise RequestError(429, "Request rate limit exceeded")

    def tenant(self, permission="read"):
        headers = self.headers.get_all("Authorization", [])
        authorization = headers[0] if len(headers) == 1 else ""
        scheme, _, token = authorization.partition(" ")
        verifier = self.server.identity_verifier
        if scheme.lower() != "bearer" or not token or (verifier is None and not KEY_FORMAT.fullmatch(token)):
            self.consume(self.server.auth_failures, self.client_identity)
            raise RequestError(401, "Authentication required")
        if verifier is None:
            tenant = self.server.store.authenticate_principal(token)
        else:
            verified = verifier.verify(token)
            tenant = self.server.store.authenticate_identity(verified["issuer"], verified["subject"]) if verified else None
            if tenant:
                tenant["expires_at"] = verified["expires_at"]
        if not tenant:
            self.consume(self.server.auth_failures, self.client_identity)
            raise RequestError(401, "Invalid credentials")
        self.principal = tenant
        self.consume(self.server.tenant_limits, tenant["id"])
        if permission not in ROLES[tenant["role"]]:
            raise RequestError(403, "Insufficient permissions")
        return tenant

    @contextmanager
    def expensive(self):
        if not self.server.compute_slots.acquire(blocking=False):
            self.retry_after = 1
            raise RequestError(503, "Research or retrieval capacity temporarily exhausted")
        try:
            yield
        finally:
            self.server.compute_slots.release()

    def validate_origin(self):
        hosts = self.headers.get_all("Host", [])
        if len(hosts) != 1 or hosts[0].lower() not in self.server.allowed_hosts:
            raise RequestError(400, "Invalid host")
        host = hosts[0].lower()
        expected = self.server.allowed_hosts[host]
        self.secure_origin = expected.startswith("https://")
        if self.server.public_origin:
            if expected == self.server.public_origin:
                forwarded = self.headers.get_all("X-RAG-Client-IP", [])
                try:
                    if len(forwarded) != 1 or not ipaddress.ip_address(self.client_address[0]).is_loopback:
                        raise ValueError
                    self.client_identity = str(ipaddress.ip_address(forwarded[0]))
                except ValueError:
                    raise RequestError(400, "Invalid trusted proxy address")
            elif self.metric_route not in ("/health", "/ready", "/metrics"):
                raise RequestError(400, "Public origin required")
        origins = self.headers.get_all("Origin", [])
        if origins and (len(origins) != 1 or origins[0].lower() != expected):
            raise RequestError(403, "Cross-origin request denied")

    def audit_route(self):
        path = self.path.split("?", 1)[0]
        if not path.startswith("/api/"):
            return None
        if path.startswith("/api/v1/documents/"):
            if path.endswith("/source"):
                return "/api/v1/documents/{id}/source"
            if path.endswith("/chunks"):
                return "/api/v1/documents/{id}/chunks"
            return "/api/v1/documents/{id}"
        for route in ("/api/v1/me", "/api/v1/access", "/api/v1/ingestion", "/api/v1/search", "/api/v1/research", "/api/v1/documents", "/api/v1/citations"):
            if path == route or path.startswith(route + "/"):
                return route
        return "/api/unknown"

    def dispatch(self):
        path = urlsplit(self.path).path
        method = self.command
        store = self.server.store
        static = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"),
                  "/style.css": ("style.css", "text/css")}
        if method == "GET" and path in static:
            filename, content_type = static[path]
            return self.respond(200, (STATIC / filename).read_bytes(), content_type + "; charset=utf-8")
        if method == "GET" and path == "/health":
            return self.respond(200, {"status": "ok", "phase": 6})
        if method == "GET" and path == "/ready":
            if not store.ready():
                return self.respond(503, {"status": "unavailable", "phase": 6})
            return self.respond(200, {"status": "ready", "phase": 6})
        if method == "GET" and path == "/metrics":
            if self.server.metrics_token is None or (self.server.public_origin and self.secure_origin):
                raise RequestError(404, "Resource not found")
            authorization = self.headers.get_all("Authorization", [])
            supplied = authorization[0] if len(authorization) == 1 else ""
            expected = "Bearer " + self.server.metrics_token
            if not hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8")):
                raise RequestError(401, "Authentication required")
            cache = store.retrieval_cache.stats()
            cache_metrics = (f"rag_retrieval_cache_hits_total {cache['hits']}\n"
                             f"rag_retrieval_cache_misses_total {cache['misses']}\n"
                             f"rag_retrieval_cache_entries {cache['entries']}\n").encode()
            return self.respond(200, self.server.metrics.render() + cache_metrics, "text/plain; version=0.0.4; charset=utf-8")
        if path == "/api/v1/me" and method == "GET":
            tenant = self.tenant()
            return self.respond(200, {"id": tenant["id"], "name": tenant["name"]})
        if path == "/api/v1/access" and method == "GET":
            tenant = self.tenant()
            return self.respond(200, {"role": tenant["role"], "permissions": sorted(ROLES[tenant["role"]]),
                                      "expires_at": tenant["expires_at"]})
        if path == "/api/v1/documents":
            tenant_id = self.tenant("write" if method == "POST" else "read")["id"]
            if method == "GET":
                limit, offset = self.pagination()
                return self.respond(200, {"documents": store.list_documents(tenant_id, limit, offset)})
            if method == "POST":
                data = self.body()
                if set(data) != {"title"}:
                    raise RequestError(400, "Expected title only")
                try:
                    result = store.create_document(tenant_id, data["title"])
                except ValueError as error:
                    raise RequestError(400, str(error))
                return self.respond(201, result)
        if path == "/api/v1/ingestion" and method == "POST":
            tenant_id = self.tenant("write")["id"]
            data = self.body(MAX_INGEST_BODY)
            if set(data) != {"filename", "content_base64"}:
                raise RequestError(400, "Expected filename and content_base64 only")
            try:
                source = prepare_source(data["filename"], data["content_base64"])
            except ValueError as error:
                raise RequestError(400, str(error))
            result, created = store.ingest(tenant_id, source)
            return self.respond(201 if created else 200, {**result, "duplicate": not created})
        if path == "/api/v1/search" and method == "POST":
            tenant_id = self.tenant()["id"]
            data = self.body()
            if "query" not in data or set(data) - {"query", "mode", "limit"}:
                raise RequestError(400, "Expected query and optional mode and limit")
            mode = data.get("mode", "reranked")
            try:
                with self.expensive():
                    results = search(store, tenant_id, data["query"], mode, data.get("limit", 5))
            except ValueError as error:
                raise RequestError(400, str(error))
            except CorpusLimitError as error:
                raise RequestError(503, str(error))
            return self.respond(200, {"mode": mode, "method_version": METHOD_VERSION, "security_policy": POLICY_VERSION, "results": results})
        if path == "/api/v1/research" and method == "POST":
            tenant_id = self.tenant()["id"]
            data = self.body()
            if "question" not in data or set(data) - {"question", "subquestions"}:
                raise RequestError(400, "Expected question and optional subquestions")
            if "subquestions" in data and data["subquestions"] is None:
                raise RequestError(400, "Subquestions must be a list of one to four questions")
            try:
                with self.expensive():
                    result = research(store, tenant_id, data["question"], data.get("subquestions"))
            except ValueError as error:
                raise RequestError(400, str(error))
            except WorkflowUnavailable as error:
                return self.respond(503, {"error": str(error), "trace": error.trace})
            return self.respond(200, result)
        if path.startswith("/api/v1/citations/") and method == "GET":
            tenant_id = self.tenant()["id"]
            citation_id = path.removeprefix("/api/v1/citations/")
            try:
                citation = resolve_citation(store, tenant_id, citation_id)
            except EvidenceIntegrityError:
                raise RequestError(409, "Source evidence failed integrity verification")
            if citation is None:
                raise RequestError(404, "Resource not found")
            expected = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
            for parameter, field in (("sha256", "sha256"), ("start", "start_offset"), ("end", "end_offset")):
                if parameter in expected and expected[parameter] != [str(citation[field])]:
                    raise RequestError(409, "Citation no longer matches the requested source span")
            return self.respond(200, citation)
        if path.startswith("/api/v1/documents/"):
            tenant_id = self.tenant("delete" if method == "DELETE" else "read")["id"]
            document_id = path.removeprefix("/api/v1/documents/")
            if method == "GET" and document_id.endswith("/source"):
                source = store.get_source(tenant_id, document_id.removesuffix("/source"))
                if source:
                    source["content_base64"] = base64.b64encode(source.pop("raw")).decode("ascii")
                    return self.respond(200, source)
                raise RequestError(404, "Resource not found")
            if method == "GET" and document_id.endswith("/chunks"):
                limit, offset = self.pagination()
                chunks = store.get_chunks(tenant_id, document_id.removesuffix("/chunks"), limit, offset)
                if chunks is not None:
                    return self.respond(200, {"chunks": chunks})
                raise RequestError(404, "Resource not found")
            if method == "GET":
                result = store.get_document(tenant_id, document_id)
                if result:
                    return self.respond(200, result)
            elif method == "DELETE":
                if store.delete_document(tenant_id, document_id):
                    return self.respond(200, {"deleted": True})
        raise RequestError(404, "Resource not found")

    def handle_request(self):
        self.request_id = str(uuid.uuid4())
        self.principal = None
        self.retry_after = None
        self.audit_operation = self.audit_route()
        path = self.path.split("?", 1)[0]
        self.metric_route = path if path in ("/health", "/ready", "/metrics") else "/static" if path in ("/", "/app.js", "/style.css") else "/unknown"
        self.client_identity = self.client_address[0]
        self.secure_origin = False
        self.request_started = time.monotonic()
        try:
            self.validate_origin()
            if self.metric_route not in ("/health", "/ready"):
                self.consume(self.server.ip_limits, self.client_identity)
            self.dispatch()
        except UnsafeInstruction as error:
            self.respond(403, {"error": str(error)})
        except StorageLimitError as error:
            self.respond(409, {"error": str(error)})
        except StorageIntegrityError:
            self.respond(409, {"error": "Stored document data failed authentication"})
        except RequestError as error:
            self.respond(error.status, {"error": error.message})
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            return
        except Exception as error:
            logging.error("Request failed (%s)", type(error).__name__)
            self.respond(500, {"error": "Internal server error"})

    do_GET = do_POST = do_DELETE = do_PUT = do_PATCH = handle_request


class LimitedServer(ThreadingHTTPServer):
    daemon_threads = False
    def process_request(self, request, client_address):
        if not self.connection_slots.acquire(blocking=False):
            self.metrics.rejected_connection()
            try:
                if self.tls_context:
                    return
                # Drain one bounded read so closing an ordinary request does not reset
                # the response on Windows when unread request bytes remain queued.
                request.settimeout(.1)
                try:
                    request.recv(65536)
                except TimeoutError:
                    pass
                request.sendall(b"HTTP/1.0 503 Service Unavailable\r\nRetry-After: 1\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                request.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.connection_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            if self.tls_context:
                try:
                    request.settimeout(10)
                    request = self.tls_context.wrap_socket(request, server_side=True)
                except OSError:
                    self.shutdown_request(request)
                    return
            super().process_request_thread(request, client_address)
        finally:
            self.connection_slots.release()


def make_server(store, host="127.0.0.1", port=8000, tenant_rate=120, ip_rate=600, auth_failure_rate=30,
                max_connections=32, compute_concurrency=4, tls_context=None, public_origin=None,
                metrics_token=None, identity_verifier=None, audit_stdout=False):
    if host not in ("127.0.0.1", "localhost"):
        raise ValueError("The development server requires a loopback host")
    if type(max_connections) is not int or not 1 <= max_connections <= 256 or type(compute_concurrency) is not int or not 1 <= compute_concurrency <= max_connections:
        raise ValueError("Invalid connection or compute concurrency limit")
    if tls_context and public_origin:
        raise ValueError("Choose direct TLS or a trusted loopback reverse proxy")
    if public_origin:
        parsed = urlsplit(public_origin)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
                or parsed.path or parsed.query or parsed.fragment or parsed.port == 0 or public_origin != f"https://{parsed.netloc.lower()}"):
            raise ValueError("Public origin must be a canonical HTTPS origin without a path")
    if metrics_token is not None and (not KEY_FORMAT.fullmatch(metrics_token) or len(metrics_token) < 32):
        raise ValueError("Metrics token must contain at least 32 URL-safe characters")
    server = LimitedServer((host, port), Handler)
    server.store = store
    scheme = "https" if tls_context else "http"
    hostnames = {f"127.0.0.1:{server.server_port}", f"localhost:{server.server_port}"}
    if server.server_port == (443 if tls_context else 80):
        hostnames.update(("127.0.0.1", "localhost"))
    server.allowed_hosts = {name: f"{scheme}://{name}" for name in hostnames}
    if public_origin:
        server.allowed_hosts[urlsplit(public_origin).netloc] = public_origin
    server.public_origin = public_origin
    server.tls_context = tls_context
    server.metrics_token = metrics_token
    server.identity_verifier = identity_verifier
    server.audit_stdout = audit_stdout
    server.metrics = Metrics()
    server.ip_limits = SlidingWindow(ip_rate)
    server.tenant_limits = SlidingWindow(tenant_rate)
    server.auth_failures = SlidingWindow(auth_failure_rate)
    server.connection_slots = threading.BoundedSemaphore(max_connections)
    server.compute_slots = threading.BoundedSemaphore(compute_concurrency)
    return server


def tls_context(cert_file, key_file):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert_file, key_file)
    return context
