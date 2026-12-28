"""Bounded, low-cardinality operational counters for a single service process."""

import threading
import time
from collections import Counter


class Metrics:
    def __init__(self):
        self.started = time.monotonic()
        self.lock = threading.Lock()
        self.requests = Counter()
        self.duration = Counter()
        self.overload = 0
        self.audit_errors = 0

    def observe(self, route, status, elapsed):
        with self.lock:
            self.requests[(route, status)] += 1
            self.duration[route] += elapsed

    def rejected_connection(self):
        with self.lock:
            self.overload += 1

    def failed_audit(self):
        with self.lock:
            self.audit_errors += 1

    def render(self):
        with self.lock:
            lines = ["# TYPE rag_http_requests_total counter"]
            for (route, status), count in sorted(self.requests.items()):
                lines.append(f'rag_http_requests_total{{route="{route}",status="{status}"}} {count}')
            lines.append("# TYPE rag_http_request_duration_seconds_sum counter")
            for route, total in sorted(self.duration.items()):
                lines.append(f'rag_http_request_duration_seconds_sum{{route="{route}"}} {total:.6f}')
            lines.extend(("# TYPE rag_connection_rejections_total counter", f"rag_connection_rejections_total {self.overload}",
                          "# TYPE rag_audit_write_errors_total counter", f"rag_audit_write_errors_total {self.audit_errors}",
                          "# TYPE rag_process_uptime_seconds gauge", f"rag_process_uptime_seconds {time.monotonic() - self.started:.3f}"))
        return ("\n".join(lines) + "\n").encode("utf-8")
