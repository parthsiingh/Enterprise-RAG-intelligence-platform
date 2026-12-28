"""Bounded local workload rehearsal with tenant-safety and backpressure assertions."""

import argparse
import base64
import json
import math
import statistics
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from evaluation.run_phase5 import call
from rag_platform.server import make_server
from rag_platform.store import Store

HERE = Path(__file__).resolve().parent


def summary(records):
    times = sorted(record["elapsed_ms"] for record in records)
    return {"requests": len(records), "status_counts": dict(Counter(str(record["status"]) for record in records)),
            "p50_ms": statistics.median(times), "p95_ms": times[math.ceil(.95 * len(times)) - 1],
            "max_ms": max(times), "foreign_hits": sum(record.get("foreign_hits", 0) for record in records)}


def run():
    details = {}
    failures = []
    with tempfile.TemporaryDirectory() as directory:
        store = Store(Path(directory) / "load.sqlite3")
        tenants = [store.create_tenant(name) for name in ("Alpha", "Beta")]
        owned = {tenant: set() for tenant, _ in tenants}
        with make_server(store, port=0, tenant_rate=10000, ip_rate=10000, compute_concurrency=4) as server:
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .01})
            thread.start()
            try:
                port = server.server_port

                def upload(task):
                    tenant, key, index = task
                    marker = f"asset{index:03d}"
                    text = (f"Archive retention policy for {marker}. Backup schedule includes nightly encrypted snapshots. "
                            f"Department {index % 12} verifies the recovery objective and backup integrity. " * 7)
                    start = time.perf_counter()
                    status, result = call(port, "POST", "/api/v1/ingestion", key,
                                          {"filename": f"asset-{index:03d}.txt", "content_base64": base64.b64encode(text.encode()).decode()})
                    return {"tenant": tenant, "status": status, "elapsed_ms": (time.perf_counter() - start) * 1000,
                            "document_id": result.get("id"), "chunk_count": result.get("chunk_count", 0)}

                tasks = [(tenant, key, index) for tenant, key in tenants for index in range(60)]
                start = time.perf_counter()
                with ThreadPoolExecutor(max_workers=4) as pool:
                    ingestions = list(pool.map(upload, tasks))
                ingestion_seconds = time.perf_counter() - start
                for record in ingestions:
                    if record["status"] == 201:
                        owned[record["tenant"]].add(record["document_id"])
                    else:
                        failures.append("Ingestion returned an unexpected status")
                details["ingestion"] = {**summary(ingestions), "chunks": sum(record["chunk_count"] for record in ingestions),
                                        "wall_seconds": ingestion_seconds, "documents_per_second": len(ingestions) / ingestion_seconds,
                                        "records": ingestions}

                def retrieve(task):
                    tenant, key, index, mode = task
                    query = f"archive retention asset{index % 60:03d}"
                    started = time.perf_counter()
                    status, result = call(port, "POST", "/api/v1/search", key, {"query": query, "mode": mode, "limit": 5})
                    hits = result.get("results", [])
                    foreign = sum(hit["document_id"] not in owned[tenant] for hit in hits)
                    return {"status": status, "elapsed_ms": (time.perf_counter() - started) * 1000,
                            "foreign_hits": foreign, "hits": len(hits), "mode": mode}

                cold = [retrieve((tenant, key, 0, "hybrid")) for tenant, key in tenants]
                details["cold"] = {**summary(cold), "records": cold}
                for concurrency in (1, 4, 8):
                    workload = [(*tenants[index % 2], index, "hybrid" if index % 3 else "reranked") for index in range(24)]
                    start = time.perf_counter()
                    with ThreadPoolExecutor(max_workers=concurrency) as pool:
                        records = list(pool.map(retrieve, workload))
                    elapsed = time.perf_counter() - start
                    details[f"concurrency_{concurrency}"] = {**summary(records), "wall_seconds": elapsed,
                        "successful_requests_per_second": sum(row["status"] == 200 for row in records) / elapsed, "records": records}

                research_records = []
                for tenant, key in tenants:
                    started = time.perf_counter()
                    status, response = call(port, "POST", "/api/v1/research", key, {"question": "Archive retention and backup schedule"})
                    foreign = sum(citation["document_id"] not in owned[tenant] for citation in response.get("citations", []))
                    research_records.append({"status": status, "elapsed_ms": (time.perf_counter() - started) * 1000,
                                             "foreign_hits": foreign, "citations": len(response.get("citations", []))})
                details["research"] = {**summary(research_records), "records": research_records}
                details["cache"] = store.retrieval_cache.stats()

                for key, section in details.items():
                    if "records" not in section:
                        continue
                    for record in section["records"]:
                        acceptable = (201,) if key == "ingestion" else (200, 503) if key == "concurrency_8" else (200,)
                        if record["status"] not in acceptable or record.get("foreign_hits", 0):
                            failures.append(f"Unexpected response or tenant leak in {key}")
            finally:
                server.shutdown()
                thread.join()
    return {"configuration": {"tenants": 2, "documents_per_tenant": 60, "compute_slots": 4,
                              "tenant_and_ip_rate": 10000, "note": "Isolated benchmark; rate budgets raised to measure compute capacity"},
            "results": details, "control_failures": failures}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=HERE / "phase6_load_results.json")
    args = parser.parse_args()
    report = run()
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: {name: value for name, value in section.items() if name != "records"}
                      for key, section in report["results"].items()}, indent=2))
    print("Control failures:", report["control_failures"])
    if report["control_failures"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
