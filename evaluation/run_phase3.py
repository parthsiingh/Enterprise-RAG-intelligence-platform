"""Reproducible HTTP retrieval ablation on the checked-in labeled corpus."""

import argparse
import base64
import hashlib
import http.client
import json
import math
import platform
import statistics
import tempfile
import threading
import time
from pathlib import Path

import numpy
import scipy
import sklearn

from rag_platform.retrieval import METHOD_VERSION, MODES
from rag_platform.server import make_server
from rag_platform.store import Store

HERE = Path(__file__).resolve().parent


def metrics(ranked, relevance, k):
    grades = [relevance.get(name, 0) for name in ranked[:k]]
    recall = sum(grade > 0 for grade in grades) / len(relevance)
    reciprocal_rank = next((1 / rank for rank, grade in enumerate(grades, 1) if grade > 0), 0.0)
    dcg = sum((2 ** grade - 1) / math.log2(rank + 1) for rank, grade in enumerate(grades, 1))
    ideal = sorted(relevance.values(), reverse=True)[:k]
    idcg = sum((2 ** grade - 1) / math.log2(rank + 1) for rank, grade in enumerate(ideal, 1))
    return {"recall": recall, "mrr": reciprocal_rank, "ndcg": dcg / idcg if idcg else 0.0}


def request(port, key, path, payload=None, method="POST"):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        connection.request(method, path, json.dumps(payload) if payload is not None else None,
                           {"Content-Type": "application/json", "Authorization": f"Bearer {key}"})
        response = connection.getresponse()
        body = json.loads(response.read())
        if response.status not in (200, 201):
            raise RuntimeError(f"Evaluation API returned {response.status}: {body}")
        return body
    finally:
        connection.close()


def run(dataset):
    records = []
    with tempfile.TemporaryDirectory() as directory:
        store = Store(Path(directory) / "evaluation.sqlite3")
        _, key = store.create_tenant("Evaluation tenant")
        with make_server(store, port=0) as server:
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                port = server.server_port
                for filename, text in dataset["documents"].items():
                    result = request(port, key, "/api/v1/ingestion", {"filename": filename,
                                     "content_base64": base64.b64encode(text.encode()).decode()})
                    if result["chunk_count"] != 1:
                        raise ValueError("Document-level labels require exactly one chunk per source")
                for mode in MODES:
                    request(port, key, "/api/v1/search", {"query": "employee security", "mode": mode, "limit": 5})
                # Rotate mode order for each query to reduce fixed-order timing bias.
                for index, item in enumerate(dataset["queries"]):
                    shift = index % len(MODES)
                    for mode in MODES[shift:] + MODES[:shift]:
                        start = time.perf_counter()
                        result = request(port, key, "/api/v1/search", {"query": item["query"], "mode": mode, "limit": 5})
                        elapsed = (time.perf_counter() - start) * 1000
                        ranked = [hit["filename"] for hit in result["results"]]
                        records.append({"query_id": item["id"], "mode": mode, "latency_ms": elapsed,
                                        "hits": [{"filename": hit["filename"], "score": hit["score"],
                                                  "chunk_id": hit["chunk_id"], "source_sha256": hit["sha256"]}
                                                 for hit in result["results"]],
                                        "metrics": {str(k): metrics(ranked, item["relevance"], k) for k in (1, 3, 5)}})
            finally:
                server.shutdown()
                thread.join()
    summaries = {}
    for mode in MODES:
        subset = [record for record in records if record["mode"] == mode]
        latencies = sorted(record["latency_ms"] for record in subset)
        summaries[mode] = {"queries": len(subset), "p50_ms": statistics.median(latencies),
                           "p95_ms": latencies[math.ceil(.95 * len(latencies)) - 1]}
        for k in (1, 3, 5):
            for metric in ("recall", "mrr", "ndcg"):
                summaries[mode][f"{metric}@{k}"] = statistics.mean(record["metrics"][str(k)][metric] for record in subset)
    return summaries, records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=HERE / "phase3_results.json")
    args = parser.parse_args()
    raw = (HERE / "phase3_dataset.json").read_bytes()
    dataset = json.loads(raw)
    summaries, records = run(dataset)
    report = {"dataset_version": dataset["version"], "dataset_sha256": hashlib.sha256(raw).hexdigest(),
              "method_version": METHOD_VERSION, "documents": len(dataset["documents"]),
              "queries": len(dataset["queries"]), "measured_requests": len(records),
              "environment": {"python": platform.python_version(), "platform": platform.platform(),
                              "numpy": numpy.__version__, "scipy": scipy.__version__, "sklearn": sklearn.__version__},
              "summary": summaries, "records": records}
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summaries, indent=2))


if __name__ == "__main__":
    main()
