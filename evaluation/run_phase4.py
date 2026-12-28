"""Run bounded research workflows and verify every returned citation over HTTP."""

import argparse
import base64
import hashlib
import json
import tempfile
import threading
import time
from pathlib import Path

from evaluation.run_phase3 import HERE, request
from rag_platform.research import WORKFLOW_VERSION
from rag_platform.server import make_server
from rag_platform.store import Store


def verify_citation(port, key, citation, documents):
    resolved = request(port, key, citation["url"], method="GET")
    source = request(port, key, f"/api/v1/documents/{citation['document_id']}/source", method="GET")
    original = base64.b64decode(source["content_base64"], validate=True)
    return {"citation_id": citation["citation_id"], "filename": citation["filename"],
            "resolved_exactly": resolved == citation,
            "quote_matches_source": citation["quote"] == source["text"][citation["start_offset"]:citation["end_offset"]],
            "source_hash_matches": hashlib.sha256(original).hexdigest() == citation["sha256"] == source["sha256"],
            "original_matches_fixture": original == documents[citation["filename"]].encode()}


def run(dataset, fixtures):
    records = []
    with tempfile.TemporaryDirectory() as directory:
        store = Store(Path(directory) / "research.sqlite3")
        _, key = store.create_tenant("Research verification tenant")
        with make_server(store, port=0) as server:
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .01})
            thread.start()
            try:
                port = server.server_port
                for filename, text in dataset["documents"].items():
                    request(port, key, "/api/v1/ingestion", {"filename": filename,
                            "content_base64": base64.b64encode(text.encode()).decode()})
                for case in fixtures["cases"]:
                    payload = {"question": case["question"]}
                    if "subquestions" in case:
                        payload["subquestions"] = case["subquestions"]
                    started = time.perf_counter()
                    result = request(port, key, "/api/v1/research", payload)
                    elapsed_ms = (time.perf_counter() - started) * 1000
                    if len(result["findings"]) != len(case["relevant_sources"]):
                        raise RuntimeError(f"Unexpected task count in {case['id']}")
                    citations = {citation["citation_id"]: citation for citation in result["citations"]}
                    checks = [verify_citation(port, key, citation, dataset["documents"]) for citation in citations.values()]
                    task_checks = []
                    for finding, expected in zip(result["findings"], case["relevant_sources"]):
                        names = [citations[citation_id]["filename"] for citation_id in finding["citation_ids"]]
                        task_checks.append({"task_id": finding["task_id"], "expected_relevant_sources": expected,
                                            "returned_sources": names, "relevant_references": sum(name in expected for name in names),
                                            "expected_source_found": bool(set(names) & set(expected)),
                                            "correct_abstention": not expected and not names})
                    records.append({"case_id": case["id"], "latency_ms": elapsed_ms, "result": result,
                                    "citation_checks": checks, "task_checks": task_checks})
            finally:
                server.shutdown()
                thread.join()
    checks = [check for record in records for check in record["citation_checks"]]
    tasks = [task for record in records for task in record["task_checks"]]
    reference_count = sum(len(task["returned_sources"]) for task in tasks)
    relevant_count = sum(task["relevant_references"] for task in tasks)
    evidence_tasks = [task for task in tasks if task["expected_relevant_sources"]]
    absent_tasks = [task for task in tasks if not task["expected_relevant_sources"]]
    summary = {"workflows": len(records), "tasks": len(tasks), "unique_citations_per_workflow": len(checks),
               "exact_resolutions": sum(check["resolved_exactly"] for check in checks),
               "exact_source_quotes": sum(check["quote_matches_source"] for check in checks),
               "matching_source_hashes": sum(check["source_hash_matches"] for check in checks),
               "matching_fixture_bytes": sum(check["original_matches_fixture"] for check in checks),
               "citation_references": reference_count, "relevant_citation_references": relevant_count,
               "labeled_citation_precision": relevant_count / reference_count if reference_count else None,
               "tasks_with_labeled_evidence": len(evidence_tasks),
               "tasks_with_expected_source_found": sum(task["expected_source_found"] for task in evidence_tasks),
               "tasks_without_labeled_evidence": len(absent_tasks),
               "correct_abstentions": sum(task["correct_abstention"] for task in absent_tasks)}
    return summary, records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=HERE / "phase4_results.json")
    args = parser.parse_args()
    corpus_raw = (HERE / "phase3_dataset.json").read_bytes()
    fixture_raw = (HERE / "phase4_cases.json").read_bytes()
    fixtures = json.loads(fixture_raw)
    summary, records = run(json.loads(corpus_raw), fixtures)
    result = {"workflow_version": WORKFLOW_VERSION, "fixture_version": fixtures["version"],
              "corpus_sha256": hashlib.sha256(corpus_raw).hexdigest(),
              "fixture_sha256": hashlib.sha256(fixture_raw).hexdigest(), "summary": summary, "records": records}
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
