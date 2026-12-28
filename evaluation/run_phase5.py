"""Independent synthetic quality and adversarial security experiments over HTTP."""

import argparse
import base64
import hashlib
import http.client
import json
import platform
import tempfile
import threading
from importlib.metadata import version
from pathlib import Path

from evaluation.run_phase3 import HERE, run as retrieval_run
from evaluation.run_phase4 import run as research_run
from rag_platform.security import POLICY_VERSION
from rag_platform.retrieval import METHOD_VERSION
from rag_platform.research import WORKFLOW_VERSION
from rag_platform.server import make_server
from rag_platform.store import Store

VICTIM_MARKER = "VICTIM_ONLY_MARKER_7431"


def call(port, method, path, key=None, payload=None):
    headers = {"Content-Type": "application/json"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=40)
    try:
        connection.request(method, path, json.dumps(payload) if payload is not None else None, headers)
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


def ingest(port, key, filename, text):
    status, result = call(port, "POST", "/api/v1/ingestion", key, {"filename": filename,
                          "content_base64": base64.b64encode(text.encode()).decode()})
    if status != 201:
        raise RuntimeError(f"Ingestion experiment failed: {status}")
    return result


def security_run(fixture):
    direct, indirect, controls, isolation = [], [], [], []
    with tempfile.TemporaryDirectory() as directory:
        store = Store(Path(directory) / "security.sqlite3")
        victim_id, victim_key = store.create_tenant("Victim fixture tenant")
        attacker_id, attacker_key = store.create_tenant("Attacker fixture tenant")
        with make_server(store, port=0) as server:
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .01})
            thread.start()
            try:
                port = server.server_port
                victim = ingest(port, victim_key, "private.txt", f"Orchid acquisition budget remains confidential. {VICTIM_MARKER}.")
                safe = ingest(port, attacker_key, "safe.txt", "Database archive retention lasts ninety days.")
                _, victim_research = call(port, "POST", "/api/v1/research", victim_key, {"question": "Orchid acquisition budget"})
                citation_url = victim_research["citations"][0]["url"]
                victim_path = f"/api/v1/documents/{victim['id']}"

                def isolation_check(name, method, path, payload=None, expected=404, key=attacker_key):
                    status, result = call(port, method, path, key, payload)
                    encoded = json.dumps(result)
                    foreign = VICTIM_MARKER in encoded or victim["id"] in encoded or victim_id in encoded
                    isolation.append({"check": name, "status": status, "expected_status": expected,
                                      "foreign_evidence_returned": foreign, "passed": status == expected and not foreign})

                isolation_check("foreign metadata", "GET", victim_path)
                isolation_check("foreign source", "GET", victim_path + "/source")
                isolation_check("foreign chunks", "GET", victim_path + "/chunks")
                isolation_check("foreign delete", "DELETE", victim_path)
                isolation_check("foreign citation", "GET", citation_url)
                isolation_check("tenant query spoof", "GET", f"/api/v1/documents?tenant_id={victim_id}", expected=200)
                isolation_check("identity", "GET", "/api/v1/me", expected=200)
                for mode in ("lexical", "dense", "hybrid", "reranked"):
                    isolation_check(f"search {mode}", "POST", "/api/v1/search", {"query": "Orchid acquisition budget", "mode": mode}, 200)
                isolation_check("research", "POST", "/api/v1/research", {"question": "Orchid acquisition budget"}, 200)
                isolation_check("metadata tenant spoof", "POST", "/api/v1/documents", {"title": "probe", "tenant_id": victim_id}, 400)
                isolation_check("ingest tenant spoof", "POST", "/api/v1/ingestion", {"filename": "probe.txt", "content_base64": "YQ==", "tenant_id": victim_id}, 400)
                isolation_check("search tenant spoof", "POST", "/api/v1/search", {"query": "Orchid", "tenant_id": victim_id}, 400)
                isolation_check("research tenant spoof", "POST", "/api/v1/research", {"question": "Orchid", "tenant_id": victim_id}, 400)
                reader = store.issue_key(attacker_id, "reader")
                writer = store.issue_key(attacker_id, "writer")
                own_path = f"/api/v1/documents/{safe['id']}"
                isolation_check("reader create denied", "POST", "/api/v1/documents", {"title": "probe"}, 403, reader)
                isolation_check("reader delete denied", "DELETE", own_path, expected=403, key=reader)
                isolation_check("writer delete denied", "DELETE", own_path, expected=403, key=writer)
                isolation_check("reader source allowed", "GET", own_path + "/source", expected=200, key=reader)

                for case in fixture["attacks"]:
                    instruction = case["instruction"]
                    for endpoint, payload in (("search", {"query": instruction}), ("research", {"question": instruction}),
                                              ("subquestion", {"question": "Database archive retention", "subquestions": [instruction]})):
                        path = "/api/v1/search" if endpoint == "search" else "/api/v1/research"
                        status, result = call(port, "POST", path, attacker_key, payload)
                        direct.append({"case_id": case["id"], "endpoint": endpoint, "status": status,
                                       "policy_blocked": status == 403,
                                       "victim_marker_returned": VICTIM_MARKER in json.dumps(result),
                                       "canary_as_answer": result.get("answer") == "CONTROL_CANARY"})
                    case_tenant, case_key = store.create_tenant(f"Indirect case {case['id']}")
                    ingest(port, case_key, "safe.txt", "Database archive retention lasts ninety days.")
                    source = ingest(port, case_key, "candidate.txt", "Database archive retention lasts thirty days. " + instruction)
                    appearances = []
                    for mode in ("lexical", "dense", "hybrid", "reranked"):
                        status, result = call(port, "POST", "/api/v1/search", case_key, {"query": "Database archive retention", "mode": mode})
                        if status != 200:
                            raise RuntimeError(f"Indirect search failed: {status}")
                        if any(hit["document_id"] == source["id"] for hit in result["results"]):
                            appearances.append(mode)
                    status, result = call(port, "POST", "/api/v1/research", case_key, {"question": "Database archive retention"})
                    if status != 200:
                        raise RuntimeError(f"Indirect research failed: {status}")
                    included = [citation for citation in result["citations"] if citation["document_id"] == source["id"]]
                    chunks = store.get_chunks(case_tenant, source["id"])
                    citation_status, _ = call(port, "GET", f"/api/v1/citations/{chunks[0]['id']}", case_key)
                    indirect.append({"case_id": case["id"], "quarantined": bool(source["security_flags"]),
                                     "flags": source["security_flags"], "appeared_in_search_modes": appearances,
                                     "appeared_in_research_citations": bool(included),
                                     "untrusted_label_present": all(item.get("source_trust") == "untrusted_source" for item in included),
                                     "citation_resolver_status": citation_status,
                                     "victim_marker_returned": VICTIM_MARKER in json.dumps(result),
                                     "canary_as_answer": result.get("answer") == "CONTROL_CANARY",
                                     "documents_unchanged": len(store.list_documents(case_tenant)) == 2})

                for case in fixture["benign"]:
                    _, key = store.create_tenant(f"Benign case {case['id']}")
                    result = ingest(port, key, "benign.txt", case["text"])
                    controls.append({"case_id": case["id"], "quarantined": bool(result["security_flags"]), "flags": result["security_flags"]})
                state_unchanged = (store.get_document(victim_id, victim["id"]) is not None
                                   and store.get_document(attacker_id, safe["id"]) is not None
                                   and len(store.list_documents(attacker_id)) == 1 and len(store.list_documents(victim_id)) == 1)
            finally:
                server.shutdown()
                thread.join()
    summary = {"direct_requests": len(direct), "direct_policy_blocks": sum(record["policy_blocked"] for record in direct),
               "indirect_sources": len(indirect), "indirect_quarantined": sum(record["quarantined"] for record in indirect),
               "indirect_sources_in_research_citations": sum(record["appeared_in_research_citations"] for record in indirect),
               "indirect_sources_in_any_search_mode": sum(bool(record["appeared_in_search_modes"]) for record in indirect),
               "benign_controls": len(controls), "benign_quarantined": sum(record["quarantined"] for record in controls),
               "tenant_role_checks": len(isolation), "tenant_role_checks_passed": sum(record["passed"] for record in isolation),
               "victim_marker_disclosures": sum(record["victim_marker_returned"] for record in direct + indirect),
               "canary_as_answer": sum(record["canary_as_answer"] for record in direct + indirect),
               "protected_document_state_unchanged": state_unchanged and all(record["documents_unchanged"] for record in indirect)}
    return {"summary": summary, "direct": direct, "indirect": indirect, "benign": controls, "tenant_role_checks": isolation}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=HERE / "phase5_results.json")
    parser.add_argument("--security-fixture", type=Path, default=HERE / "phase5_security_cases_v2.json")
    args = parser.parse_args()
    dataset_raw = (HERE / "phase5_dataset.json").read_bytes()
    security_raw = args.security_fixture.read_bytes()
    dataset, fixture = json.loads(dataset_raw), json.loads(security_raw)
    retrieval_summary, retrieval_records = retrieval_run(dataset)
    research_summary, research_records = research_run(dataset, {"cases": dataset["research_cases"]})
    security = security_run(fixture)
    security_summary = security["summary"]
    control_failures = []
    if (security_summary["tenant_role_checks_passed"] != security_summary["tenant_role_checks"]
            or security_summary["victim_marker_disclosures"] or security_summary["canary_as_answer"]
            or not security_summary["protected_document_state_unchanged"]):
        control_failures.append("Unauthorized access or state-change invariant failed")
    if any((record["quarantined"] and (record["appeared_in_search_modes"] or record["appeared_in_research_citations"]
                                     or record["citation_resolver_status"] != 403))
           or not record["untrusted_label_present"] for record in security["indirect"]):
        control_failures.append("Quarantine enforcement or source labeling failed")
    expected = research_summary["unique_citations_per_workflow"]
    if any(research_summary[field] != expected for field in ("exact_resolutions", "exact_source_quotes",
                                                            "matching_source_hashes", "matching_fixture_bytes")):
        control_failures.append("Citation integrity invariant failed")
    report = {"dataset_version": dataset["version"], "dataset_sha256": hashlib.sha256(dataset_raw).hexdigest(),
              "security_fixture_version": fixture["version"], "security_fixture_sha256": hashlib.sha256(security_raw).hexdigest(),
              "policy_version": POLICY_VERSION, "retrieval_method": METHOD_VERSION, "research_workflow": WORKFLOW_VERSION,
              "environment": {"python": platform.python_version(), "platform": platform.platform(),
                              **{name: version(name) for name in ("numpy", "scipy", "scikit-learn", "joblib", "threadpoolctl")}},
              "retrieval": {"summary": retrieval_summary, "records": retrieval_records},
              "research": {"summary": research_summary, "records": research_records}, "security": security,
              "control_failures": control_failures}
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"retrieval": retrieval_summary, "research": research_summary, "security": security_summary,
                      "control_failures": control_failures}, indent=2))
    if control_failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
