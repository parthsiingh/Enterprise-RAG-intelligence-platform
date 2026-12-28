"""Bounded extractive research orchestration with source verification."""

import hashlib
import math
import re
import time

from .retrieval import CorpusLimitError, MAX_QUERY_LENGTH, search, tokens, validate_search
from .security import POLICY_VERSION, UnsafeInstruction, instruction_flags

WORKFLOW_VERSION = "extractive-research-v1"
MAX_TASKS = 4
MAX_ATTEMPTS_PER_TASK = 2
MAX_WORKFLOW_SECONDS = 30
RESULTS_PER_ATTEMPT = 5
CITATIONS_PER_TASK = 3
RESEARCH_WORDS = frozenset("about compare describe explain find identify information please provide research summarize tell difference differences long much many".split())
PROVENANCE_FIELDS = ("chunk_id", "document_id", "ordinal", "start_offset", "end_offset", "text", "filename", "sha256")
CLAUSE_SPLIT = re.compile(r"[?;\r\n]+|\band\s+then\b|\band\b", re.IGNORECASE)


class EvidenceIntegrityError(Exception):
    pass


class WorkflowUnavailable(Exception):
    def __init__(self, message, trace):
        super().__init__(message)
        self.trace = trace


def research_terms(question):
    return list(dict.fromkeys(term for term in tokens(question) if term not in RESEARCH_WORDS))


def plan(question, subquestions=None):
    validate_search(question, "reranked", RESULTS_PER_ATTEMPT)
    if subquestions is not None:
        if not isinstance(subquestions, list) or not 1 <= len(subquestions) <= MAX_TASKS:
            raise ValueError("Subquestions must be a list of one to four questions")
        tasks = subquestions
    else:
        tasks = [part.strip() for part in CLAUSE_SPLIT.split(question) if research_terms(part)]
        if not tasks:
            raise ValueError("Question must contain research terms")
        if len(tasks) > MAX_TASKS:
            raise ValueError("Provide at most four explicit subquestions")
    normalized = []
    seen = set()
    for task in tasks:
        validate_search(task, "reranked", RESULTS_PER_ATTEMPT)
        terms = research_terms(task)
        if not terms:
            raise ValueError("Subquestion must contain research terms")
        signature = tuple(terms)
        if signature not in seen:
            normalized.append(task.strip())
            seen.add(signature)
    return normalized


def has_term_support(question, text):
    def stem(term):
        if len(term) >= 5 and term.endswith("ies"):
            term = term[:-3] + "y"
        elif len(term) >= 5 and term.endswith("s") and not term.endswith(("ss", "us", "is")):
            term = term[:-1]
        for suffix in ("ation", "ing", "ed", "ion", "e"):
            if term.endswith(suffix) and len(term) - len(suffix) >= 4:
                return term[:-len(suffix)]
        return term

    terms = {stem(term) for term in research_terms(question)}
    threshold = max(min(2, len(terms)), math.ceil(len(terms) / 2))
    return len(terms.intersection(stem(term) for term in tokens(text))) >= threshold


def verify_row(row, hit=None):
    """Verify source bytes, decoded source, stored chunk offsets and retrieval metadata."""
    if row is None:
        raise EvidenceIntegrityError("Evidence unavailable")
    try:
        raw = row["raw"]
        source_text = raw.decode("utf-8-sig")
        start, end = row["start_offset"], row["end_offset"]
        if (hashlib.sha256(raw).hexdigest() != row["sha256"] or source_text != row["source_text"]
                or not 0 <= start < end <= len(source_text) or source_text[start:end] != row["text"]):
            raise EvidenceIntegrityError("Stored evidence failed integrity verification")
        if hit is not None and any(hit[field] != row[field] for field in PROVENANCE_FIELDS):
            raise EvidenceIntegrityError("Retrieved evidence differs from stored evidence")
        if (row["policy_version"] != POLICY_VERSION or row["security_flags"] != "[]"
                or instruction_flags(row["filename"] + "\n" + source_text)):
            raise UnsafeInstruction("Source is quarantined by the research policy")
    except (KeyError, TypeError, UnicodeError, AttributeError) as error:
        raise EvidenceIntegrityError("Malformed source evidence") from error
    return {"citation_id": row["chunk_id"], "chunk_id": row["chunk_id"],
            "document_id": row["document_id"], "filename": row["filename"], "sha256": row["sha256"],
            "source_trust": "untrusted_source",
            "ordinal": row["ordinal"], "start_offset": start, "end_offset": end, "quote": row["text"],
            "url": (f"/api/v1/citations/{row['chunk_id']}?sha256={row['sha256']}"
                    f"&start={start}&end={end}")}


def resolve_citation(store, tenant_id, citation_id):
    row = store.citation_rows(tenant_id, [citation_id]).get(citation_id)
    return verify_row(row) if row else None


def research(store, tenant_id, question, subquestions=None):
    tasks = plan(question, subquestions)
    trace = [{"stage": "plan", "tasks": tasks, "max_attempts_per_task": MAX_ATTEMPTS_PER_TASK}]
    started = time.monotonic()
    candidates = []

    def check_budget():
        if time.monotonic() - started >= MAX_WORKFLOW_SECONDS:
            trace.append({"stage": "stop", "reason": "time_budget"})
            raise WorkflowUnavailable("Research time budget exhausted", trace)

    def retrieve(task_id, query, mode, original_task):
        check_budget()
        try:
            hits = search(store, tenant_id, query, mode, RESULTS_PER_ATTEMPT)
        except CorpusLimitError as error:
            trace.append({"stage": "stop", "task_id": task_id, "reason": "corpus_limit"})
            raise WorkflowUnavailable(str(error), trace) from error
        supported = [hit for hit in hits if has_term_support(original_task, hit["text"])]
        trace.append({"stage": "retrieve", "task_id": task_id, "query": query, "mode": mode,
                      "retrieved": len(hits), "supported": len(supported)})
        check_budget()
        return supported[:CITATIONS_PER_TASK]

    for task_id, task in enumerate(tasks, 1):
        hits = retrieve(task_id, task, "reranked", task)
        if not hits:
            refined = " ".join(sorted(research_terms(task), key=lambda term: (-len(term), term))[:4])[:MAX_QUERY_LENGTH]
            trace.append({"stage": "refine", "task_id": task_id, "query": refined})
            hits = retrieve(task_id, refined, "lexical", task)
        candidates.append(hits)

    check_budget()
    # Resolve every candidate in one tenant-constrained snapshot, after all searches.
    chunk_ids = list(dict.fromkeys(hit["chunk_id"] for hits in candidates for hit in hits))
    rows = store.citation_rows(tenant_id, chunk_ids)
    citations = {}
    findings = []
    rejected = 0
    for task_id, (task, hits) in enumerate(zip(tasks, candidates), 1):
        references = []
        for hit in hits:
            try:
                citation = verify_row(rows.get(hit["chunk_id"]), hit)
            except (EvidenceIntegrityError, UnsafeInstruction):
                rejected += 1
                continue
            citation_id = citation["citation_id"]
            citations[citation_id] = citation
            if citation_id not in references:
                references.append(citation_id)
        findings.append({"task_id": task_id, "question": task,
                         "status": "evidence_found" if references else "insufficient_evidence",
                         "citation_ids": references})
    trace.append({"stage": "verify", "candidate_count": sum(map(len, candidates)),
                  "verified_references": sum(len(finding["citation_ids"]) for finding in findings),
                  "unique_citations": len(citations), "rejected": rejected})
    check_budget()
    supported_tasks = sum(finding["status"] == "evidence_found" for finding in findings)
    if supported_tasks == len(tasks):
        status = "evidence_found"
    elif supported_tasks:
        status = "partial_evidence"
    else:
        status = "insufficient_evidence"
    trace.append({"stage": "compose", "status": status, "supported_tasks": supported_tasks})
    answer = (f"Verified source excerpts found for {supported_tasks} of {len(tasks)} research tasks. "
              "Review the cited excerpts for source statements." if supported_tasks else
              "Insufficient verified source evidence for the research question.")
    return {"workflow_version": WORKFLOW_VERSION, "security_policy": POLICY_VERSION, "question": question.strip(), "status": status,
            "answer": answer, "findings": findings, "citations": list(citations.values()), "trace": trace}
