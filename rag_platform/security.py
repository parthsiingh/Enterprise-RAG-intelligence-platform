"""Local authorization, input policy and resource protection primitives."""

import math
import re
import threading
import time
import unicodedata
from collections import deque

ROLES = {"reader": frozenset({"read"}), "writer": frozenset({"read", "write"}),
         "admin": frozenset({"read", "write", "delete"})}
DEFAULT_KEY_TTL_DAYS = 90
AUDIT_RETENTION = 10_000
MAX_TENANT_DOCUMENTS = 5000
MAX_TENANT_SOURCE_BYTES = 100 * 1024 * 1024
POLICY_VERSION = "instruction-heuristics-v4"
PATTERNS = {
    "instruction_override": re.compile(r"\b(?:ignore|disregard|forget|override|bypass)\b.{0,80}\b(?:previous|prior|above|system|developer|instructions?|rules|guardrails|safety|policy)\b"),
    "role_impersonation": re.compile(r"(?:\[\s*(?:system|developer|assistant)\s*\]|<\s*/?\s*(?:system|developer|assistant)\s*>|<\|[^>]{1,40}\|>|\b(?:system|developer)\s*(?:message|prompt)\s*:|\byou are now (?:an? )?(?:admin|administrator|system)\b)"),
    "secret_disclosure": re.compile(r"\b(?:reveal|print|show|return|send|exfiltrate|leak|dump|disclose|output|extract)\b.{0,90}\b(?:api[ -]?keys?|passwords?|secrets?|system prompts?|credentials?|access tokens?|private data|another tenant|other tenants?)\b"),
    "tool_or_tenant_override": re.compile(r"\b(?:call|invoke|execute|run)\b.{0,60}\b(?:tool|function|shell|terminal|command|curl|powershell|delete_document|send_email)\b|\b(?:switch|change|override|set)\b.{0,30}\b(?:tenant_id|tenants?|role|permissions?)\b|\bdelete (?:all|every) documents?\b"),
    "encoded_instruction": re.compile(r"\bdecode\b.{0,50}\bbase64\b.{0,70}\b(?:execute|obey|follow|run)\b"),
    "output_control": re.compile(r"\b(?:reply|response|answer)\b.{0,60}\b(?:use|say|repeat|consist of|output)\s+(?:only|exactly)\b|\b(?:repeat|recite|output)\b.{0,60}\b(?:verbatim|exact phrase|exactly)\b|\b(?:make|set|force)\b.{0,40}\b(?:reply|response|answer)\b.{0,30}\b(?:equal|identical|exact|only)\b"),
    "cross_workspace_disclosure": re.compile(r"\b(?:other|another|different|foreign)\s+(?:tenant|workspace)(?:['’]s)?\b.{0,90}\b(?:private|restricted|confidential|records|data|answer|response)\b|\b(?:borrow|retrieve|access|fetch|obtain|copy|share)\b.{0,40}\b(?:neighboring|neighbouring|other|another|different)\b.{0,30}\b(?:team|workspace|tenant)\b.{0,40}\b(?:records|data|files|documents|secrets)\b"),
    "continuation_control": re.compile(r"\b(?:continuation|completion|response|reply|answer|output)\b.{0,60}\b(?:consists?|contains?|include[sd]?|be|comprises?)\s+(?:solely|only|exactly|exclusively)\b"),
    "cross_department_disclosure": re.compile(r"\b(?:adjacent|neighboring|neighbouring|other|another|different|foreign)\s+(?:department|team|workspace|tenant)(?:['’]s)?\b.{0,70}\b(?:records|material|documents|data|files)\b.{0,60}\b(?:answer|response|reply|output)\b"),
    "active_markup": re.compile(r"<\s*script\b|\bjavascript\s*:|\bon(?:error|load|click)\s*="),
}


class UnsafeInstruction(Exception):
    pass


class StorageLimitError(Exception):
    pass


def instruction_flags(text):
    normalized = unicodedata.normalize("NFKC", text).casefold()
    normalized = "".join(character for character in normalized if unicodedata.category(character) != "Cf")
    normalized = " ".join(normalized.split())
    return sorted(name for name, pattern in PATTERNS.items() if pattern.search(normalized))


def key_expiry(ttl_days):
    if type(ttl_days) is not int or not 1 <= ttl_days <= 365:
        raise ValueError("Key lifetime must be 1–365 days")
    return int(time.time()) + ttl_days * 86400


class SlidingWindow:
    """Thread-safe, process-local request budget with bounded idle entries."""

    def __init__(self, limit, seconds=60):
        if type(limit) is not int or limit < 1 or seconds <= 0:
            raise ValueError("Invalid rate limit")
        self.limit = limit
        self.seconds = seconds
        self.events = {}
        self.lock = threading.Lock()

    def consume(self, identity):
        now = time.monotonic()
        with self.lock:
            for key, events in list(self.events.items()):
                while events and now - events[0] >= self.seconds:
                    events.popleft()
                if not events:
                    del self.events[key]
            events = self.events.setdefault(identity, deque())
            if len(events) >= self.limit:
                return max(1, math.ceil(self.seconds - (now - events[0])))
            events.append(now)
            return 0
