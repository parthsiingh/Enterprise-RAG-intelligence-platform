"""Tenant-local lexical, latent-vector and second-stage ranking."""

import math
import re
import hashlib
import threading
from collections import Counter, OrderedDict

import numpy as np
from scipy.sparse import hstack
from sklearn.decomposition import TruncatedSVD
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import normalize

from .security import UnsafeInstruction, instruction_flags

MAX_QUERY_LENGTH = 500
MAX_CORPUS_CHUNKS = 2000
MAX_RESULTS = 20
MODES = ("lexical", "dense", "hybrid", "reranked")
RRF_K = 60
LATENT_DIMENSIONS = 64
CACHE_TENANTS = 2
METHOD_VERSION = "bm25-lsa-rrf-v1"
TOKEN = re.compile(r"[^\W_]+", re.UNICODE)
STOP_WORDS = frozenset("a an and are as at be by for from how i in is it of on or that the to was what when where which who will with should can does do".split())


class CorpusLimitError(Exception):
    pass


def tokens(text):
    return [token for token in TOKEN.findall(text.casefold()) if token not in STOP_WORDS]


def validate_search(query, mode, limit):
    if not isinstance(query, str) or not 1 <= len(query.strip()) <= MAX_QUERY_LENGTH:
        raise ValueError("Query must contain 1–500 characters")
    if any(0xD800 <= ord(char) <= 0xDFFF for char in query):
        raise ValueError("Query contains invalid Unicode")
    if instruction_flags(query):
        raise UnsafeInstruction("Instruction-like input is blocked by the research policy")
    if not tokens(query):
        raise ValueError("Query must contain searchable terms")
    if not isinstance(mode, str) or mode not in MODES:
        raise ValueError("Mode must be lexical, dense, hybrid or reranked")
    if type(limit) is not int or not 1 <= limit <= MAX_RESULTS:
        raise ValueError("Limit must be an integer from 1 to 20")


def bm25(query_tokens, documents):
    """Okapi BM25 with positive IDF, k1=1.2 and b=0.75."""
    counts = [Counter(document) for document in documents]
    average_length = sum(map(len, documents)) / len(documents) or 1
    terms = sorted(set(query_tokens))
    idf = {}
    for term in terms:
        frequency = sum(term in count for count in counts)
        idf[term] = math.log1p((len(counts) - frequency + 0.5) / (frequency + 0.5))
    scores = []
    for document, count in zip(documents, counts):
        length_weight = 1.2 * (0.25 + 0.75 * len(document) / average_length)
        scores.append(sum(idf[term] * count[term] * 2.2 / (count[term] + length_weight)
                          for term in terms if count[term]))
    return scores


class DenseIndex:
    """Immutable fitted corpus projection reused only for an identical tenant snapshot."""

    def __init__(self, texts):
        self.count = len(texts)
        self.vectorizers = []
        self.projection = None
        self.vectors = None
        matrices = []
        words = TfidfVectorizer(tokenizer=tokens, token_pattern=None, lowercase=False,
                               ngram_range=(1, 2), max_features=20000)
        characters = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), max_features=20000)
        for vectorizer in (words, characters):
            try:
                matrix = vectorizer.fit_transform(texts)
            except ValueError as error:
                if "empty vocabulary" not in str(error):
                    raise
                continue
            matrices.append(matrix)
            self.vectorizers.append(vectorizer)
        if matrices:
            matrix = normalize(hstack(matrices).tocsr())
            if min(matrix.shape) <= 1:
                self.vectors = matrix
            else:
                dimensions = min(LATENT_DIMENSIONS, matrix.shape[0], matrix.shape[1])
                self.projection = TruncatedSVD(n_components=dimensions, random_state=42, n_iter=7)
                self.vectors = normalize(self.projection.fit_transform(matrix))

    def score(self, query):
        if not self.vectorizers:
            return [0.0] * self.count
        query_vector = normalize(hstack([vectorizer.transform([query]) for vectorizer in self.vectorizers]).tocsr())
        if query_vector.nnz == 0:
            return [0.0] * self.count
        if self.projection is None:
            scores = (self.vectors @ query_vector.T).toarray().ravel()
        else:
            query_dense = normalize(self.projection.transform(query_vector))
            scores = self.vectors @ query_dense[0]
        return np.clip(scores, 0, 1).tolist()


def dense_scores(query, texts):
    return DenseIndex(texts).score(query)


class RetrievalCache:
    def __init__(self, max_tenants=CACHE_TENANTS):
        self.max_tenants = max_tenants
        self.entries = OrderedDict()
        self.lock = threading.Lock()
        self.hits = 0
        self.misses = 0
        self.generation = 0

    def score(self, tenant_id, chunks, query):
        digest = hashlib.sha256()
        for chunk in chunks:
            # Chunk IDs and hashes have fixed formats; hash mutable text as well to avoid
            # reusing a projection if the backing record has changed out of band.
            digest.update(chunk["chunk_id"].encode("ascii"))
            digest.update(chunk["sha256"].encode("ascii"))
            digest.update(hashlib.sha256(chunk["text"].encode()).digest())
        fingerprint = digest.digest()
        with self.lock:
            generation = self.generation
            current = self.entries.get(tenant_id)
            if current is not None and current[0] == fingerprint:
                self.entries.move_to_end(tenant_id)
                self.hits += 1
                index = current[1]
            else:
                self.misses += 1
                index = None
        if index is None:
            index = DenseIndex([chunk["text"] for chunk in chunks])
            with self.lock:
                if self.generation == generation:
                    self.entries[tenant_id] = (fingerprint, index)
                    self.entries.move_to_end(tenant_id)
                    while len(self.entries) > self.max_tenants:
                        self.entries.popitem(last=False)
        return index.score(query)

    def invalidate(self, tenant_id):
        with self.lock:
            self.generation += 1
            self.entries.pop(tenant_id, None)

    def stats(self):
        with self.lock:
            return {"hits": self.hits, "misses": self.misses, "entries": len(self.entries)}


def ranked_indices(scores, chunks):
    return sorted((index for index, score in enumerate(scores) if score > 1e-8),
                  key=lambda index: (-scores[index], chunks[index]["sha256"], chunks[index]["ordinal"]))


def fuse(lexical, dense, chunks):
    scores = Counter()
    for ranking in (lexical, dense):
        for rank, index in enumerate(ranking, 1):
            scores[index] += 1 / (RRF_K + rank)
    return scores, sorted(scores, key=lambda index: (-scores[index], chunks[index]["sha256"], chunks[index]["ordinal"]))


def rerank_score(query_tokens, document_tokens, lexical_score, dense_score, max_lexical):
    query_terms = set(query_tokens)
    coverage = len(query_terms.intersection(document_tokens)) / len(query_terms)
    query_pairs = set(zip(query_tokens, query_tokens[1:]))
    document_pairs = set(zip(document_tokens, document_tokens[1:]))
    phrase = len(query_pairs & document_pairs) / len(query_pairs) if query_pairs else coverage
    lexical = lexical_score / max_lexical if max_lexical else 0.0
    return 0.40 * coverage + 0.25 * phrase + 0.20 * lexical + 0.15 * dense_score


def search(store, tenant_id, query, mode="reranked", limit=5):
    validate_search(query, mode, limit)
    chunks = store.retrieval_chunks(tenant_id, MAX_CORPUS_CHUNKS + 1)
    if len(chunks) > MAX_CORPUS_CHUNKS:
        raise CorpusLimitError("Tenant exceeds the local retrieval limit of 2000 chunks")
    chunks = [chunk for chunk in chunks if not instruction_flags(chunk["filename"] + "\n" + chunk["text"])]
    if not chunks:
        return []
    documents = [tokens(chunk["text"]) for chunk in chunks]
    query_tokens = tokens(query)
    lexical_scores = bm25(query_tokens, documents) if mode != "dense" else [0.0] * len(chunks)
    vector_scores = store.retrieval_cache.score(tenant_id, chunks, query) if mode != "lexical" else [0.0] * len(chunks)
    lexical = ranked_indices(lexical_scores, chunks)
    dense = ranked_indices(vector_scores, chunks)
    fusion_scores, hybrid = fuse(lexical, dense, chunks)
    rankings = {"lexical": lexical, "dense": dense, "hybrid": hybrid}
    selected_scores = {"lexical": lexical_scores, "dense": vector_scores, "hybrid": fusion_scores}
    if mode == "reranked":
        candidates = hybrid[:max(30, limit * 3)]
        maximum = max(lexical_scores, default=0)
        reranked = {index: rerank_score(query_tokens, documents[index], lexical_scores[index],
                                        vector_scores[index], maximum) for index in candidates}
        rankings[mode] = sorted(candidates, key=lambda index: (-reranked[index], -fusion_scores[index],
                                                               chunks[index]["sha256"], chunks[index]["ordinal"]))
        selected_scores[mode] = reranked
    return [{**chunks[index], "score": float(selected_scores[mode][index]),
             "source_trust": "untrusted_source",
             "rank": rank, "lexical_score": float(lexical_scores[index]),
             "dense_score": float(vector_scores[index]), "fusion_score": float(fusion_scores[index])}
            for rank, index in enumerate(rankings[mode][:limit], 1)]
