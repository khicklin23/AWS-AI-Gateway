"""Keyword retrieval over a handful of markdown docs (PROJECT_SPEC.md section 6.5).

Deterministic: score = number of distinct query terms present in a paragraph;
ties broken by document name, then paragraph index.
"""

import re
from dataclasses import dataclass

TOP_K = 3
MAX_CONTEXT_CHARS = 2000

STOPWORDS = frozenset(
    """a an and are as at be by can do does for from has have how i in is it its me my
    of on or our should the their there this to was we what when where which who why
    will with you your""".split()
)

_TOKEN_RE = re.compile(r"[a-z0-9]+")


def terms(text: str) -> frozenset[str]:
    out = set()
    for tok in _TOKEN_RE.findall(text.lower()):
        if tok in STOPWORDS:
            continue
        # Light plural folding so "days" matches "day".
        if len(tok) > 3 and tok.endswith("s") and not tok.endswith("ss"):
            tok = tok[:-1]
        out.add(tok)
    return frozenset(out)


def split_paragraphs(markdown: str) -> list[str]:
    """Split on blank lines; a heading-only chunk is glued to the paragraph after it."""
    chunks = [c.strip() for c in re.split(r"\n\s*\n", markdown) if c.strip()]
    paras: list[str] = []
    pending_heading = ""
    for chunk in chunks:
        if chunk.startswith("#") and "\n" not in chunk:
            pending_heading = f"{pending_heading}\n{chunk}".strip()
            continue
        paras.append(f"{pending_heading}\n{chunk}".strip() if pending_heading else chunk)
        pending_heading = ""
    if pending_heading:
        paras.append(pending_heading)
    return paras


@dataclass(frozen=True)
class Paragraph:
    doc: str
    index: int
    text: str
    terms: frozenset[str]


class Retriever:
    def __init__(self, docs: dict[str, str]):
        self.paragraphs = tuple(
            Paragraph(name, i, text, terms(text))
            for name in sorted(docs)
            for i, text in enumerate(split_paragraphs(docs[name]))
        )

    def search(self, query: str) -> list[tuple[str, str]]:
        """Return up to TOP_K (doc, paragraph) pairs, capped at MAX_CONTEXT_CHARS total."""
        q = terms(query)
        if not q:
            return []
        scored = [(len(q & p.terms), p) for p in self.paragraphs]
        ranked = sorted(
            (sp for sp in scored if sp[0] > 0), key=lambda sp: (-sp[0], sp[1].doc, sp[1].index)
        )
        results: list[tuple[str, str]] = []
        used = 0
        for _, p in ranked[:TOP_K]:
            room = MAX_CONTEXT_CHARS - used
            if room <= 0:
                break
            text = p.text[:room]
            results.append((p.doc, text))
            used += len(text)
        return results


def sources(snippets: list[tuple[str, str]]) -> list[str]:
    seen: list[str] = []
    for doc, _ in snippets:
        if doc not in seen:
            seen.append(doc)
    return seen


def load_docs_from_s3(s3_client, bucket: str, prefix: str) -> dict[str, str]:
    """Read every .md object under s3://bucket/prefix, keyed by file name."""
    docs: dict[str, str] = {}
    paginator = s3_client.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            key = obj["Key"]
            if not key.endswith(".md"):
                continue
            body = s3_client.get_object(Bucket=bucket, Key=key)["Body"].read()
            docs[key.rsplit("/", 1)[-1]] = body.decode("utf-8")
    return docs
