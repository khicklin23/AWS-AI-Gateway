"""Keyword retrieval over a handful of markdown docs (PROJECT_SPEC.md sections 6.5, 13.2).

Deterministic: score = number of distinct query terms present in a paragraph;
ties broken by document name, then paragraph index.

Entitlement-aware: each doc lists the groups allowed to retrieve it in
policy/doc_access.json ("*" = every caller, including the API key path). Docs missing
from the manifest are retrievable by no one (fail closed). Filtering happens before
ranking, so results never hint at restricted docs.
"""

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

TOP_K = 3
MAX_CONTEXT_CHARS = 2000

STOPWORDS = frozenset(
    """a an and are as at be by can do does for from has have how i in is it its me my
    of on or our should the their there this to was we what when where which who why
    will with you your""".split()
)

_TOKEN_RE = re.compile(r"[a-z0-9]+")
EVERYONE = "*"
DEFAULT_ACCESS_PATH = Path(__file__).resolve().parent / "policy" / "doc_access.json"


class AccessError(ValueError):
    pass


def build_doc_access(data, known_groups: Iterable[str]) -> dict[str, frozenset[str]]:
    """Validate the manifest: {doc name: [group, ...]} with groups from the policy or "*"."""
    allowed = set(known_groups) | {EVERYONE}
    if not isinstance(data, dict):
        raise AccessError("doc_access must be a JSON object")
    out = {}
    for doc, groups in data.items():
        if not doc.endswith(".md") or "/" in doc:
            raise AccessError(f"doc_access: bad document name {doc!r}")
        if not isinstance(groups, list) or not groups:
            raise AccessError(f"doc_access.{doc}: must be a non-empty list")
        if unknown := sorted(set(map(str, groups)) - allowed):
            raise AccessError(f"doc_access.{doc}: unknown groups {unknown}")
        out[doc] = frozenset(groups)
    return out


def load_doc_access(known_groups: Iterable[str], path=DEFAULT_ACCESS_PATH):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        raise AccessError(f"cannot read doc_access: {exc}") from exc
    return build_doc_access(data, known_groups)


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
    groups: frozenset[str]


class Retriever:
    def __init__(self, docs: dict[str, str], access: dict[str, frozenset[str]]):
        # Docs absent from the manifest are dropped here: nobody can retrieve them.
        self.unlisted = tuple(sorted(set(docs) - set(access)))
        self.paragraphs = tuple(
            Paragraph(name, i, text, terms(text), access[name])
            for name in sorted(set(docs) & set(access))
            for i, text in enumerate(split_paragraphs(docs[name]))
        )

    def search(self, query: str, groups: Iterable[str] = ()) -> list[tuple[str, str]]:
        return self.retrieve(query, groups)[0]

    def retrieve(self, query: str, groups: Iterable[str] = ()) -> tuple[list[tuple[str, str]], int]:
        """Up to TOP_K (doc, paragraph) pairs the caller may see, capped at
        MAX_CONTEXT_CHARS, plus the number of matching paragraphs withheld by entitlement."""
        q = terms(query)
        if not q:
            return [], 0
        caller = set(groups) | {EVERYONE}
        scored = [(len(q & p.terms), p) for p in self.paragraphs]
        matching = [sp for sp in scored if sp[0] > 0]
        visible = [sp for sp in matching if sp[1].groups & caller]
        denied_hits = len(matching) - len(visible)
        ranked = sorted(visible, key=lambda sp: (-sp[0], sp[1].doc, sp[1].index))
        results: list[tuple[str, str]] = []
        used = 0
        for _, p in ranked[:TOP_K]:
            room = MAX_CONTEXT_CHARS - used
            if room <= 0:
                break
            text = p.text[:room]
            results.append((p.doc, text))
            used += len(text)
        return results, denied_hits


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
