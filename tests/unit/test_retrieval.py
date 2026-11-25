import io

from gateway.retrieval import (
    MAX_CONTEXT_CHARS,
    Retriever,
    load_docs_from_s3,
    sources,
    split_paragraphs,
    terms,
)
from tests.unit.test_handler import open_access

DOCS = {
    "pto-policy.md": "# PTO Policy\n\nNew employees get 15 days of paid time off per year.\n\n"
    "PTO requests go through the HR portal at least two weeks ahead.",
    "expense-policy.md": "# Expenses\n\nSubmit expense reports within 30 days. "
    "Meals with clients are reimbursed up to $75 per person.",
    "office-info.md": "# Office\n\nOffice hours are 8am to 6pm, Monday to Friday. "
    "The office is closed on public holidays.",
}


def test_terms_drop_stopwords_and_fold_plurals():
    assert terms("How many days do I get?") == {"many", "day", "get"}


def test_split_glues_heading_to_paragraph():
    assert split_paragraphs("# Title\n\nBody one.\n\nBody two.") == [
        "# Title\nBody one.",
        "Body two.",
    ]


def test_pto_query_ranks_pto_first():
    hits = Retriever(DOCS, open_access(DOCS)).search("How many PTO days do new employees get?")
    assert hits[0][0] == "pto-policy.md"


def test_expense_query_ranks_expense_first():
    hits = Retriever(DOCS, open_access(DOCS)).search("When are expense reports due?")
    assert hits[0][0] == "expense-policy.md"


def test_office_hours_query_ranks_office_first():
    hits = Retriever(DOCS, open_access(DOCS)).search("What are the office hours?")
    assert hits[0][0] == "office-info.md"


def test_top_k_and_char_cap():
    big = {f"doc{i}.md": "alpha " * 600 for i in range(5)}
    hits = Retriever(big, open_access(big)).search("alpha")
    assert len(hits) <= 3
    assert sum(len(t) for _, t in hits) <= MAX_CONTEXT_CHARS


def test_tie_break_by_doc_name_then_index():
    docs = {"b.md": "widget\n\nwidget", "a.md": "widget"}
    hits = Retriever(docs, open_access(docs)).search("widget")
    assert [(d, t) for d, t in hits] == [("a.md", "widget"), ("b.md", "widget"), ("b.md", "widget")]
    # Same order regardless of dict insertion order.
    flipped = dict(reversed(list(docs.items())))
    assert Retriever(flipped, open_access(flipped)).search("widget") == hits


def test_no_match_returns_empty():
    assert Retriever(DOCS, open_access(DOCS)).search("quantum chromodynamics") == []
    assert Retriever(DOCS, open_access(DOCS)).search("the and of") == []


def test_sources_unique_in_rank_order():
    assert sources([("b.md", "x"), ("a.md", "y"), ("b.md", "z")]) == ["b.md", "a.md"]


class FakeS3:
    def __init__(self, objects):
        self.objects = objects

    def get_paginator(self, name):
        assert name == "list_objects_v2"
        objects = self.objects

        class P:
            def paginate(self, Bucket, Prefix):  # noqa: N803 - boto3 casing
                yield {"Contents": [{"Key": k} for k in sorted(objects) if k.startswith(Prefix)]}

        return P()

    def get_object(self, Bucket, Key):  # noqa: N803
        return {"Body": io.BytesIO(self.objects[Key].encode())}


def test_load_docs_from_s3_reads_only_markdown_under_prefix():
    s3 = FakeS3({"docs/a.md": "A", "docs/b.txt": "B", "other/c.md": "C"})
    assert load_docs_from_s3(s3, "bucket", "docs/") == {"a.md": "A"}
