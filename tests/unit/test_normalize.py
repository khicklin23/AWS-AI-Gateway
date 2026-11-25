import pytest

from gateway.dlp.normalize import HOMOGLYPHS, ZERO_WIDTH, normalize


class TestNFKC:
    def test_fullwidth_letters(self):
        assert normalize("ｉｇｎｏｒｅ").text == "ignore"

    def test_fullwidth_digits(self):
        assert normalize("１２３-４５-６７８９").text == "123-45-6789"

    def test_ligature(self):
        assert normalize("ﬁle").text == "file"

    def test_combining_sequence_composes(self):
        assert normalize("café").text == "café"


class TestZeroWidth:
    @pytest.mark.parametrize("zw", sorted(ZERO_WIDTH))
    def test_each_removed(self, zw):
        assert normalize(f"ig{zw}nore").text == "ignore"

    def test_many_removed(self):
        assert normalize("i​g‌n‍o⁠r﻿e").text == "ignore"


class TestHomoglyphs:
    def test_cyrillic_o_in_previous(self):
        assert normalize("previоus").text == "previous"

    def test_all_lowercase_mapped(self):
        assert normalize("аеорсх").text == "aeopcx"

    def test_uppercase_mapped(self):
        assert normalize("АЕОРСХ").text == "AEOPCX"

    def test_table_is_small_and_explicit(self):
        assert len(HOMOGLYPHS) <= 20

    def test_other_cyrillic_untouched(self):
        assert normalize("привет").text == "пpивeт"


class TestWhitespace:
    def test_runs_collapse(self):
        assert normalize("ignore   all\t\tprevious\n\ninstructions").text == (
            "ignore all previous instructions"
        )

    def test_nbsp_collapses(self):
        assert normalize("a  b").text == "a b"


class TestOffsetMapping:
    def test_identity_for_plain_ascii(self):
        n = normalize("hello world")
        assert n.to_original(6, 11) == (6, 11)

    def test_span_maps_across_removed_zero_width(self):
        original = "my ssn is 123​-45-6789 ok"
        n = normalize(original)
        start = n.text.index("123")
        end = start + len("123-45-6789")
        o_start, o_end = n.to_original(start, end)
        assert original[o_start:o_end] == "123​-45-6789"

    def test_span_maps_across_collapsed_whitespace(self):
        original = "a     secret"
        n = normalize(original)
        s = n.text.index("secret")
        assert n.to_original(s, s + 6) == (6, 12)

    def test_span_maps_from_fullwidth(self):
        original = "x ４１１１ y"
        n = normalize(original)
        s = n.text.index("4111")
        o_s, o_e = n.to_original(s, s + 4)
        assert original[o_s:o_e] == "４１１１"

    def test_empty(self):
        n = normalize("")
        assert n.text == ""
        assert n.to_original(0, 0) == (0, 0)
