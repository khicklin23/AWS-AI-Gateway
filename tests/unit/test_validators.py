import pytest

from gateway.dlp.validators import VALIDATORS, luhn, nanp, ssn


class TestSSN:
    @pytest.mark.parametrize("value", ["123-45-6789", "219-09-9999", "123456789", "123 45 6789"])
    def test_valid(self, value):
        assert ssn(value)

    @pytest.mark.parametrize(
        "value",
        [
            "000-12-3456",  # area 000
            "666-12-3456",  # area 666
            "900-12-3456",  # area 900-999
            "999-12-3456",
            "123-00-4567",  # group 00
            "123-45-0000",  # serial 0000
        ],
    )
    def test_invalid(self, value):
        assert not ssn(value)

    @pytest.mark.parametrize("value", ["12-345-678", "1234567890", "", "abc-de-fghi"])
    def test_wrong_length_or_not_digits(self, value):
        assert not ssn(value)


class TestLuhn:
    @pytest.mark.parametrize(
        "value",
        ["4111 1111 1111 1111", "5555-5555-5555-4444", "378282246310005", "4111111111111111"],
    )
    def test_valid(self, value):
        assert luhn(value)

    def test_fails_checksum(self):
        assert not luhn("4111 1111 1111 1112")

    @pytest.mark.parametrize(
        "value",
        [
            "0",  # passes the checksum but far too short
            "4242 4242 42",  # too short (10 digits)
            "4" * 20,  # too long
            "",
        ],
    )
    def test_length_bounds(self, value):
        assert not luhn(value)


class TestNANP:
    @pytest.mark.parametrize(
        "value",
        ["(314) 555-0142", "314-555-0142", "314.555.0142", "+1 314 555 0142", "13145550142"],
    )
    def test_valid(self, value):
        assert nanp(value)

    @pytest.mark.parametrize(
        "value",
        [
            "(014) 555-0142",  # area starts with 0
            "(114) 555-0142",  # area starts with 1
            "(314) 055-0142",  # exchange starts with 0
            "(314) 155-0142",  # exchange starts with 1
            "555-0142",  # too short
            "23145550142",  # 11 digits without leading country code 1
        ],
    )
    def test_invalid(self, value):
        assert not nanp(value)


def test_registry_names():
    assert set(VALIDATORS) == {"ssn", "luhn", "nanp"}
