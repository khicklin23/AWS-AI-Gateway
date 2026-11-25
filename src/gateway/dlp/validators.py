"""Checksum and range validators for candidate matches (PROJECT_SPEC.md section 5.5).

Each validator takes the matched text and returns True if it is a real hit.
Pure functions: no I/O, no state.
"""

from collections.abc import Callable


def _digits(text: str) -> str:
    return "".join(ch for ch in text if ch.isascii() and ch.isdigit())


def ssn(text: str) -> bool:
    """US SSN: reject area 000, 666 or 900-999, group 00 and serial 0000."""
    d = _digits(text)
    if len(d) != 9:
        return False
    area, group, serial = d[:3], d[3:5], d[5:]
    if area == "000" or area == "666" or area[0] == "9":
        return False
    return group != "00" and serial != "0000"


def luhn(text: str) -> bool:
    """Standard Luhn checksum over digits only, length 13-19."""
    d = _digits(text)
    if not 13 <= len(d) <= 19:
        return False
    total = 0
    for i, ch in enumerate(reversed(d)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def nanp(text: str) -> bool:
    """US (NANP) number: 10 digits, or 11 with a leading 1. Area and exchange can't start 0/1."""
    d = _digits(text)
    if len(d) == 11 and d[0] == "1":
        d = d[1:]
    if len(d) != 10:
        return False
    return d[0] not in "01" and d[3] not in "01"


VALIDATORS: dict[str, Callable[[str], bool]] = {"ssn": ssn, "luhn": luhn, "nanp": nanp}
