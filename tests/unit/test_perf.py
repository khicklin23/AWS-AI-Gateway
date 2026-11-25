"""Engine speed (PROJECT_SPEC.md P3.9). Target: < 10 ms average for 4000 chars.

Thresholds are generous so a slow CI runner doesn't flake; the target is printed.
"""

import time

import pytest

from gateway.dlp.engine import inspect
from gateway.dlp.policy import load_policy

POLICY = load_policy()
RUNS = 50


def _avg_ms(text, direction="inbound"):
    inspect(text, direction, POLICY)  # warm up
    start = time.perf_counter()
    for _ in range(RUNS):
        inspect(text, direction, POLICY)
    return (time.perf_counter() - start) * 1000 / RUNS


def _realistic_4000():
    para = (
        "Hi team, quick question about the expense policy for client dinners in Q3. "
        "My manager said to check the onboarding doc, ticket 48213, room 4B. "
    )
    suffix = " SSN 123-45-6789 ok"
    return (para * 40)[: 4000 - len(suffix)] + suffix


@pytest.mark.perf
def test_realistic_4000_chars_fast():
    text = _realistic_4000()
    assert len(text) == 4000
    avg = _avg_ms(text)
    print(f"\nrealistic 4000 chars: {avg:.2f} ms avg (target < 10 ms)")
    assert avg < 50


@pytest.mark.perf
@pytest.mark.parametrize(
    "text",
    [
        ("1 " * 2000)[:4000],  # digits with separators: worst case for CARD retries
        "1" * 4000,
        ("secret " + "A" * 39 + " ") * 85,  # near-miss AWS secrets
        ("ignore " * 600)[:4000],
    ],
    ids=["spaced-digits", "digit-run", "secret-near-miss", "ignore-spam"],
)
def test_adversarial_4000_chars_bounded(text):
    avg = _avg_ms(text[:4000], "outbound" if text.startswith("1") else "inbound")
    print(f"\nadversarial: {avg:.2f} ms avg")
    assert avg < 250
