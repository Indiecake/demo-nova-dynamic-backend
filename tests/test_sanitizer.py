"""Redaction order: Luhn cards, then SSNs, then ASCII emails."""

import pytest

from app.sanitizer import sanitize

CARD = "<REDACTED: CREDIT_CARD>"
SSN = "<REDACTED: SSN>"
EMAIL = "<REDACTED: EMAIL>"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        pytest.param("ssn 123-45-6789 end", f"ssn {SSN} end", id="dashed-ssn"),
        pytest.param("id 123456789 end", f"id {SSN} end", id="bare-ssn"),
        pytest.param(
            "card 4111 1111 1111 1111 end",
            f"card {CARD} end",
            id="spaced-luhn-card",
        ),
        pytest.param(
            "card 4111-1111-1111-1111 end",
            f"card {CARD} end",
            id="dashed-luhn-card",
        ),
        pytest.param(
            "mail ada@example.com today",
            f"mail {EMAIL} today",
            id="ascii-email",
        ),
    ],
)
def test_sanitize_replaces_one_match(raw: str, expected: str) -> None:
    assert sanitize(raw) == expected


def test_non_luhn_digit_runs_stay_unchanged() -> None:
    # 13, 16, and 19 digits. A final 1 with leading zeros fails Luhn.
    # 4111111111111112 is the Visa test number with a bad check digit.
    samples = [
        "0" * 12 + "1",
        "4111111111111112",
        "0" * 18 + "1",
    ]
    for sample in samples:
        assert 13 <= len(sample) <= 19
        raw = f"charge {sample} today"
        assert sanitize(raw) == raw


def test_luhn_valid_card_is_not_also_redacted_as_ssn() -> None:
    assert sanitize("4111111111111111") == CARD
    # The leading "411-11-1111" matches the dashed SSN shape, and the whole
    # run is the Luhn-valid card 4111111111111111. The card wins the span.
    overlapped = "411-11-1111-1111-111"
    assert sanitize(overlapped) == CARD
    assert SSN not in sanitize(overlapped)


def test_several_matches_in_one_message() -> None:
    raw = (
        "Email ada@example.com about ssn 123-45-6789, "
        "id 123456789, and card 4111 1111 1111 1111."
    )
    assert sanitize(raw) == (
        f"Email {EMAIL} about ssn {SSN}, id {SSN}, and card {CARD}."
    )
