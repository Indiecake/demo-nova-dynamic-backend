"""Redact credit cards, SSNs, and email addresses from inquiry text."""

import re

# A formatted run is digits joined by a single space or dash.
# It stops before a second separator, a letter, or any other character.
_FORMATTED_RUN = re.compile(
    r"(?<![0-9][ -])"
    r"(?<![A-Za-z0-9_])"
    r"[0-9](?:[ -]?[0-9])*"
    r"(?![ -][0-9])"
    r"(?![A-Za-z0-9_])"
)
_DIGIT_GROUP = re.compile(r"[0-9]+")
_SSN_DASHED = re.compile(
    r"(?<![A-Za-z0-9_])[0-9]{3}-[0-9]{2}-[0-9]{4}(?![A-Za-z0-9_])"
)
_SSN_BARE = re.compile(r"(?<![A-Za-z0-9_])[0-9]{9}(?![A-Za-z0-9_])")
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

_REDACTED_CARD = "<REDACTED: CREDIT_CARD>"
_REDACTED_SSN = "<REDACTED: SSN>"
_REDACTED_EMAIL = "<REDACTED: EMAIL>"

# Lower number wins when two matches cover the same characters.
_PRIORITY_CARD = 0
_PRIORITY_SSN = 1
_PRIORITY_EMAIL = 2


def sanitize(message: str) -> str:
    """Replace card, SSN, and email spans with redaction tokens.

    Spans are found on the original text. A Luhn-valid card keeps its span
    over an SSN, and an SSN keeps its span over an email.
    """
    chosen = _resolve_overlaps(_candidate_spans(message))
    return _apply(message, chosen)


def _candidate_spans(message: str) -> list[tuple[int, int, int, str]]:
    spans: list[tuple[int, int, int, str]] = []
    for start, end in _card_spans(message):
        spans.append((start, end, _PRIORITY_CARD, _REDACTED_CARD))
    for match in _SSN_DASHED.finditer(message):
        spans.append((match.start(), match.end(), _PRIORITY_SSN, _REDACTED_SSN))
    for match in _SSN_BARE.finditer(message):
        spans.append((match.start(), match.end(), _PRIORITY_SSN, _REDACTED_SSN))
    for match in _EMAIL.finditer(message):
        spans.append((match.start(), match.end(), _PRIORITY_EMAIL, _REDACTED_EMAIL))
    return spans


def _card_spans(message: str) -> list[tuple[int, int]]:
    """Luhn-valid 13–19 digit spans, including single spaces and dashes.

    Digit groups stay intact, so a longer consecutive run is never trimmed
    down to a card or an SSN. Inside one formatted run, the longest valid
    group sequence wins.
    """
    spans: list[tuple[int, int]] = []
    for run in _FORMATTED_RUN.finditer(message):
        groups = [
            (run.start() + group.start(), run.start() + group.end())
            for group in _DIGIT_GROUP.finditer(run.group())
        ]
        spans.extend(_luhn_group_spans(message, groups))
    return spans


def _luhn_group_spans(
    message: str, groups: list[tuple[int, int]]
) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    index = 0
    limit = len(groups)
    while index < limit:
        taken = False
        for end in range(limit, index, -1):
            digits = "".join(message[start:stop] for start, stop in groups[index:end])
            if not 13 <= len(digits) <= 19 or not _passes_luhn(digits):
                continue
            spans.append((groups[index][0], groups[end - 1][1]))
            index = end
            taken = True
            break
        if not taken:
            index += 1
    return spans


def _passes_luhn(digits: str) -> bool:
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = ord(char) - 48
        if index % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def _resolve_overlaps(
    spans: list[tuple[int, int, int, str]],
) -> list[tuple[int, int, str]]:
    spans.sort(key=lambda item: (item[2], item[0], item[0] - item[1]))
    chosen: list[tuple[int, int, str]] = []
    for start, end, _priority, replacement in spans:
        if any(start < taken_end and taken_start < end for taken_start, taken_end, _ in chosen):
            continue
        chosen.append((start, end, replacement))
    chosen.sort(key=lambda item: item[0])
    return chosen


def _apply(message: str, spans: list[tuple[int, int, str]]) -> str:
    pieces: list[str] = []
    cursor = 0
    for start, end, replacement in spans:
        pieces.append(message[cursor:start])
        pieces.append(replacement)
        cursor = end
    pieces.append(message[cursor:])
    return "".join(pieces)
