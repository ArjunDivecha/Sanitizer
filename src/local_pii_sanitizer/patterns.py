"""Conservative deterministic detectors for common structured identifiers."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from .models import Detection

Validator = Callable[[str], bool]


@dataclass(frozen=True, slots=True)
class Pattern:
    category: str
    regex: re.Pattern[str]
    validator: Validator | None = None


def _digits(value: str) -> str:
    return re.sub(r"\D", "", value)


def _luhn(value: str) -> bool:
    digits = _digits(value)
    if not 13 <= len(digits) <= 19:
        return False
    checksum = 0
    parity = len(digits) % 2
    for index, char in enumerate(digits):
        number = int(char)
        if index % 2 == parity:
            number *= 2
            if number > 9:
                number -= 9
        checksum += number
    return checksum % 10 == 0


PATTERNS: tuple[Pattern, ...] = (
    Pattern("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    Pattern("tax_id", re.compile(r"\b\d{2}-\d{7}\b")),
    Pattern("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    Pattern(
        "phone",
        re.compile(r"(?<!\d)(?:\+?1[\s.-]?)?\(?[2-9]\d{2}\)?[\s.-]?\d{3}[\s.-]?\d{4}(?!\d)"),
    ),
    Pattern(
        "phone",
        re.compile(r"(?<!\d)\+(?:[2-9]|[1-9]\d{1,2})(?:[\s.-]?\d){6,14}(?!\d)"),
    ),
    Pattern(
        "credit_card",
        re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"),
        _luhn,
    ),
    Pattern("ip_address", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    Pattern(
        "street_address",
        re.compile(
            r"\b\d{1,6}\s+(?:[A-Za-z0-9.'-]+\s+){0,5}"
            r"(?:Street|St|Avenue|Ave|Boulevard|Blvd|Road|Rd|Drive|Dr|Lane|Ln|"
            r"Court|Ct|Way|Place|Pl|Parkway|Pkwy|Terrace|Ter|Circle|Cir)\b"
            r"(?:[,\s]+(?:Apt|Apartment|Suite|Ste|Unit|#)\s*[A-Za-z0-9-]+)?",
            re.IGNORECASE,
        ),
    ),
    Pattern("us_driver_license", re.compile(r"\b[A-Z]\d{7}\b")),
    Pattern("iban", re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}\b")),
)


def find_pattern_detections(text: str) -> list[Detection]:
    detections: list[Detection] = []
    for pattern in PATTERNS:
        for match in pattern.regex.finditer(text):
            raw = match.group(0)
            if pattern.category == "ip_address":
                octets = raw.split(".")
                if any(int(octet) > 255 for octet in octets):
                    continue
            if pattern.validator and not pattern.validator(raw):
                continue
            detections.append(
                Detection(
                    start=match.start(),
                    end=match.end(),
                    category=pattern.category,
                    text=raw,
                    score=1.0,
                    source="regex",
                )
            )
    return detections
