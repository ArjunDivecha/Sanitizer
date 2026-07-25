from __future__ import annotations

from local_pii_sanitizer import Detection, Sanitizer


class NameDetector:
    def detect(self, text: str) -> list[Detection]:
        raw = "Jane Smith"
        start = text.index(raw)
        return [
            Detection(
                start=start,
                end=start + len(raw),
                category="name",
                text=raw,
                score=0.98,
                source="test-ml",
            )
        ]


def test_hybrid_sanitize_and_rehydrate_round_trip() -> None:
    sanitizer = Sanitizer(detector=NameDetector())
    raw = "Jane Smith can be reached at jane@example.com or 415-555-0123."

    result = sanitizer.sanitize(raw)

    assert result.sanitized == (
        "@@PERSON_001@@ can be reached at @@EMAIL_001@@ or @@PHONE_001@@."
    )
    assert sanitizer.rehydrate(result.sanitized) == raw
    assert {entity.category for entity in result.entities} == {"name", "email", "phone"}
    assert all("Jane" not in str(entity.to_dict()) for entity in result.entities)


def test_tokens_are_stable_across_turns() -> None:
    sanitizer = Sanitizer(detector=NameDetector())

    first = sanitizer.sanitize("Jane Smith emailed jane@example.com.")
    second = sanitizer.sanitize("Jane Smith called after emailing jane@example.com.")

    assert "@@PERSON_001@@" in first.sanitized
    assert "@@PERSON_001@@" in second.sanitized
    assert "@@EMAIL_001@@" in first.sanitized
    assert "@@EMAIL_001@@" in second.sanitized


def test_known_value_second_pass_protects_case_variant() -> None:
    sanitizer = Sanitizer(detector=NameDetector())
    sanitizer.sanitize("Jane Smith wrote first.")
    sanitizer.ml_detector = None

    result = sanitizer.sanitize("JANE SMITH wrote again.")

    assert result.sanitized == "@@PERSON_001@@ wrote again."


def test_allowlist_suppresses_exact_value() -> None:
    sanitizer = Sanitizer(detector=NameDetector(), allowlist=["Jane Smith"])

    result = sanitizer.sanitize("Jane Smith emailed jane@example.com.")

    assert result.sanitized == "Jane Smith emailed @@EMAIL_001@@."


def test_regex_only_structured_identifiers() -> None:
    sanitizer = Sanitizer(regex_only=True)
    raw = "SSN 123-45-6789, email person@example.org, card 4111 1111 1111 1111."

    result = sanitizer.sanitize(raw)

    assert "@@SSN_001@@" in result.sanitized
    assert "@@EMAIL_001@@" in result.sanitized
    assert "@@CARD_001@@" in result.sanitized
    assert sanitizer.rehydrate(result.sanitized) == raw


def test_invalid_card_and_ip_are_not_redacted() -> None:
    sanitizer = Sanitizer(regex_only=True)
    raw = "Reference 4111 1111 1111 1112 and invalid IP 999.1.1.1."

    result = sanitizer.sanitize(raw)

    assert result.sanitized == raw
    assert result.redactions_count == 0


def test_clear_destroys_rehydration_mapping() -> None:
    sanitizer = Sanitizer(regex_only=True)
    result = sanitizer.sanitize("Email person@example.org.")

    sanitizer.clear()

    assert sanitizer.rehydrate(result.sanitized) == result.sanitized
