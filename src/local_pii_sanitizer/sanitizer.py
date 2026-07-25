"""Hybrid detection and reversible substitution."""

from __future__ import annotations

from collections.abc import Iterable

from .detectors import Detector, GlinerDetector, RegexDetector
from .models import Detection, SanitizedEntity, SanitizeResult
from .vault import TokenVault


def _merge_detections(detections: Iterable[Detection]) -> list[Detection]:
    """Resolve overlaps deterministically.

    Structured regex spans win category disagreements; otherwise the higher score,
    then longer span, wins.
    """
    candidates = sorted(
        detections,
        key=lambda item: (item.start, -(item.end - item.start), -item.score),
    )
    merged: list[Detection] = []
    for candidate in candidates:
        if not merged or candidate.start >= merged[-1].end:
            merged.append(candidate)
            continue
        current = merged[-1]
        if current.source == "regex" and candidate.source != "regex":
            continue
        if candidate.source == "regex" and current.source != "regex":
            merged[-1] = candidate
            continue
        current_rank = (current.score, current.end - current.start)
        candidate_rank = (candidate.score, candidate.end - candidate.start)
        if candidate_rank > current_rank:
            merged[-1] = candidate
    return sorted(merged, key=lambda item: item.start)


class Sanitizer:
    """Local-first sanitizer.

    By default it combines GLiNER with deterministic patterns. Pass ``regex_only=True``
    for a lightweight mode that makes no attempt to identify unstructured names.
    """

    def __init__(
        self,
        *,
        detector: Detector | None = None,
        vault: TokenVault | None = None,
        regex_only: bool = False,
        allowlist: Iterable[str] = (),
    ) -> None:
        self.regex_detector = RegexDetector()
        self.ml_detector = None if regex_only else (detector or GlinerDetector())
        self.vault = vault or TokenVault()
        self.allowlist = {value.strip().casefold() for value in allowlist if value.strip()}

    def warmup(self) -> None:
        if self.ml_detector is not None and hasattr(self.ml_detector, "warmup"):
            self.ml_detector.warmup()  # type: ignore[union-attr]

    def detect(self, text: str) -> list[Detection]:
        if not isinstance(text, str):
            raise TypeError("text must be a string")
        detections = self.regex_detector.detect(text)
        if self.ml_detector is not None:
            detections.extend(self.ml_detector.detect(text))
        filtered = [
            item for item in detections if item.text.strip().casefold() not in self.allowlist
        ]
        return _merge_detections(filtered)

    def sanitize(self, text: str) -> SanitizeResult:
        detections = self.detect(text)
        parts: list[str] = []
        entities: list[SanitizedEntity] = []
        cursor = 0
        for detection in detections:
            parts.append(text[cursor : detection.start])
            token = self.vault.assign(detection.text, detection.category)
            parts.append(token)
            entities.append(
                SanitizedEntity(
                    token=token,
                    category=detection.category,
                    start=detection.start,
                    end=detection.end,
                    score=detection.score,
                    source=detection.source,
                )
            )
            cursor = detection.end
        parts.append(text[cursor:])
        sanitized = self.vault.protect_known_values("".join(parts))
        return SanitizeResult(sanitized=sanitized, entities=tuple(entities))

    def rehydrate(self, text: str) -> str:
        if not isinstance(text, str):
            raise TypeError("text must be a string")
        return self.vault.rehydrate(text)

    def clear(self) -> None:
        self.vault.clear()
