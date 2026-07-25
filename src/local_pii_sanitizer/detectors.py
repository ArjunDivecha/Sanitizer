"""Detector implementations. GLiNER is lazy-loaded and never receives text over a network."""

from __future__ import annotations

import threading
from collections.abc import Iterable
from typing import Protocol, runtime_checkable

from .models import Detection
from .patterns import find_pattern_detections


@runtime_checkable
class Detector(Protocol):
    def detect(self, text: str) -> list[Detection]:
        """Return zero or more local text spans."""


class RegexDetector:
    """Fast deterministic detector. It intentionally does not guess personal names."""

    def detect(self, text: str) -> list[Detection]:
        return find_pattern_detections(text)


DEFAULT_LABELS: tuple[str, ...] = (
    "person",
    "full address",
    "phone number",
    "email address",
    "social security number",
    "credit card number",
    "driver license",
    "passport number",
    "bank account number",
    "medical record number",
    "tax identification number",
    "date of birth",
    "ip address",
    "username",
)

LABEL_TO_CATEGORY = {
    "person": "name",
    "full address": "street_address",
    "phone number": "phone",
    "email address": "email",
    "social security number": "ssn",
    "credit card number": "credit_card",
    "driver license": "driver_license",
    "passport number": "passport",
    "bank account number": "bank_account",
    "medical record number": "medical_record",
    "tax identification number": "tax_id",
    "date of birth": "date_of_birth",
    "ip address": "ip_address",
    "username": "username",
}


class GlinerDetector:
    """Local GLiNER Multi-PII detector with lazy model loading."""

    def __init__(
        self,
        model_name: str = "urchade/gliner_multi_pii-v1",
        *,
        threshold: float = 0.7,
        labels: Iterable[str] = DEFAULT_LABELS,
    ) -> None:
        self.model_name = model_name
        self.threshold = threshold
        self.labels = tuple(labels)
        self._model: object | None = None
        self._lock = threading.RLock()

    def _load(self) -> object:
        with self._lock:
            if self._model is None:
                try:
                    from gliner import GLiNER
                except ImportError as exc:
                    raise RuntimeError(
                        'GLiNER is not installed. Run: pip install "local-pii-sanitizer[ml]"'
                    ) from exc
                self._model = GLiNER.from_pretrained(self.model_name)
            return self._model

    def warmup(self) -> None:
        self._load()

    def detect(self, text: str) -> list[Detection]:
        with self._lock:
            model = self._load()
            raw_entities = model.predict_entities(  # type: ignore[attr-defined]
                text,
                list(self.labels),
                threshold=self.threshold,
            )
        detections: list[Detection] = []
        for entity in raw_entities:
            label = str(entity.get("label", "")).lower()
            category = LABEL_TO_CATEGORY.get(label)
            if category is None:
                continue
            start = int(entity["start"])
            end = int(entity["end"])
            if start < 0 or end <= start or end > len(text):
                continue
            detections.append(
                Detection(
                    start=start,
                    end=end,
                    category=category,
                    text=text[start:end],
                    score=float(entity.get("score", 1.0)),
                    source="gliner",
                )
            )
        return detections
