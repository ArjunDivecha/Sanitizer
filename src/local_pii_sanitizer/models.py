"""Public data types. Raw values are deliberately absent from result metadata."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Detection:
    """A detector-produced span. ``text`` remains local and is never serialized by default."""

    start: int
    end: int
    category: str
    text: str
    score: float = 1.0
    source: str = "unknown"


@dataclass(frozen=True, slots=True)
class SanitizedEntity:
    """Safe metadata for one substituted entity."""

    token: str
    category: str
    start: int
    end: int
    score: float
    source: str

    def to_dict(self) -> dict[str, object]:
        return {
            "token": self.token,
            "category": self.category,
            "start": self.start,
            "end": self.end,
            "score": self.score,
            "source": self.source,
        }


@dataclass(frozen=True, slots=True)
class SanitizeResult:
    """Sanitized text and non-sensitive detection metadata."""

    sanitized: str
    entities: tuple[SanitizedEntity, ...]

    @property
    def redactions_count(self) -> int:
        return len(self.entities)

    def to_dict(self) -> dict[str, object]:
        return {
            "sanitized": self.sanitized,
            "redactions_count": self.redactions_count,
            "entities": [entity.to_dict() for entity in self.entities],
        }
