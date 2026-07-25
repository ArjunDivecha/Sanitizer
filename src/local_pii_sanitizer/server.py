"""Loopback HTTP service for applications written in any language."""

from __future__ import annotations

import secrets
import threading

from .detectors import GlinerDetector
from .sanitizer import Sanitizer

try:
    from fastapi import FastAPI, HTTPException, Response, status
    from pydantic import BaseModel, Field
except ImportError as exc:  # pragma: no cover - exercised by packaging smoke
    raise RuntimeError(
        'Server dependencies are not installed. Run: pip install "local-pii-sanitizer[server]"'
    ) from exc


class TextRequest(BaseModel):
    text: str = Field(max_length=1_000_000)


class SessionRegistry:
    def __init__(self, *, regex_only: bool = False) -> None:
        self._sessions: dict[str, Sanitizer] = {}
        self._lock = threading.RLock()
        self.regex_only = regex_only
        # One model per process, not one multi-hundred-MB model per session.
        # GlinerDetector serializes inference with its own re-entrant lock.
        self._shared_detector = None if regex_only else GlinerDetector()

    def create(self) -> str:
        session_id = secrets.token_urlsafe(24)
        with self._lock:
            self._sessions[session_id] = Sanitizer(
                detector=self._shared_detector,
                regex_only=self.regex_only,
            )
        return session_id

    def get(self, session_id: str) -> Sanitizer:
        with self._lock:
            sanitizer = self._sessions.get(session_id)
        if sanitizer is None:
            raise KeyError(session_id)
        return sanitizer

    def delete(self, session_id: str) -> bool:
        with self._lock:
            sanitizer = self._sessions.pop(session_id, None)
        if sanitizer is None:
            return False
        sanitizer.clear()
        return True


def create_app(*, regex_only: bool = False) -> FastAPI:
    app = FastAPI(
        title="Local PII Sanitizer",
        version="0.1.0",
        description="Loopback-only reversible PII tokenization.",
    )
    registry = SessionRegistry(regex_only=regex_only)

    def get_session(session_id: str) -> Sanitizer:
        try:
            return registry.get(session_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Unknown session") from exc

    @app.get("/health")
    def health() -> dict[str, object]:
        return {"ok": True, "mode": "regex-only" if regex_only else "hybrid"}

    @app.post("/v1/sessions", status_code=status.HTTP_201_CREATED)
    def create_session() -> dict[str, str]:
        return {"session_id": registry.create()}

    @app.post("/v1/sessions/{session_id}/sanitize")
    def sanitize(session_id: str, request: TextRequest) -> dict[str, object]:
        return get_session(session_id).sanitize(request.text).to_dict()

    @app.post("/v1/sessions/{session_id}/rehydrate")
    def rehydrate(session_id: str, request: TextRequest) -> dict[str, str]:
        return {"text": get_session(session_id).rehydrate(request.text)}

    @app.delete("/v1/sessions/{session_id}", status_code=status.HTTP_204_NO_CONTENT)
    def delete_session(session_id: str) -> Response:
        if not registry.delete(session_id):
            raise HTTPException(status_code=404, detail="Unknown session")
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    return app
