from __future__ import annotations

from fastapi.testclient import TestClient

from local_pii_sanitizer.server import create_app


def test_loopback_api_lifecycle() -> None:
    client = TestClient(create_app(regex_only=True))

    created = client.post("/v1/sessions")
    assert created.status_code == 201
    session_id = created.json()["session_id"]

    sanitized = client.post(
        f"/v1/sessions/{session_id}/sanitize",
        json={"text": "Email jane@example.com."},
    )
    assert sanitized.status_code == 200
    payload = sanitized.json()
    assert payload["sanitized"] == "Email @@EMAIL_001@@."
    assert "jane@example.com" not in sanitized.text

    rehydrated = client.post(
        f"/v1/sessions/{session_id}/rehydrate",
        json={"text": "Send the answer to @@EMAIL_001@@."},
    )
    assert rehydrated.json()["text"] == "Send the answer to jane@example.com."

    deleted = client.delete(f"/v1/sessions/{session_id}")
    assert deleted.status_code == 204
    assert client.post(
        f"/v1/sessions/{session_id}/rehydrate",
        json={"text": "@@EMAIL_001@@"},
    ).status_code == 404
