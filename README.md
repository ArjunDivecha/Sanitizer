# Local PII Sanitizer

A standalone, local-first PII sanitizer extracted from a privacy layer originally
built for an AI application. It combines:

- GLiNER Multi-PII v1 for names and contextual identifiers
- deterministic patterns for structured identifiers
- deterministic overlap resolution
- stable, reversible tokens such as `@@PERSON_001@@`
- an in-memory token vault
- an optional loopback HTTP API for non-Python applications

Input text is processed on the same machine. This package does not call a hosted
inference API.

> **Alpha:** sanitization reduces disclosure risk; it cannot guarantee that every
> sensitive value will be detected. Validate it on representative data before using
> it for regulated or high-risk workloads.

## Install

Requires Python 3.10–3.13.

```bash
git clone https://github.com/ArjunDivecha/local-pii-sanitizer.git
cd local-pii-sanitizer
python -m venv .venv
source .venv/bin/activate
pip install -e ".[all]"
```

The GLiNER model downloads from Hugging Face on first use. It is cached locally
afterward. No application text is sent to Hugging Face; only public model files are
downloaded.

For a lightweight installation that detects only structured identifiers:

```bash
pip install -e .
```

## Python

```python
from local_pii_sanitizer import Sanitizer

sanitizer = Sanitizer()

result = sanitizer.sanitize(
    "Jane Smith lives at 123 Main Street and uses jane@example.com."
)
print(result.sanitized)
# @@PERSON_001@@ lives at @@ADDRESS_001@@ and uses @@EMAIL_001@@.

# Send only result.sanitized outside the device.
answer = "Draft prepared for @@PERSON_001@@."
print(sanitizer.rehydrate(answer))
# Draft prepared for Jane Smith.

# Destroy the local mapping when the session ends.
sanitizer.clear()
```

Tokens remain stable within one sanitizer:

```python
sanitizer.sanitize("Jane Smith emailed first.")
sanitizer.sanitize("Jane Smith emailed again.")
# Both turns use @@PERSON_001@@.
```

Create a separate `Sanitizer` per user, conversation, job, or privacy boundary.
Do not share one instance between unrelated users.

## Command line

Hybrid GLiNER plus patterns:

```bash
local-pii-sanitizer sanitize \
  "Email Jane Smith at jane@example.com" \
  --json
```

Fast structured-identifier-only mode:

```bash
printf 'SSN 123-45-6789' | local-pii-sanitizer sanitize --regex-only
```

The one-shot CLI prints sanitized output but intentionally does not persist or
print the rehydration mapping. Use the Python API or local service when you need
multi-turn rehydration.

## Local HTTP service

This lets JavaScript, Swift, Java, Rust, or another application use the sanitizer:

```bash
local-pii-sanitizer serve
```

It binds only to `127.0.0.1:47841`.
All sessions share one locked GLiNER model instance while retaining separate
in-memory token vaults.

Create an isolated session:

```bash
curl -s -X POST http://127.0.0.1:47841/v1/sessions
```

Sanitize:

```bash
curl -s -X POST \
  http://127.0.0.1:47841/v1/sessions/SESSION_ID/sanitize \
  -H 'content-type: application/json' \
  -d '{"text":"Email Jane Smith at jane@example.com"}'
```

Rehydrate an external system's tokenized response:

```bash
curl -s -X POST \
  http://127.0.0.1:47841/v1/sessions/SESSION_ID/rehydrate \
  -H 'content-type: application/json' \
  -d '{"text":"Reply prepared for @@PERSON_001@@."}'
```

Destroy the session and mapping:

```bash
curl -s -X DELETE \
  http://127.0.0.1:47841/v1/sessions/SESSION_ID
```

Do not expose this unauthenticated service beyond loopback.

## Configuration

```python
from local_pii_sanitizer import GlinerDetector, Sanitizer

detector = GlinerDetector(
    model_name="urchade/gliner_multi_pii-v1",
    threshold=0.75,
)
sanitizer = Sanitizer(
    detector=detector,
    allowlist={"OpenAI", "San Francisco"},
)
```

An allowlisted value is sent unchanged only when a detected span exactly matches
that value. Keep allowlists small and deliberate.

## Tests

```bash
pip install -e ".[server,dev]"
ruff check .
pytest
```

Unit and API tests do not download the GLiNER model. Run a real-model smoke test
manually before deploying into a new environment:

```bash
python - <<'PY'
from local_pii_sanitizer import Sanitizer

s = Sanitizer()
r = s.sanitize("Jane Smith can be reached at jane@example.com.")
assert "Jane Smith" not in r.sanitized
assert "jane@example.com" not in r.sanitized
assert s.rehydrate(r.sanitized).startswith("Jane Smith")
print(r.sanitized)
PY
```

## Privacy notes

- The safe outbound value is `result.sanitized`.
- `result.entities` contains categories, positions, scores, and tokens—but no raw PII.
- Raw mappings exist only inside the in-memory `TokenVault`.
- `clear()` destroys the mapping.
- Logs should contain sanitized text only.
- If the detector is unavailable, hybrid mode raises an error rather than silently
  falling back to weaker detection. Regex-only behavior must be explicitly selected.

## Licences

This repository is MIT licensed. GLiNER and the GLiNER Multi-PII v1 model are
Apache 2.0 licensed. Model weights are not redistributed here; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
