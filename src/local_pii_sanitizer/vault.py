"""Thread-safe in-memory token vault."""

from __future__ import annotations

import re
import threading
from collections import defaultdict

TOKEN_PREFIXES = {
    "name": "PERSON",
    "street_address": "ADDRESS",
    "phone": "PHONE",
    "email": "EMAIL",
    "ssn": "SSN",
    "tax_id": "TAX_ID",
    "credit_card": "CARD",
    "driver_license": "LICENSE",
    "us_driver_license": "LICENSE",
    "passport": "PASSPORT",
    "bank_account": "ACCOUNT",
    "medical_record": "MEDICAL_RECORD",
    "date_of_birth": "DOB",
    "ip_address": "IP_ADDRESS",
    "username": "USERNAME",
    "iban": "IBAN",
}


class TokenVault:
    """Stable token allocation for one conversation or processing session.

    The vault is intentionally memory-only. Destroy the instance to destroy the mapping.
    """

    def __init__(self) -> None:
        self._token_to_raw: dict[str, str] = {}
        self._key_to_token: dict[tuple[str, str], str] = {}
        self._counts: defaultdict[str, int] = defaultdict(int)
        self._lock = threading.RLock()

    def assign(self, raw: str, category: str) -> str:
        key = (category, raw.casefold())
        with self._lock:
            if key in self._key_to_token:
                return self._key_to_token[key]
            prefix = TOKEN_PREFIXES.get(category, "PII")
            self._counts[prefix] += 1
            token = f"@@{prefix}_{self._counts[prefix]:03d}@@"
            self._key_to_token[key] = token
            self._token_to_raw[token] = raw
            return token

    def rehydrate(self, text: str) -> str:
        with self._lock:
            mappings = sorted(self._token_to_raw.items(), key=lambda item: -len(item[0]))
        for token, raw in mappings:
            text = text.replace(token, raw)
        return text

    def protect_known_values(self, text: str) -> str:
        """Tokenize already-known raw values even if a detector misses them later."""
        with self._lock:
            mappings = sorted(self._token_to_raw.items(), key=lambda item: -len(item[1]))
        for token, raw in mappings:
            if len(raw.strip()) < 2:
                continue
            text = re.sub(
                rf"(?<!\w){re.escape(raw)}(?!\w)",
                token,
                text,
                flags=re.IGNORECASE,
            )
        return text

    def clear(self) -> None:
        with self._lock:
            self._token_to_raw.clear()
            self._key_to_token.clear()
            self._counts.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._token_to_raw)
