from local_pii_sanitizer import Sanitizer

sanitizer = Sanitizer()

outbound = sanitizer.sanitize(
    "Jane Smith at 123 Main Street can be reached at jane@example.com."
)
print(outbound.sanitized)

# Send only outbound.sanitized to an AI or another external service.
mock_ai_response = "I can draft a response for @@PERSON_001@@."
print(sanitizer.rehydrate(mock_ai_response))
