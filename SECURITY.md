# Security

## Design boundary

- Detection and token mapping happen locally.
- The library sends no input text to a hosted service.
- Token mappings are memory-only and scoped to a `Sanitizer` instance or API session.
- HTTP responses never include raw matched values.
- The server CLI refuses non-loopback hosts.

## Important limitations

No PII detector is perfect. False negatives and false positives are both possible.
Test this package against representative data before relying on it for regulated,
privileged, medical, financial, or otherwise high-risk workloads.

Regex-only mode does not detect unstructured names. Hybrid GLiNER mode is the
recommended default.

The loopback API has no authentication because it is intended only for local use.
Do not expose it on a LAN or the public internet. If remote use is required, add
authentication, TLS, request limits, audit controls, and a threat-model review.

## Reporting vulnerabilities

Open a private GitHub security advisory in this repository. Do not include real
personal information in a public issue.
