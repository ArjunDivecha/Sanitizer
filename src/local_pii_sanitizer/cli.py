"""Command-line interface."""

from __future__ import annotations

import argparse
import json
import sys

from .sanitizer import Sanitizer


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="local-pii-sanitizer",
        description="Detect and reversibly tokenize PII without sending text off-device.",
    )
    subcommands = parser.add_subparsers(dest="command", required=True)

    sanitize = subcommands.add_parser("sanitize", help="Sanitize text from an argument or stdin")
    sanitize.add_argument("text", nargs="?", help="Text to sanitize; omit to read stdin")
    sanitize.add_argument(
        "--regex-only",
        action="store_true",
        help="Skip GLiNER. Faster, but does not detect unstructured names.",
    )
    sanitize.add_argument("--json", action="store_true", help="Emit structured JSON")

    serve = subcommands.add_parser("serve", help="Run the loopback HTTP service")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=47841)
    serve.add_argument("--regex-only", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "sanitize":
        text = args.text if args.text is not None else sys.stdin.read()
        sanitizer = Sanitizer(regex_only=args.regex_only)
        result = sanitizer.sanitize(text)
        print(json.dumps(result.to_dict(), indent=2) if args.json else result.sanitized)
        return 0

    if args.command == "serve":
        if args.host not in {"127.0.0.1", "localhost", "::1"}:
            print(
                "Refusing to bind to a non-loopback host. "
                "Add authentication and TLS before exposing this service.",
                file=sys.stderr,
            )
            return 2
        try:
            import uvicorn
        except ImportError:
            print(
                'Server dependencies missing. Run: pip install "local-pii-sanitizer[server]"',
                file=sys.stderr,
            )
            return 2
        app = __import__(
            "local_pii_sanitizer.server", fromlist=["create_app"]
        ).create_app(regex_only=args.regex_only)
        uvicorn.run(app, host=args.host, port=args.port)
        return 0

    return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
