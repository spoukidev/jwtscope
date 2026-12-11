"""Command-line interface for jwtscope."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from . import __version__
from .audit import Severity, audit_jwt
from .core import JwtError, decode_jwt, format_timestamp, sign_hmac_jwt, verify_hmac_jwt


def _read_token(raw_arg: str) -> str:
    if raw_arg == "-":
        return sys.stdin.read().strip()
    return raw_arg


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="jwtscope",
        description="Offline JWT inspector, security auditor, HMAC verifier, and token signer.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    decode_cmd = subparsers.add_parser("decode", help="Decode header, payload, and timestamps offline.")
    decode_cmd.add_argument("token", help="JWT string (or '-' to read from stdin).")
    decode_cmd.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")

    audit_cmd = subparsers.add_parser("audit", help="Run offline security checks (JW001-JW008).")
    audit_cmd.add_argument("token", help="JWT string (or '-' to read from stdin).")
    audit_cmd.add_argument("--format", choices=("text", "json"), default="text", help="Output format.")
    audit_cmd.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "critical"),
        default="high",
        help="Minimum severity that causes exit code 1 (default: high).",
    )

    verify_cmd = subparsers.add_parser("verify", help="Verify an HMAC JWT (HS256/HS384/HS512) offline.")
    verify_cmd.add_argument("token", help="JWT string (or '-' to read from stdin).")
    verify_cmd.add_argument("--secret", required=True, help="Shared HMAC secret.")

    sign_cmd = subparsers.add_parser("sign", help="Create an HMAC-signed JWT for local development/testing.")
    sign_cmd.add_argument("--payload", required=True, help="JSON object string for claims.")
    sign_cmd.add_argument("--secret", required=True, help="Shared HMAC secret.")
    sign_cmd.add_argument("--alg", default="HS256", choices=("HS256", "HS384", "HS512"), help="HMAC algorithm.")
    sign_cmd.add_argument("--ttl", type=int, default=3600, help="Expiration lifetime in seconds (default: 3600).")

    return parser


def _render_decode_text(decoded_dict: dict[str, Any]) -> str:
    lines = [
        "=== Header ===",
        json.dumps(decoded_dict["header"], indent=2),
        "",
        "=== Payload ===",
        json.dumps(decoded_dict["payload"], indent=2),
    ]
    if decoded_dict["timestamps"]:
        lines.append("")
        lines.append("=== Timestamps ===")
        for key, value in decoded_dict["timestamps"].items():
            lines.append(f"  {key}: {value}")
    lines.append("")
    sig_len = decoded_dict["signature_length"]
    lines.append(f"Signature: {'present' if sig_len > 0 else 'MISSING'} ({sig_len} base64url chars)")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "decode":
            decoded = decode_jwt(_read_token(args.token))
            timestamps = {
                claim: formatted
                for claim in ("iat", "nbf", "exp")
                if claim in decoded.payload
                and (formatted := format_timestamp(decoded.payload[claim])) is not None
            }
            output = {
                "header": decoded.header,
                "payload": decoded.payload,
                "timestamps": timestamps,
                "signature_length": len(decoded.signature_b64),
            }
            if args.as_json:
                print(json.dumps(output, indent=2))
            else:
                print(_render_decode_text(output))
            return 0

        if args.command == "audit":
            decoded = decode_jwt(_read_token(args.token))
            findings = audit_jwt(decoded)
            threshold = Severity(args.fail_on)

            if args.format == "json":
                print(
                    json.dumps(
                        {
                            "tool": "jwtscope",
                            "version": __version__,
                            "algorithm": decoded.algorithm,
                            "findings": [f.to_dict() for f in findings],
                        },
                        indent=2,
                    )
                )
            else:
                print(f"jwtscope v{__version__} — alg={decoded.algorithm or 'missing'}")
                if not findings:
                    print("PASS: No JWT security issues detected.")
                else:
                    for item in findings:
                        print(f"[{item.severity.value.upper()}] {item.rule_id} — {item.message}")
                        print(f"  Fix: {item.remediation}")

            failed = any(f.severity.rank >= threshold.rank for f in findings)
            return 1 if failed else 0

        if args.command == "verify":
            decoded = decode_jwt(_read_token(args.token))
            valid, message = verify_hmac_jwt(decoded, args.secret)
            print(f"{'OK' if valid else 'FAIL'}: {message}")
            if valid and len(args.secret.encode("utf-8")) < 32:
                print("WARNING: HMAC secret is shorter than 32 bytes; use a stronger key in production.")
            return 0 if valid else 1

        if args.command == "sign":
            try:
                payload = json.loads(args.payload)
            except json.JSONDecodeError as exc:
                print(f"Error: invalid JSON payload: {exc}", file=sys.stderr)
                return 2
            if not isinstance(payload, dict):
                print("Error: --payload must be a JSON object.", file=sys.stderr)
                return 2
            token = sign_hmac_jwt(payload, args.secret, algorithm=args.alg, ttl_seconds=args.ttl)
            print(token)
            return 0

    except JwtError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    return 0
