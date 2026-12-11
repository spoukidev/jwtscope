"""Core JWT decoding, HMAC signing, and constant-time verification."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

HMAC_ALGORITHMS: dict[str, Any] = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}


class JwtError(ValueError):
    """Raised when a JWT string is malformed or cannot be processed."""


@dataclass(frozen=True)
class DecodedJwt:
    header: dict[str, Any]
    payload: dict[str, Any]
    signature_b64: str
    signing_input: bytes
    raw_token: str

    @property
    def algorithm(self) -> str | None:
        alg = self.header.get("alg")
        return str(alg) if alg is not None else None


def b64url_decode(segment: str) -> bytes:
    """Decode an unpadded base64url segment."""
    if not segment:
        return b""
    padding = "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(segment + padding)
    except Exception as exc:
        raise JwtError(f"Invalid base64url segment: {exc}") from exc


def b64url_encode(data: bytes) -> str:
    """Encode bytes into unpadded base64url."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def strip_bearer(token: str) -> str:
    """Allow pasting raw `Authorization: Bearer <token>` strings directly."""
    cleaned = token.strip()
    if cleaned.lower().startswith("bearer "):
        cleaned = cleaned[7:].strip()
    return cleaned


def decode_jwt(token: str) -> DecodedJwt:
    """Decode a compact JWS/JWT without verifying its signature."""
    raw = strip_bearer(token)
    parts = raw.split(".")
    if len(parts) != 3:
        raise JwtError(f"Expected 3 dot-separated JWT segments, got {len(parts)}.")

    header_b64, payload_b64, sig_b64 = parts

    try:
        header = json.loads(b64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(b64url_decode(payload_b64).decode("utf-8"))
    except JwtError:
        raise
    except Exception as exc:
        raise JwtError(f"Invalid JSON in JWT header or payload: {exc}") from exc

    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise JwtError("JWT header and payload must both be JSON objects.")

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    return DecodedJwt(
        header=header,
        payload=payload,
        signature_b64=sig_b64,
        signing_input=signing_input,
        raw_token=raw,
    )


def sign_hmac_jwt(
    payload: dict[str, Any],
    secret: str,
    *,
    algorithm: str = "HS256",
    extra_headers: dict[str, Any] | None = None,
    ttl_seconds: int | None = None,
    now: int | None = None,
) -> str:
    """Create a compact HMAC-signed JWT for local development and testing."""
    alg = algorithm.upper()
    if alg not in HMAC_ALGORITHMS:
        raise JwtError(f"Unsupported HMAC algorithm '{algorithm}'. Choose from: {', '.join(HMAC_ALGORITHMS)}.")

    header: dict[str, Any] = {"alg": alg, "typ": "JWT"}
    if extra_headers:
        header.update(extra_headers)

    claims = dict(payload)
    current = int(time.time()) if now is None else now
    if ttl_seconds is not None:
        claims.setdefault("iat", current)
        claims["exp"] = current + ttl_seconds

    header_b64 = b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = b64url_encode(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")

    digest = hmac.new(secret.encode("utf-8"), signing_input, HMAC_ALGORITHMS[alg]).digest()
    return f"{header_b64}.{payload_b64}.{b64url_encode(digest)}"


def verify_hmac_jwt(decoded: DecodedJwt, secret: str) -> tuple[bool, str]:
    """Verify an HMAC JWT using constant-time digest comparison."""
    alg = (decoded.algorithm or "").upper()
    if alg not in HMAC_ALGORITHMS:
        return False, f"Cannot verify algorithm '{decoded.algorithm}' with HMAC (supported: HS256, HS384, HS512)."

    if not decoded.signature_b64:
        return False, "Token has an empty signature segment."

    expected = hmac.new(secret.encode("utf-8"), decoded.signing_input, HMAC_ALGORITHMS[alg]).digest()
    try:
        actual = b64url_decode(decoded.signature_b64)
    except JwtError as exc:
        return False, str(exc)

    if hmac.compare_digest(actual, expected):
        return True, f"Valid {alg} signature."
    return False, f"Invalid {alg} signature."


def format_timestamp(value: Any, *, now: float | None = None) -> str | None:
    """Format numeric Unix timestamps as ISO-8601 UTC with relative delta."""
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return None
    current = time.time() if now is None else now
    iso = datetime.fromtimestamp(value, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    delta = int(value - current)
    abs_delta = abs(delta)

    if abs_delta < 60:
        span = f"{abs_delta}s"
    elif abs_delta < 3600:
        span = f"{abs_delta // 60}m {abs_delta % 60}s"
    elif abs_delta < 86400:
        span = f"{abs_delta // 3600}h {(abs_delta % 3600) // 60}m"
    else:
        span = f"{abs_delta // 86400}d {(abs_delta % 86400) // 3600}h"

    relation = f"in {span}" if delta >= 0 else f"{span} ago"
    return f"{iso} ({relation})"
