"""Offline JWT security checks (JW001-JW008)."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from enum import Enum
from typing import Any

from .core import DecodedJwt

MAX_RECOMMENDED_TTL_SECONDS = 30 * 24 * 3600  # 30 days
SUSPICIOUS_KID_RE = re.compile(r"(?:\.\./|\.\.\\|[;'\"|`]|\bunion\b|\bselect\b)", re.IGNORECASE)
SENSITIVE_CLAIM_RE = re.compile(
    r"(?:password|passwd|secret|private_key|api_key|apikey|ssn|credit_card|card_number|cvv|access_token)",
    re.IGNORECASE,
)


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    severity: Severity
    message: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "message": self.message,
            "remediation": self.remediation,
        }


def _find_sensitive_keys(obj: Any, prefix: str = "") -> list[str]:
    hits: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            full_key = f"{prefix}.{key}" if prefix else str(key)
            if SENSITIVE_CLAIM_RE.search(str(key)):
                hits.append(full_key)
            hits.extend(_find_sensitive_keys(value, full_key))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            hits.extend(_find_sensitive_keys(item, f"{prefix}[{idx}]"))
    return hits


def audit_jwt(decoded: DecodedJwt, *, now: float | None = None) -> list[AuditFinding]:
    """Run offline security checks against a decoded JWT."""
    findings: list[AuditFinding] = []
    current = time.time() if now is None else now
    header = decoded.header
    payload = decoded.payload

    # JW001: alg=none or missing alg
    alg = decoded.algorithm
    if not alg or alg.lower() == "none":
        findings.append(
            AuditFinding(
                rule_id="JW001",
                severity=Severity.CRITICAL,
                message=f"Unsafe or missing signing algorithm (alg={alg!r}).",
                remediation="Enforce an explicit allowlist of strong algorithms (e.g., EdDSA, ES256, RS256, HS256).",
            )
        )

    # JW002: Missing signature
    if not decoded.signature_b64:
        findings.append(
            AuditFinding(
                rule_id="JW002",
                severity=Severity.HIGH,
                message="JWT has an empty signature segment.",
                remediation="Reject unsigned tokens on the server and always verify signatures before trusting claims.",
            )
        )

    # JW003: Header key injection vectors (jwk, jku, x5u, x5c)
    for risky_header in ("jwk", "jku", "x5u", "x5c"):
        if risky_header in header:
            findings.append(
                AuditFinding(
                    rule_id="JW003",
                    severity=Severity.HIGH,
                    message=f"Header contains '{risky_header}', a common key-injection / SSRF attack vector.",
                    remediation="Ignore token-supplied key material or remote key URLs; resolve keys from a pinned local trust store.",
                )
            )

    # JW004: Suspicious kid header (path traversal / SQLi patterns)
    kid = header.get("kid")
    if isinstance(kid, str) and SUSPICIOUS_KID_RE.search(kid):
        findings.append(
            AuditFinding(
                rule_id="JW004",
                severity=Severity.HIGH,
                message=f"Suspicious characters in 'kid' header ({kid!r}) may indicate path traversal or injection.",
                remediation="Validate 'kid' against a strict allowlist (e.g., UUID or alphanumeric ID) before lookup.",
            )
        )

    # JW005 / JW006: Expiration and temporal validity
    exp = payload.get("exp")
    iat = payload.get("iat")
    nbf = payload.get("nbf")

    if exp is None:
        findings.append(
            AuditFinding(
                rule_id="JW005",
                severity=Severity.MEDIUM,
                message="Missing 'exp' claim — token never expires.",
                remediation="Always issue short-lived tokens with an explicit 'exp' timestamp.",
            )
        )
    elif isinstance(exp, (int, float)) and not isinstance(exp, bool):
        if exp < current:
            findings.append(
                AuditFinding(
                    rule_id="JW006",
                    severity=Severity.MEDIUM,
                    message="Token is already expired ('exp' is in the past).",
                    remediation="Reject expired tokens and mint a fresh token via your refresh flow.",
                )
            )
        elif isinstance(iat, (int, float)) and not isinstance(iat, bool):
            lifetime = exp - iat
            if lifetime > MAX_RECOMMENDED_TTL_SECONDS:
                days = int(lifetime // 86400)
                findings.append(
                    AuditFinding(
                        rule_id="JW005",
                        severity=Severity.MEDIUM,
                        message=f"Token lifetime is unusually long ({days} days).",
                        remediation="Use short-lived access tokens (minutes to hours) paired with revocable refresh tokens.",
                    )
                )

    if isinstance(nbf, (int, float)) and not isinstance(nbf, bool) and nbf > current:
        findings.append(
            AuditFinding(
                rule_id="JW006",
                severity=Severity.LOW,
                message="Token is not yet valid ('nbf' is in the future).",
                remediation="Verify clock skew or wait until the 'nbf' timestamp is reached.",
            )
        )

    # JW007: Sensitive fields stored in cleartext payload
    sensitive_hits = _find_sensitive_keys(payload)
    if sensitive_hits:
        findings.append(
            AuditFinding(
                rule_id="JW007",
                severity=Severity.MEDIUM,
                message=f"Potentially sensitive claim(s) stored in base64-encoded payload: {', '.join(sensitive_hits)}.",
                remediation="JWT payloads are readable by anyone; never store secrets or sensitive PII in JWS claims.",
            )
        )

    # JW008: Missing standard identity scoping claims
    missing_std = [claim for claim in ("iss", "aud", "sub") if claim not in payload]
    if missing_std:
        findings.append(
            AuditFinding(
                rule_id="JW008",
                severity=Severity.LOW,
                message=f"Missing recommended standard claim(s): {', '.join(missing_std)}.",
                remediation="Include 'iss', 'aud', and 'sub' and validate them to prevent cross-service token confusion.",
            )
        )

    findings.sort(key=lambda item: (-item.severity.rank, item.rule_id))
    return findings
