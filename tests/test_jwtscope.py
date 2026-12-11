from __future__ import annotations

import io
import json
import time
import unittest
from contextlib import redirect_stdout

from jwtscope.audit import Severity, audit_jwt
from jwtscope.cli import main
from jwtscope.core import (
    JwtError,
    b64url_encode,
    decode_jwt,
    format_timestamp,
    sign_hmac_jwt,
    verify_hmac_jwt,
)


def _raw_token(header: dict, payload: dict, sig: str = "sig") -> str:
    h = b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p = b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    return f"{h}.{p}.{sig}"


class TestJwtScope(unittest.TestCase):
    def test_sign_decode_and_verify_roundtrip(self) -> None:
        secret = "0123456789abcdef0123456789abcdef"
        token = sign_hmac_jwt(
            {"sub": "user-42", "iss": "auth.example", "aud": "api.example"},
            secret,
            algorithm="HS256",
            ttl_seconds=600,
        )
        decoded = decode_jwt(f"Bearer {token}")
        self.assertEqual(decoded.algorithm, "HS256")
        self.assertEqual(decoded.payload["sub"], "user-42")

        ok, msg = verify_hmac_jwt(decoded, secret)
        self.assertTrue(ok)
        self.assertIn("HS256", msg)

        bad_ok, _ = verify_hmac_jwt(decoded, "wrong-secret")
        self.assertFalse(bad_ok)

    def test_clean_token_passes_audit_with_zero_findings(self) -> None:
        secret = "0123456789abcdef0123456789abcdef"
        token = sign_hmac_jwt(
            {"sub": "u1", "iss": "https://auth.example", "aud": "api"},
            secret,
            ttl_seconds=900,
        )
        findings = audit_jwt(decode_jwt(token))
        self.assertEqual(findings, [])

    def test_audit_detects_alg_none_header_injection_and_kid_traversal(self) -> None:
        token = _raw_token(
            {"alg": "none", "jku": "https://evil.test/jwks.json", "kid": "../../etc/passwd"},
            {"sub": "admin", "password": "plaintext-password"},
            sig="",
        )
        findings = audit_jwt(decode_jwt(token))
        ids = {f.rule_id for f in findings}
        self.assertIn("JW001", ids)
        self.assertIn("JW002", ids)
        self.assertIn("JW003", ids)
        self.assertIn("JW004", ids)
        self.assertIn("JW005", ids)
        self.assertIn("JW007", ids)
        self.assertIn("JW008", ids)
        self.assertEqual(findings[0].severity, Severity.CRITICAL)

    def test_audit_detects_expired_and_overly_long_tokens(self) -> None:
        now = 1_700_000_000
        expired = _raw_token(
            {"alg": "HS256"},
            {"sub": "1", "iss": "a", "aud": "b", "exp": now - 10},
        )
        expired_ids = {f.rule_id for f in audit_jwt(decode_jwt(expired), now=now)}
        self.assertIn("JW006", expired_ids)

        long_lived = _raw_token(
            {"alg": "HS256"},
            {"sub": "1", "iss": "a", "aud": "b", "iat": now, "exp": now + 90 * 86400},
        )
        long_ids = {f.rule_id for f in audit_jwt(decode_jwt(long_lived), now=now)}
        self.assertIn("JW005", long_ids)

    def test_malformed_jwt_raises_error(self) -> None:
        with self.assertRaises(JwtError):
            decode_jwt("not-a-valid-jwt")

    def test_timestamp_formatting(self) -> None:
        now = 1_700_000_000
        formatted = format_timestamp(now + 125, now=now)
        self.assertIsNotNone(formatted)
        assert formatted is not None
        self.assertIn("in 2m 5s", formatted)

    def test_cli_sign_decode_audit_verify_flow(self) -> None:
        secret = "0123456789abcdef0123456789abcdef"
        buf = io.StringIO()
        with redirect_stdout(buf):
            sign_code = main(
                [
                    "sign",
                    "--payload",
                    '{"sub":"dev","iss":"local","aud":"app"}',
                    "--secret",
                    secret,
                    "--ttl",
                    "300",
                ]
            )
        self.assertEqual(sign_code, 0)
        token = buf.getvalue().strip()

        decode_buf = io.StringIO()
        with redirect_stdout(decode_buf):
            decode_code = main(["decode", token, "--json"])
        self.assertEqual(decode_code, 0)
        decoded_json = json.loads(decode_buf.getvalue())
        self.assertEqual(decoded_json["payload"]["sub"], "dev")

        audit_buf = io.StringIO()
        with redirect_stdout(audit_buf):
            audit_code = main(["audit", token, "--format", "json", "--fail-on", "low"])
        self.assertEqual(audit_code, 0)
        self.assertEqual(json.loads(audit_buf.getvalue())["findings"], [])

        verify_buf = io.StringIO()
        with redirect_stdout(verify_buf):
            verify_code = main(["verify", token, "--secret", secret])
        self.assertEqual(verify_code, 0)
        self.assertIn("OK:", verify_buf.getvalue())

    def test_cli_audit_exits_nonzero_on_critical(self) -> None:
        bad = _raw_token({"alg": "none"}, {"sub": "x"}, sig="")
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["audit", bad, "--fail-on", "high"])
        self.assertEqual(code, 1)
        self.assertIn("JW001", buf.getvalue())
        self.assertGreater(int(time.time()), 0)


if __name__ == "__main__":
    unittest.main()
