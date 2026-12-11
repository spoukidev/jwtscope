# jwtscope

Offline JWT inspector, security auditor, HMAC signature verifier, and local test-token signer — built with **zero external runtime dependencies** (pure Python 3.10+ standard library).

Inspect and security-check tokens locally without ever pasting sensitive credentials into third-party websites.

## Features

- **Offline Decode (`jwtscope decode`)**: Pretty-prints header, payload, signature size, and human-readable UTC timestamps with relative TTL/expiration deltas. Automatically strips `Bearer ` prefixes and supports reading from `stdin` (`-`).
- **Security Audit (`jwtscope audit`)**: Runs 8 offline JWT security checks (`JW001`–`JW008`) with text/JSON output and configurable `--fail-on` exit codes for CI.
- **Constant-Time HMAC Verification (`jwtscope verify`)**: Verifies `HS256`, `HS384`, and `HS512` signatures using `hmac.compare_digest` and flags weak (< 32-byte) secrets.
- **Local Token Signer (`jwtscope sign`)**: Mint short-lived HMAC tokens quickly for local API development and security tests.

## Installation

```bash
pip install -e .
```

Or run directly from source without installing:

```bash
PYTHONPATH=src python -m jwtscope --version
```

## Usage

### Decode a token (or pipe from stdin)

```bash
jwtscope decode "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
echo "$ACCESS_TOKEN" | jwtscope decode - --json
```

### Run offline security audit

```bash
jwtscope audit "$ACCESS_TOKEN" --fail-on high
jwtscope audit "$ACCESS_TOKEN" --format json
```

### Verify an HMAC token

```bash
jwtscope verify "$ACCESS_TOKEN" --secret "$JWT_SECRET"
```

### Mint a local test token

```bash
jwtscope sign --payload '{"sub":"user-1","iss":"local","aud":"api"}' --secret "$JWT_SECRET" --ttl 900
```

## Audit Rules

| Rule | Severity | Description |
| --- | --- | --- |
| `JW001` | `CRITICAL` | `alg=none` or missing `alg` header |
| `JW002` | `HIGH` | Empty signature segment |
| `JW003` | `HIGH` | Header key-injection / SSRF vectors (`jwk`, `jku`, `x5u`, `x5c`) |
| `JW004` | `HIGH` | Suspicious `kid` header characters (path traversal / SQLi patterns) |
| `JW005` | `MEDIUM` | Missing `exp` claim or excessively long lifetime (> 30 days) |
| `JW006` | `MEDIUM` / `LOW` | Token already expired (`exp` in past) or not yet valid (`nbf` in future) |
| `JW007` | `MEDIUM` | Potentially sensitive fields stored in cleartext JWT payload |
| `JW008` | `LOW` | Missing recommended standard claims (`iss`, `aud`, `sub`) |

## Development & Testing

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](./LICENSE).
