# Acceptance self-audit — moonbit-totp

Generated before packaging. Build and test results were rerun locally; see
`moon test` output below.

## Checklist

| # | Item | Status | Evidence |
| --- | --- | --- | --- |
| 1 | MoonBit is the main implementation language | Done | All logic lives in `.mbt` files; package metadata in `moon.mod` / `moon.pkg`. |
| 2 | Public GitHub repository preserves commit history | Partial: local history preserved; hosted repo currently holds squash-upload commits | The full local commit series is listed in `GIT_LOG.txt`. The hosted repository currently shows squash-merged commits produced by the earlier zip upload, so the linear history still needs to be restored through a git push. Issues/PRs are created on the hosted repository after push. |
| 3 | README: project introduction | Done | `README.mbt.md` top section lists HOTP/TOTP/Base32/otpauth scope. |
| 4 | README: installation instructions | Done | Toolchain install, clone, `moon build`, `moon test` steps. |
| 5 | Runnable example / command-line program | Done | `cmd/main`: `moon run cmd/main -- <otpauth URI> [timestamp]`, with `--help` usage and friendly error messages; TOTP RFC vector prints `081804`. |
| 6 | README: API reference and verify usage | Done | Codec, HOTP/TOTP, verification, and URI builder signatures; `OtpAuthConfig` fields, `OtpAuthError` variants, and a verify example documented. |
| 7 | README: AI-assisted development note and design rationale | Done | “Design notes” and “AI-assisted development” sections. |
| 8 | RFC 4226 Appendix D HOTP vectors covered | Done | `hotp_test.mbt`: counters 0–9, 6 digits; 8-digit pair. |
| 9 | RFC 6238 Appendix B TOTP vectors covered | Done | `totp_test.mbt`: 8-digit and 6-digit SHA-1 vectors, period boundary, custom period. |
| 10 | Base32 encode/decode tests | Done | Decode: standard vectors, lowercase, whitespace, invalid characters, malformed padding/trailing bits. Encode: RFC 4648 §10 vectors and decode→encode / encode→decode round trips. |
| 11 | otpauth parse/generate tests | Done | Label/issuer, SHA-256/SHA-512 rejection, invalid digits/period/counter, wrong scheme/type, missing secret, and parse → `build_otpauth_uri` → parse round trip. |
| 12 | MIT license | Done | `LICENSE` is MIT; matches `license = "MIT"` in `moon.mod`. |
| 13 | Third-party source and license attribution | Done | `README.mbt.md` Attribution section: core HMAC/SHA-1, Base32, percent-decoding; core is Apache-2.0. Hash primitives are reused, not re-implemented. |
| 14 | No real secrets or account URIs in tests | Done | Tests use published RFC vectors and dummy Base32 strings; secret scan found no token, password, API key, or private key. |
| 15 | Library stays deterministic | Done | Timestamp is a caller argument; the library does not read the system clock. |

## Local verification

- `moon build`: success.
- `moon test`: 34/34 passed, 0 failed (wasm, wasm-gc, js, native targets).
- `verify_hotp` / `verify_totp` cover in-window match, out-of-window
  rejection, and wrong-digit-count rejection.
- `encode_base32_secret` round-trips with `decode_base32_secret` against
  RFC 4648 §10 vectors.
- `build_otpauth_uri` generates a URI that parses back to an equivalent
  TOTP/HOTP configuration.
- CLI paths exercised locally: `--help` exits 0; TOTP and HOTP generate codes;
  an invalid URI and a malformed timestamp print friendly errors and exit 1.
- `test_unqualified_package` is suppressed in `moon.pkg` following the
  standard-library convention; `moon check --deny-warn` and `moon test` run
  without warnings.

## Packaging exclusions

The distributed zip excludes `.git/`, `_build/`, `target/`, local secrets, and
local configuration files. Included: source, tests, README, LICENSE,
`moon.mod`, `moon.pkg`, CLI entry point, CI workflow, and `GIT_LOG.txt`.
