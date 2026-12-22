# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-22

### Added

- RFC 4648 Base32 secret decoding and encoding; decoding tolerates lowercase
  letters and embedded whitespace, and rejects malformed input explicitly.
- RFC 4226 HOTP generation with HMAC-SHA1, dynamic truncation, 6- and
  8-digit codes.
- RFC 6238 TOTP generation with a caller-supplied timestamp, configurable
  period, and 6-, 7-, or 8-digit codes. The library does not read the system
  clock.
- `otpauth://` URI parsing and `build_otpauth_uri` generation, with a
  parse → generate → parse round trip.
- `verify_hotp` and `verify_totp` with counter/step tolerance windows;
  wrong-length codes are rejected immediately.
- Runnable CLI example (`cmd/main`) with `--help` usage and friendly URI and
  timestamp error messages.

### Tests

- RFC 4226 Appendix D HOTP vectors, RFC 6238 Appendix B TOTP vectors, and
  RFC 4648 §10 Base32 vectors.
- Base32 encode/decode round trips, otpauth configuration round trip,
  verification window and digit-count boundary cases, and invalid-input
  rejection cases.
- 34 tests pass on wasm, wasm-gc, js, and native targets.

### Notes

- HMAC-SHA1, SHA-1, Base32, and percent-decoding primitives are reused from
  `moonbitlang/core` (Apache-2.0); this library does not re-implement the
  hash primitives.
- Tests use only published RFC vectors and dummy data; no real secret,
  account, or external service is involved.
