# moonbit-totp

A small MoonBit library for TOTP/HOTP one-time passwords, built for the
MoonBit hackathon. All algorithms are implemented against the RFC
specifications and verified with official test vectors; no real secrets are
used in tests.

## Modules

- `decode_base32_secret` — RFC 4648 Base32 secret decoding. Tolerates
  lowercase letters and embedded whitespace; invalid characters, malformed
  padding, and non-zero trailing bits raise `Malformed` instead of being
  silently ignored.
- `hotp` / `hotp_string` — RFC 4226 HOTP: HMAC-SHA1 over the 8-byte
  big-endian counter, dynamic truncation, modulo 10^digits. Default 6 digits,
  supports 8 digits.
- `totp` / `totp_string` — RFC 6238 TOTP: `counter = floor(timestamp / period)`.
  The timestamp is passed in by the caller; the library never reads the system
  clock, so results are deterministic and testable. Default period 30 seconds,
  digits 6/7/8.
- `parse_otpauth` — parses `otpauth://totp/...` and `otpauth://hotp/...`
  key URIs into a structured config (label, issuer, secret, digits, period,
  counter). SHA-256/SHA-512 algorithms are rejected explicitly rather than
  silently ignored; invalid digits, period, counter, scheme or type raise
  `OtpAuthError`.

## Usage

```moonbit nocheck
///|
let secret = decode_base32_secret("JBSWY3DPEHPK3PXP")
// 6-digit code for Unix timestamp 1111111109 seconds

///|
let code = totp_string(secret, 1111111109UL)
```

## Tests

- HOTP: RFC 4226 Appendix D vectors (counter 0–9, 6 digits; 8-digit pair).
- TOTP: RFC 6238 Appendix B SHA-1 vectors (8-digit and 6-digit), period
  boundary, and custom period.
- otpauth: field parsing, label/issuer handling, SHA-256/SHA-512 rejection,
  invalid digits/period/counter, wrong scheme/type, and a parse-to-generate
  round trip against the RFC 6238 secret.

Run with:

```sh
moon test
```

## Attribution

HMAC-SHA1 and SHA-1 are provided by the MoonBit standard library
(`moonbitlang/core/crypto/hmac`, `moonbitlang/core/crypto`,
Apache-2.0); Base32 decoding uses `moonbitlang/core/encoding/base32`, and
percent-decoding uses `moonbitlang/core/encoding/percent`. This library does
not re-implement the hash primitives.

## License

MIT
