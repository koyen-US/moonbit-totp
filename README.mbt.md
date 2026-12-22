# moonbit-totp

A small MoonBit library for TOTP/HOTP one-time passwords, built for the
MoonBit hackathon. The algorithms follow the RFC specifications and are
verified with official RFC test vectors; tests use only published vectors and
dummy data, never real secrets or real account URIs.

- **HOTP** — RFC 4226, HMAC-SHA1 over the 8-byte big-endian counter, dynamic
  truncation, modulo `10^digits`.
- **TOTP** — RFC 6238, `counter = floor(timestamp / period)`. The timestamp is
  passed in by the caller; the library never reads the system clock, so every
  result is deterministic and testable.
- **Base32 secret codec** — RFC 4648 decoding (lowercase/whitespace tolerant)
  and encoding; malformed input raises an error instead of being silently
  ignored.
- **Code verification** — `verify_hotp` / `verify_totp` check a code with a
  counter- or step-level tolerance window; wrong-length codes are rejected.
- **otpauth:// URI parsing and generation** — parses TOTP/HOTP key URIs into a
  structured config and builds a URI back from it. SHA-256/SHA-512 are
  rejected explicitly rather than silently ignored; invalid digits, period,
  counter, scheme or type raise `OtpAuthError`.

## Requirements

- MoonBit toolchain (`moon`), version 0.1.20261207 or newer.
- No third-party runtime dependencies; hashing and Base32 come from the
  MoonBit standard library (`moonbitlang/core`).

## Installation

1. Install the MoonBit toolchain (Linux/macOS):

   ```sh
   curl -fsSL https://cli.moonbitlang.com/install/unix.sh | bash
   ```

2. Clone this repository and enter the directory:

   ```sh
   git clone https://github.com/koyen-US/moonbit-totp.git
   cd moonbit-totp
   ```

3. Verify the build and tests:

   ```sh
   moon build
   moon test
   ```

## Library usage

```moonbit nocheck
///|
let secret = decode_base32_secret("JBSWY3DPEHPK3PXP")
// 6-digit code for Unix timestamp 1111111109 seconds

///|
let code = totp_string(secret, 1111111109UL)

///|
// Verify the code within a one-step tolerance window. A code with the wrong
// number of digits is rejected without checking any generated value.
let valid = verify_totp(secret, code, 1111111109UL, window=1UL)
```

## CLI example

`cmd/main` is a runnable example that reads an `otpauth://` URI and an
optional Unix timestamp (seconds), then prints the account/issuer and the
generated code. If the timestamp is omitted, the CLI passes the current
system time in; the library itself still does not read the clock.

```sh
moon run cmd/main -- "otpauth://totp/Example:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example&digits=6&period=30" 1111111109
```

Expected output (RFC 6238 Appendix B vector):

```text
Example (alice)
code: 081804
```

HOTP example:

```sh
moon run cmd/main -- "otpauth://hotp/MyApp:bob?secret=JBSWY3DPEHPK3PXP&counter=0" 0
```

## API reference

### Base32 codec

- `decode_base32_secret(text : StringView) -> Bytes raise base32.Malformed`

  Decode a Base32 secret string into raw key bytes. ASCII lowercase letters
  are uppercased before decoding; ASCII whitespace is skipped. Invalid
  characters, malformed padding, or non-zero trailing bits raise `Malformed`.
- `encode_base32_secret(bytes : BytesView) -> String`

  Encode raw key bytes into a padded, uppercase RFC 4648 Base32 string that
  `decode_base32_secret` can decode back.

### HOTP (RFC 4226)

- `hotp(secret : BytesView, counter : UInt64, digits~ : Int32 = 6) -> Int32`

  Numeric HOTP code for the given moving factor. `digits` accepts 6 or 8.
- `hotp_string(secret : BytesView, counter : UInt64, digits~ : Int32 = 6) -> String`

  Same code, formatted as a zero-padded string of `digits` characters.

### TOTP (RFC 6238)

- `totp(secret : BytesView, timestamp : UInt64, digits~ : Int32 = 6, period~ : UInt64 = 30) -> Int32`

  Numeric TOTP code. `timestamp` is Unix time in seconds; `period` defaults to
  30 seconds; `digits` accepts 6, 7 or 8.
- `totp_string(secret : BytesView, timestamp : UInt64, digits~ : Int32 = 6, period~ : UInt64 = 30) -> String`

  Same code, formatted as a zero-padded string of `digits` characters.

### Code verification

- `verify_hotp(secret : BytesView, code : String, counter : UInt64, digits~ : Int32 = 6, window~ : UInt64 = 0) -> Bool`

  Check `code` against counters in `[counter - window, counter + window]`.
  A code whose length differs from `digits` is rejected immediately.
- `verify_totp(secret : BytesView, code : String, timestamp : UInt64, digits~ : Int32 = 6, period~ : UInt64 = 30, window~ : UInt64 = 0) -> Bool`

  Check `code` against time steps in `[step - window, step + window]`, where
  `step = floor(timestamp / period)`. Wrong-length codes are rejected
  immediately.

### otpauth:// parsing and generation

- `parse_otpauth(uri : StringView) -> OtpAuthConfig raise OtpAuthError`

  Parse a key URI such as:
- `build_otpauth_uri(config : OtpAuthConfig) -> String`

  Build a standard `otpauth://` URI from a parsed configuration; the result
  parses back to an equivalent TOTP/HOTP config.

  ```text
  otpauth://totp/Issuer:account?secret=BASE32&issuer=Issuer&algorithm=SHA1&digits=6&period=30
  otpauth://hotp/Issuer:account?secret=BASE32&counter=0
  ```

`OtpAuthConfig` fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `kind` | `OtpAuthKind` | `Totp` or `Hotp` |
| `label` | `String` | Account part of the label |
| `issuer` | `String?` | Issuer from the label prefix or query parameter |
| `secret` | `Bytes` | Decoded raw key bytes |
| `algorithm` | `String` | Always `SHA1` after parsing |
| `digits` | `Int32` | 6, 7 or 8 |
| `period` | `UInt64` | TOTP period in seconds (default 30) |
| `counter` | `UInt64` | HOTP moving factor (0 for TOTP) |

`OtpAuthError` variants: `InvalidScheme`, `InvalidType`, `MissingSecret`,
`InvalidAlgorithm`, `InvalidDigits`, `InvalidPeriod`, `InvalidCounter`,
`MalformedQuery`, `InvalidSecret`.

## Tests

Run:

```sh
moon test
```

- **HOTP**: RFC 4226 Appendix D vectors (counter 0–9, 6 digits; 8-digit pair).
- **TOTP**: RFC 6238 Appendix B SHA-1 vectors (8-digit and 6-digit), period
  boundary, and custom period.
- **Base32**: RFC 4648 §10 encode vectors and decode→encode / encode→decode
  round trips, plus decode boundary cases.
- **Verification**: in-window match, out-of-window rejection, and wrong-digit
  rejection for both HOTP and TOTP.
- **otpauth**: field parsing, label/issuer handling, SHA-256/SHA-512
  rejection, invalid digits/period/counter, wrong scheme/type, and a
  parse → `build_otpauth_uri` → parse round trip.

The suite contains 34 tests and passes on wasm, wasm-gc, js, and native
targets.

## Design notes

- **No system clock in the library.** The timestamp is a caller-supplied
  parameter. This keeps TOTP deterministic, makes RFC vectors directly
  reproducible in tests, and leaves clock selection to the application or
  CLI.
- **Hash primitives are reused, not rewritten.** HMAC-SHA1 and SHA-1 come
  from `moonbitlang/core/crypto/hmac` and `moonbitlang/core/crypto`; Base32
  decoding uses `moonbitlang/core/encoding/base32`; percent-decoding uses
  `moonbitlang/core/encoding/percent`. The library adds only the OTP
  orchestration, dynamic truncation, and URI parsing.
- **Fail loudly on unsupported input.** SHA-256 and SHA-512 algorithms, invalid
  digit counts, non-positive periods, malformed counters, wrong scheme/type,
  and missing or malformed secrets all raise explicit errors instead of
  falling back to a silent default.
- **Padding and formatting.** Numeric codes are returned as integers; the
  `*_string` helpers add leading zeros so a code such as `081804` keeps its
  six digits.

## AI-assisted development

This project was built with AI-assisted tooling. AI drafted the module
skeleton, boilerplate, test scaffolding around the RFC vectors, and parts of
the documentation. The RFC mappings, error boundaries, decision not to read
the system clock, and the choice to reuse standard-library hash primitives
were reviewed against the RFC specifications; every change was verified by
running `moon build` and `moon test` locally. The submitted code compiles and
the test suite passes; no real secret, personal account, or external service
is involved in the tests.

## Attribution

HMAC-SHA1 and SHA-1 are provided by the MoonBit standard library
(`moonbitlang/core/crypto/hmac`, `moonbitlang/core/crypto`, Apache-2.0);
Base32 decoding uses `moonbitlang/core/encoding/base32`, and percent-decoding
uses `moonbitlang/core/encoding/percent`. This library does not re-implement
the hash primitives.

## License

MIT
