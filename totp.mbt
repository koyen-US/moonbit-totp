// TOTP (RFC 6238) time-based one-time password generation.
//
// TOTP is HOTP with the moving factor derived from Unix time:
// counter = floor(timestamp / period). The timestamp is passed in by the
// caller; this library never reads the system clock, so results are
// deterministic and testable. The HMAC-SHA1 computation reuses `hotp`.

///|
/// Generate a TOTP numeric code for the given Unix timestamp (seconds).
///
/// `secret` is the raw key bytes (e.g. decoded from a Base32 secret).
/// `timestamp` is Unix time in seconds. `digits` defaults to 6, `period`
/// defaults to 30 seconds. Returns the code as an Int; pad with leading
/// zeros when displaying via `totp_string`.
pub fn totp(
  secret : BytesView,
  timestamp : UInt64,
  digits~ : Int32 = 6,
  period~ : UInt64 = 30,
) -> Int32 {
  if period == 0 {
    abort("totp: period must be greater than 0")
  }
  let counter = timestamp / period
  hotp(secret, counter, digits~)
}

///|
/// Format the TOTP code as a zero-padded string of `digits` characters.
pub fn totp_string(
  secret : BytesView,
  timestamp : UInt64,
  digits~ : Int32 = 6,
  period~ : UInt64 = 30,
) -> String {
  let code = totp(secret, timestamp, digits~, period~)
  let mut s = code.to_string()
  while s.length() < digits {
    s = "0" + s
  }
  s
}

///|
/// Verify a TOTP code against `timestamp`, with a period-step tolerance window.
///
/// `code` must be the zero-padded `digits`-character code. A code with the
/// wrong length is rejected immediately. The time step is
/// `floor(timestamp / period)`; accepted steps are `[step - window,
/// step + window]`. `window` defaults to 0 (exact step match).
pub fn verify_totp(
  secret : BytesView,
  code : String,
  timestamp : UInt64,
  digits~ : Int32 = 6,
  period~ : UInt64 = 30,
  window~ : UInt64 = 0,
) -> Bool {
  if code.code_units().length() != digits {
    return false
  }
  let step = timestamp / period
  let mut d = 0UL
  while d <= window {
    if step >= d {
      let earlier = (step - d) * period
      if totp_string(secret, earlier, digits~, period~) == code {
        return true
      }
    }
    let later = (step + d) * period
    if totp_string(secret, later, digits~, period~) == code {
      return true
    }
    if d == window {
      break
    }
    d = d + 1UL
  }
  false
}
