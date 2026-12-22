// HOTP (RFC 4226) one-time password generation.
//
// This module implements the HMAC-based One-Time Password algorithm:
// HMAC-SHA1 over the 8-byte big-endian counter, dynamic truncation,
// then modulo 10^digits. The secret is raw key bytes (e.g. decoded
// from a Base32 secret via decode_base32_secret).

///|
/// Generate an HOTP numeric code for the given counter.
///
/// `secret` is the raw key bytes. `counter` is the moving factor (UInt64).
/// `digits` defaults to 6. Returns the code as an Int; pad with leading
/// zeros when displaying via `hotp_string`.
pub fn hotp(secret : BytesView, counter : UInt64, digits~ : Int32 = 6) -> Int32 {
  // 8-byte big-endian counter.
  let msg = @buffer.Buffer::Buffer(capacity=8)
  let mut c = counter
  for i = 0; i < 8; i = i + 1 {
    msg.write_byte((c >> 56).to_int().to_byte())
    c = c << 8
  }
  let mac = @hmac.sum(@crypto.Hash::Sha1, key=secret, msg.to_bytes())
  // Dynamic truncation (RFC 4226 section 5.3).
  let offset = mac[19].to_int() & 0x0F
  let bin = ((mac[offset].to_int() & 0x7F) << 24) |
    (mac[offset + 1].to_int() << 16) |
    (mac[offset + 2].to_int() << 8) |
    mac[offset + 3].to_int()
  let mut modulus = 1
  for i = 0; i < digits; i = i + 1 {
    modulus = modulus * 10
  }
  bin % modulus
}

///|
/// Format the HOTP code as a zero-padded string of `digits` characters.
pub fn hotp_string(
  secret : BytesView,
  counter : UInt64,
  digits~ : Int32 = 6,
) -> String {
  let code = hotp(secret, counter, digits~)
  let mut s = code.to_string()
  while s.length() < digits {
    s = "0" + s
  }
  s
}

///|
/// Verify an HOTP code against `counter`, with a resync tolerance window.
///
/// `code` must be the zero-padded `digits`-character code. A code with the
/// wrong length is rejected immediately. Accepted counters are
/// `[counter - window, counter + window]`; counters below 0 clamp to 0.
/// `window` defaults to 0 (exact counter match).
pub fn verify_hotp(
  secret : BytesView,
  code : String,
  counter : UInt64,
  digits~ : Int32 = 6,
  window~ : UInt64 = 0,
) -> Bool {
  if code.code_units().length() != digits {
    return false
  }
  let lo = if counter < window { 0UL } else { counter - window }
  let hi = counter + window
  let mut c = lo
  while c <= hi {
    if hotp_string(secret, c, digits~) == code {
      return true
    }
    if c == hi {
      break
    }
    c = c + 1UL
  }
  false
}
