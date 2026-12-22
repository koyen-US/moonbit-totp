// moonbit-totp: TOTP/HOTP one-time password library for MoonBit.
//
// This file exposes the public API. Implementation helpers live beside it.

///|
/// Decode a Base32 secret string (RFC 4648) into raw key bytes.
///
/// The core `encoding/base32` decoder only accepts uppercase letters, so this
/// helper first uppercases ASCII letters character by character, then skips
/// ASCII whitespace and delegates decoding to the core package. Invalid
/// characters, malformed padding, or non-zero trailing bits raise
/// `Malformed`; invalid input is never silently ignored.
pub fn decode_base32_secret(text : StringView) -> Bytes raise @base32.Malformed {
  let chars = text.code_units()
  let buf = StringBuilder(capacity=chars.length())
  for i = 0; i < chars.length(); i = i + 1 {
    let code = chars.unsafe_get(i).to_int()
    let ch = match code {
      'a'..<='z' => (code - 32).unsafe_to_char()
      _ => code.unsafe_to_char()
    }
    buf.write_char(ch)
  }
  @base32.decode(buf.to_string(), ignore_whitespace=true)
}

///|
/// Encode raw key bytes into a padded RFC 4648 Base32 secret string.
///
/// Output uses the standard uppercase alphabet with `=` padding, matching
/// the format accepted by `decode_base32_secret`.
pub fn encode_base32_secret(bytes : BytesView) -> String {
  @base32.encode(bytes, padding=true)
}
