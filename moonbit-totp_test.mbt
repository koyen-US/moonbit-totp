// Blackbox tests for the public API. Run with `moon test`.

///|
fn decode_ok(text : StringView) -> Bool {
  try {
    ignore(decode_base32_secret(text))
    true
  } catch {
    _ => false
  }
}

///|
test "Base32 RFC 4648 section 10 standard vectors" {
  // Standard padded and unpadded inputs decode to the same bytes.
  @test.assert_eq(decode_base32_secret("MZXW6YTBOI======"), b"foobar")
  @test.assert_eq(decode_base32_secret("MZXW6YTBOI"), b"foobar")
  @test.assert_eq(decode_base32_secret("MY======"), b"f")
  @test.assert_eq(decode_base32_secret("MZXW6YQ="), b"foob")
}

///|
test "Base32 accepts lowercase letters" {
  @test.assert_eq(decode_base32_secret("mzxw6ytboi======"), b"foobar")
  @test.assert_eq(decode_base32_secret("mzxw6ytboi"), b"foobar")
}

///|
test "Base32 ignores embedded whitespace" {
  @test.assert_eq(decode_base32_secret(" M Z X W 6 Y T B O I "), b"foobar")
}

///|
test "Base32 rejects invalid characters instead of silently dropping them" {
  // 0, 1, 8, 9 are not in the standard RFC 4648 alphabet.
  assert_true(!decode_ok("00000000"))
  assert_true(!decode_ok("11111111"))
  assert_true(!decode_ok("88888888"))
  assert_true(!decode_ok("99999999"))
  // '!' and non-ASCII are invalid.
  assert_true(!decode_ok("MZXW6!TB"))
  assert_true(!decode_ok("MZXW6YTB\u{00a0}"))
}

///|
test "Base32 rejects malformed padding and trailing bits" {
  assert_true(!decode_ok("MZXW7==="))
  assert_true(!decode_ok("MZXW6YR="))
  assert_true(!decode_ok("M"))
}
