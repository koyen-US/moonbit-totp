// Blackbox tests for TOTP. RFC 6238 Appendix B standard vectors.

///|
test "TOTP RFC 6238 Appendix B vectors (8 digits, SHA-1)" {
  // Secret: ASCII "12345678901234567890" (20 bytes), SHA-1.
  let secret = b"12345678901234567890"
  let cases = [
    (59UL, "94287082"),
    (1111111109UL, "07081804"),
    (1111111111UL, "14050471"),
    (1234567890UL, "89005924"),
    (2000000000UL, "69279037"),
    (20000000000UL, "65353130"),
  ]
  for i = 0; i < cases.length(); i = i + 1 {
    let (ts, expected) = cases[i]
    @test.assert_eq(totp_string(secret, ts, digits=8), expected)
  }
}

///|
test "TOTP RFC 6238 Appendix B vectors (6 digits)" {
  let secret = b"12345678901234567890"
  let cases = [
    (59UL, "287082"),
    (1111111109UL, "081804"),
    (1111111111UL, "050471"),
    (1234567890UL, "005924"),
    (2000000000UL, "279037"),
    (20000000000UL, "353130"),
  ]
  for i = 0; i < cases.length(); i = i + 1 {
    let (ts, expected) = cases[i]
    @test.assert_eq(totp_string(secret, ts), expected)
  }
}

///|
test "TOTP period boundary: t=59 uses counter 1, t=60 uses counter 2" {
  let secret = b"12345678901234567890"
  // floor(59/30) = 1 -> HOTP counter 1 = 287082
  @test.assert_eq(totp_string(secret, 59UL), "287082")
  // floor(60/30) = 2 -> HOTP counter 2 = 359152
  @test.assert_eq(totp_string(secret, 60UL), "359152")
}

///|
test "TOTP custom period 60s: t=59 falls in counter 0" {
  let secret = b"12345678901234567890"
  // floor(59/60) = 0 -> HOTP counter 0 = 755224
  @test.assert_eq(totp_string(secret, 59UL, period=60UL), "755224")
}

///|
test "TOTP numeric value matches zero-padded string" {
  let secret = b"12345678901234567890"
  @test.assert_eq(totp(secret, 1111111109UL), 81804)
  @test.assert_eq(totp_string(secret, 1111111109UL), "081804")
}
