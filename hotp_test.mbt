// Blackbox tests for HOTP. RFC 4226 Appendix D standard vectors.

///|
test "HOTP RFC 4226 Appendix D vectors (6 digits)" {
  // Secret: ASCII "12345678901234567890" (20 bytes), counter 0..9.
  let secret = b"12345678901234567890"
  let expected = [
    "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
    "399871", "520489",
  ]
  for i = 0; i < 10; i = i + 1 {
    @test.assert_eq(hotp_string(secret, i.to_uint64()), expected[i])
  }
}

///|
test "HOTP numeric value matches zero-padded string" {
  let secret = b"12345678901234567890"
  @test.assert_eq(hotp(secret, 0UL), 755224)
  @test.assert_eq(hotp_string(secret, 0UL), "755224")
}

///|
test "HOTP supports 8 digits (RFC 4226 Appendix D)" {
  let secret = b"12345678901234567890"
  @test.assert_eq(hotp_string(secret, 0UL, digits=8), "84755224")
  @test.assert_eq(hotp_string(secret, 1UL, digits=8), "94287082")
}
