// Verify tests for HOTP/TOTP code checking with tolerance windows.

///|
test "HOTP accepts matching counter and rejects mismatched counter outside window" {
  let secret = b"12345678901234567890"
  // RFC 4226 Appendix D: counter 2 -> 359152, counter 0 -> 755224.
  assert_true(verify_hotp(secret, "359152", 2UL, window=0UL))
  assert_true(verify_hotp(secret, "755224", 2UL, window=2UL))
  assert_true(!verify_hotp(secret, "755224", 2UL, window=1UL))
}

///|
test "HOTP rejects code with wrong digit count" {
  let secret = b"12345678901234567890"
  assert_true(!verify_hotp(secret, "35915", 2UL)) // 5 digits
  assert_true(!verify_hotp(secret, "3591520", 2UL)) // 7 digits
}

///|
test "TOTP matches current step and adjacent step within window" {
  let secret = b"12345678901234567890"
  let ts = 1111111109UL
  assert_true(verify_totp(secret, "081804", ts, window=0UL))
  let next = totp_string(secret, ts + 30UL)
  assert_true(verify_totp(secret, next, ts, window=1UL))
  assert_true(!verify_totp(secret, next, ts, window=0UL))
  let far = totp_string(secret, ts + 60UL)
  assert_true(!verify_totp(secret, far, ts, window=1UL))
}

///|
test "TOTP rejects code with wrong digit count" {
  let secret = b"12345678901234567890"
  let ts = 1111111109UL
  assert_true(!verify_totp(secret, "81804", ts))
  assert_true(!verify_totp(secret, "0081804", ts))
}
