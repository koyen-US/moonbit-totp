// Blackbox tests for otpauth:// URI parsing.

///|
test "otpauth totp URI parses all fields" {
  let uri = "otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA1&digits=6&period=30"
  let cfg = parse_otpauth(uri)
  @test.assert_eq(cfg.kind, OtpAuthKind::Totp)
  @test.assert_eq(cfg.label, "alice@google.com")
  @test.assert_eq(cfg.issuer, Some("Example"))
  @test.assert_eq(cfg.algorithm, "SHA1")
  @test.assert_eq(cfg.digits, 6)
  @test.assert_eq(cfg.period, 30UL)
  @test.assert_eq(cfg.counter, 0UL)
  // JBSWY3DPEHPK3PXP decodes to 10 raw bytes.
  @test.assert_eq(cfg.secret.length(), 10)
}

///|
test "otpauth hotp URI uses defaults and counter" {
  let uri = "otpauth://hotp/MyApp:bob?secret=JBSWY3DPEHPK3PXP&counter=0"
  let cfg = parse_otpauth(uri)
  @test.assert_eq(cfg.kind, OtpAuthKind::Hotp)
  @test.assert_eq(cfg.label, "bob")
  @test.assert_eq(cfg.issuer, Some("MyApp"))
  @test.assert_eq(cfg.digits, 6)
  @test.assert_eq(cfg.period, 30UL)
  @test.assert_eq(cfg.counter, 0UL)
}

///|
test "otpauth label percent-decoding and issuer prefix" {
  let uri = "otpauth://totp/My%20App:alice%40example.com?secret=JBSWY3DPEHPK3PXP"
  let cfg = parse_otpauth(uri)
  @test.assert_eq(cfg.issuer, Some("My App"))
  @test.assert_eq(cfg.label, "alice@example.com")
}

///|
test "otpauth query issuer overrides label prefix" {
  let uri = "otpauth://totp/OldIssuer:alice?secret=JBSWY3DPEHPK3PXP&issuer=NewIssuer"
  let cfg = parse_otpauth(uri)
  @test.assert_eq(cfg.issuer, Some("NewIssuer"))
}

///|
test "otpauth SHA256 is rejected" {
  @test.assert_raise(() => {
    parse_otpauth(
      "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256",
    )
  })
}

///|
test "otpauth SHA512 is rejected" {
  @test.assert_raise(() => {
    parse_otpauth(
      "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA512",
    )
  })
}

///|
test "otpauth unknown algorithm is rejected" {
  @test.assert_raise(() => {
    parse_otpauth(
      "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
    )
  })
}

///|
test "otpauth missing secret is rejected" {
  @test.assert_raise(() => {
    parse_otpauth("otpauth://totp/Example:alice?issuer=Example")
  })
}

///|
test "otpauth invalid digits are rejected" {
  @test.assert_raise(() => {
    parse_otpauth(
      "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&digits=5",
    )
  })
  @test.assert_raise(() => {
    parse_otpauth(
      "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&digits=abc",
    )
  })
}

///|
test "otpauth invalid period is rejected" {
  @test.assert_raise(() => {
    parse_otpauth(
      "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&period=0",
    )
  })
  @test.assert_raise(() => {
    parse_otpauth(
      "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&period=abc",
    )
  })
}

///|
test "otpauth hotp missing or bad counter is rejected" {
  @test.assert_raise(() => {
    parse_otpauth("otpauth://hotp/Example:alice?secret=JBSWY3DPEHPK3PXP")
  })
  @test.assert_raise(() => {
    parse_otpauth(
      "otpauth://hotp/Example:alice?secret=JBSWY3DPEHPK3PXP&counter=abc",
    )
  })
}

///|
test "otpauth wrong scheme and type are rejected" {
  @test.assert_raise(() => {
    parse_otpauth("https://totp/Example:alice?secret=JBSWY3DPEHPK3PXP")
  })
  @test.assert_raise(() => {
    parse_otpauth("otpauth://steam/Example:alice?secret=JBSWY3DPEHPK3PXP")
  })
}

///|
test "otpauth round-trip: parsed config generates RFC vector code" {
  // Base32 of ASCII "12345678901234567890" (RFC 6238 Appendix B secret).
  let uri = "otpauth://totp/Example:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example"
  let cfg = parse_otpauth(uri)
  @test.assert_eq(totp_string(cfg.secret, 1111111109UL), "081804")
}
