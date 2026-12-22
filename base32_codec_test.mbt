// Base32 encode/decode tests. RFC 4648 section 10 vectors plus round trips.

///|
test "encode RFC 4648 section 10 standard vectors" {
  let cases = [
    (b"f", "MY======"),
    (b"fo", "MZXQ===="),
    (b"foo", "MZXW6==="),
    (b"foob", "MZXW6YQ="),
    (b"fooba", "MZXW6YTB"),
    (b"foobar", "MZXW6YTBOI======"),
  ]
  for i = 0; i < cases.length(); i = i + 1 {
    let (bytes, expected) = cases[i]
    @test.assert_eq(encode_base32_secret(bytes), expected)
  }
}

///|
test "decode then encode round trips to the padded RFC secret" {
  let secrets = [
    "MY======", "MZXQ====", "MZXW6===", "MZXW6YQ=", "MZXW6YTB", "MZXW6YTBOI======",
    "JBSWY3DPEHPK3PXP",
  ]
  for i = 0; i < secrets.length(); i = i + 1 {
    let decoded = decode_base32_secret(secrets[i])
    @test.assert_eq(encode_base32_secret(decoded), secrets[i])
  }
}

///|
test "encode then decode round trips back to the original bytes" {
  let cases = [b"", b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"]
  for i = 0; i < cases.length(); i = i + 1 {
    let encoded = encode_base32_secret(cases[i])
    @test.assert_eq(decode_base32_secret(encoded), cases[i])
  }
}
