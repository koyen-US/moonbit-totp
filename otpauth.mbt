// otpauth:// URI parsing (Google Authenticator key URI, RFC 6238 / RFC 4226).
//
// Parses otpauth://totp/... and otpauth://hotp/... links into a structured
// config. Only SHA-1 is supported for code generation; SHA-256 and SHA-512
// are rejected explicitly instead of being silently ignored or pretending
// to compute.

///|
/// The OTP type encoded in an otpauth:// URI.
#derive(Eq, @debug.Debug)
pub(all) enum OtpAuthKind {
  Totp
  Hotp
}

///|
/// Parsed otpauth:// configuration.
pub struct OtpAuthConfig {
  kind : OtpAuthKind
  label : String // account part of the label (after the optional issuer: prefix)
  issuer : String? // issuer from the label prefix or the issuer query parameter
  secret : Bytes // raw decoded secret bytes
  algorithm : String // always "SHA1" after parsing
  digits : Int32 // 6, 7 or 8
  period : UInt64 // TOTP period in seconds (default 30)
  counter : UInt64 // HOTP moving factor (0 for TOTP)
}

///|
/// Errors raised while parsing an otpauth:// URI.
pub suberror OtpAuthError {
  InvalidScheme(StringView)
  InvalidType(StringView)
  MissingSecret
  InvalidAlgorithm(StringView)
  InvalidDigits(StringView)
  InvalidPeriod(StringView)
  InvalidCounter(StringView)
  MalformedQuery(StringView)
  InvalidSecret(StringView)
}

///|
pub impl Show for OtpAuthError with fn output(_self, logger) {
  logger <+ "otpauth: invalid otpauth URI"
}

///|
/// Parse a non-negative decimal integer into Int; returns None on empty or
/// non-digit input.
fn parse_decimal(s : StringView) -> Int32? {
  if s.is_empty() {
    return None
  }
  let mut n = 0
  for ch in s {
    let c = ch.to_int()
    if c < 48 || c > 57 {
      return None
    }
    n = n * 10 + (c - 48)
  }
  Some(n)
}

///|
/// Parse a non-negative decimal integer into UInt64; returns None on empty or
/// non-digit input.
fn parse_uint64_decimal(s : StringView) -> UInt64? {
  if s.is_empty() {
    return None
  }
  let mut n = 0UL
  for ch in s {
    let c = ch.to_int()
    if c < 48 || c > 57 {
      return None
    }
    n = n * 10UL + (c - 48).to_uint64()
  }
  Some(n)
}

///|
/// Parse an otpauth:// URI into an OtpAuthConfig.
///
/// Accepted form:
///   otpauth://totp/Issuer:account?secret=BASE32&issuer=Issuer&algorithm=SHA1&digits=6&period=30
///   otpauth://hotp/Issuer:account?secret=BASE32&counter=0
///
/// Raises OtpAuthError for a wrong scheme/type, missing or malformed secret,
/// unsupported algorithm (SHA256/SHA512), invalid digits/period/counter, or
/// malformed query pairs.
pub fn parse_otpauth(uri : StringView) -> OtpAuthConfig raise OtpAuthError {
  let trimmed = uri.trim()
  let (scheme, rest) = match trimmed.split_once("://") {
    Some(pair) => pair
    None => raise OtpAuthError::InvalidScheme(uri)
  }
  if scheme.to_lower() != "otpauth" {
    raise OtpAuthError::InvalidScheme(scheme)
  }

  let (path, query) = match rest.split_once("?") {
    Some(pair) => pair
    None => (rest, "")
  }
  let (type_str, label_raw) = match path.split_once("/") {
    Some(pair) => pair
    None => raise OtpAuthError::InvalidType(path)
  }
  let kind = match type_str.to_lower() {
    "totp" => OtpAuthKind::Totp
    "hotp" => OtpAuthKind::Hotp
    _ => raise OtpAuthError::InvalidType(type_str)
  }

  // Decode the label and split the optional "issuer:account" prefix.
  let label = @percent.decode(label_raw) catch {
    _ => raise OtpAuthError::MalformedQuery(label_raw)
  }
  let (label_issuer, account) = match label.split_once(":") {
    Some((iss, acc)) => (Some(iss.to_owned()), acc.to_owned())
    None => (None, label)
  }

  // Parse query parameters.
  let mut secret_raw : String? = None
  let mut issuer_q : String? = None
  let mut algorithm = "SHA1"
  let mut digits = 6
  let mut period = 30UL
  let mut counter = 0UL
  let mut has_counter = false
  for pair in query.split("&") {
    if pair.is_empty() {
      continue
    }
    let (key, value) = match pair.split_once("=") {
      Some(p) => p
      None => raise OtpAuthError::MalformedQuery(pair)
    }
    let k = @percent.decode(key) catch {
      _ => raise OtpAuthError::MalformedQuery(key)
    }
    let v = @percent.decode(value) catch {
      _ => raise OtpAuthError::MalformedQuery(value)
    }
    match k {
      "secret" => secret_raw = Some(v)
      "issuer" => issuer_q = Some(v)
      "algorithm" => algorithm = v
      "digits" =>
        match parse_decimal(v) {
          Some(d) if d == 6 || d == 7 || d == 8 => digits = d
          _ => raise OtpAuthError::InvalidDigits(v)
        }
      "period" =>
        match parse_uint64_decimal(v) {
          Some(p) if p > 0 => period = p
          _ => raise OtpAuthError::InvalidPeriod(v)
        }
      "counter" =>
        match parse_uint64_decimal(v) {
          Some(c) => {
            counter = c
            has_counter = true
          }
          None => raise OtpAuthError::InvalidCounter(v)
        }
      _ => ()
    }
  }

  let secret_text = match secret_raw {
    Some(s) => s
    None => raise OtpAuthError::MissingSecret
  }
  let secret = decode_base32_secret(secret_text) catch {
    _ => raise OtpAuthError::InvalidSecret(secret_text)
  }

  // Only SHA-1 is implemented; reject SHA-256/SHA-512 explicitly.
  match algorithm.to_lower() {
    "sha1" => ()
    "sha256" => raise OtpAuthError::InvalidAlgorithm(algorithm)
    "sha512" => raise OtpAuthError::InvalidAlgorithm(algorithm)
    _ => raise OtpAuthError::InvalidAlgorithm(algorithm)
  }

  if kind == OtpAuthKind::Hotp && !has_counter {
    raise OtpAuthError::InvalidCounter("missing")
  }

  let issuer = match issuer_q {
    Some(i) => Some(i)
    None => label_issuer
  }

  OtpAuthConfig::{
    kind,
    label: account,
    issuer,
    secret,
    algorithm: "SHA1",
    digits,
    period,
    counter,
  }
}

///|
/// Build an `otpauth://` URI from a parsed `OtpAuthConfig`.
///
/// The generated URI uses the standard key-URI layout:
/// `otpauth://<totp|hotp>/<issuer>:<account>?secret=...&issuer=...&algorithm=SHA1&digits=...`
/// TOTP appends `period`; HOTP appends `counter`. Issuer and account are
/// percent-encoded so the URI parses back to the same configuration.
pub fn build_otpauth_uri(config : OtpAuthConfig) -> String {
  let kind = match config.kind {
    Totp => "totp"
    Hotp => "hotp"
  }
  let account = match config.issuer {
    Some(issuer) =>
      "\{@percent.encode(issuer)}:\{@percent.encode(config.label)}"
    None => @percent.encode(config.label)
  }
  let secret = encode_base32_secret(config.secret)
  let mut query = "secret=\{@percent.encode(secret)}"
  match config.issuer {
    Some(issuer) => query = query + "&issuer=\{@percent.encode(issuer)}"
    None => ()
  }
  query = query + "&algorithm=SHA1"
  let digits = config.digits.to_string()
  query = query + "&digits=\{digits}"
  match config.kind {
    Totp => {
      let period = config.period.to_string()
      query = query + "&period=\{period}"
    }
    Hotp => {
      let counter = config.counter.to_string()
      query = query + "&counter=\{counter}"
    }
  }
  "otpauth://\{kind}/\{account}?\{query}"
}
