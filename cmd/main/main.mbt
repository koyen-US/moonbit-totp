// Command-line example: generate a TOTP/HOTP code from an otpauth:// URI.
//
// Usage:
//   moon run cmd/main -- <otpauth:// URI> [unix_timestamp_seconds]
//   moon run cmd/main -- --help
//
// If the timestamp is omitted, the current system time (seconds) is used.
// The library itself never reads the clock; this CLI passes a timestamp in,
// keeping the core deterministic and testable.

///|
/// Parse a non-negative decimal integer into UInt64; None on empty or
/// non-digit input.
fn parse_u64(s : StringView) -> UInt64? {
  let units = s.code_units()
  if units.length() == 0 {
    return None
  }
  let mut n = 0UL
  for i = 0; i < units.length(); i = i + 1 {
    let c = units.unsafe_get(i).to_int()
    if c < 48 || c > 57 {
      return None
    }
    n = n * 10UL + (c - 48).to_uint64()
  }
  Some(n)
}

///|
fn print_usage() -> Unit {
  println("moonbit-totp: generate a TOTP/HOTP code from an otpauth:// URI.")
  println("")
  println("Usage:")
  println("  moon run cmd/main -- <otpauth:// URI> [unix_timestamp_seconds]")
  println("")
  println("Options:")
  println("  -h, --help   Show this help message and exit.")
  println("")
  println("The optional timestamp is Unix time in seconds. Without it, the CLI")
  println("uses the current system time; the library itself does not read it.")
}

///|
fn main {
  let args = @env.args()
  match args.get(1) {
    Some(flag) =>
      if flag == "--help" || flag == "-h" {
        print_usage()
        @env.exit(0)
      }
    None => ()
  }

  let uri = match args.get(1) {
    Some(u) => u
    None => {
      print_usage()
      @env.exit(1)
    }
  }

  let timestamp = match args.get(2) {
    Some(raw) =>
      match parse_u64(raw) {
        Some(t) => t
        None => {
          println(
            "error: invalid timestamp '\{raw}': expected a non-negative integer in seconds",
          )
          @env.exit(1)
        }
      }
    None => @env.now() / 1000UL
  }

  let config = @lib.parse_otpauth(uri) catch {
    _ => {
      println(
        "error: invalid otpauth URI: check scheme, secret, digits, period, counter, and algorithm (SHA-1 only)",
      )
      @env.exit(1)
    }
  }

  let code = match config.kind {
    Totp =>
      @lib.totp_string(
        config.secret,
        timestamp,
        digits=config.digits,
        period=config.period,
      )
    Hotp =>
      @lib.hotp_string(config.secret, config.counter, digits=config.digits)
  }

  match config.issuer {
    Some(issuer) => println("\{issuer} (\{config.label})")
    None => println(config.label)
  }
  println("code: \{code}")
}
