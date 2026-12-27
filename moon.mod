// Learn more about moon.mod configuration:
// https://docs.moonbitlang.com/en/latest/toolchain/moon/module.html
//
// To add a dependency, run this command in your terminal:
//   moon add moonbitlang/x
//
// Or manually declare it in `import`, for example:
// import {
//   "moonbitlang/x@0.4.6",
// }

name = "koyen-US/moonbit-totp"

version = "0.1.0"

readme = "README.mbt.md"

repository = "https://github.com/koyen-US/moonbit-totp"

license = "MIT"

keywords = [ "totp", "hotp", "otp", "rfc4226", "rfc6238", "base32", "otpauth" ]

preferred_target = "wasm"

description = "TOTP/HOTP one-time password library: RFC 4226 HOTP, RFC 6238 TOTP, RFC 4648 Base32 codec, code verification and otpauth:// URI support."
