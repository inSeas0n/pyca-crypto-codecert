/-
  PycaCryptoCodeCert.BugInjection.Historical.H04.Witness — Unpatched Model (CVE-2026-69247)
  Models pre-v50.0.0 `decrypt_der` (`src/rust/src/pkcs7.rs`): propagates distinct errors for
  RSA PKCS#1 v1.5 unwrap failure (`1`), wrong CEK byte length (`3`), and CBC unpad failure (`4`),
  creating a Bleichenbacher padding oracle (`W4`).
-/
namespace PycaCryptoCodeCert.BugInjection.Historical.H04

/-- Reverted `pkcs7DecryptUniformCode` (`pkcs7.rs` prior to v50.0.0): exposes distinct
    error tokens across RSA unwrap, key-length mismatch, and symmetric unpadding failures. -/
def buggyPkcs7DecryptCode (rsaUnwrapOk keyLenOk symUnpadOk callerTypeErr : Bool) : Nat :=
  if callerTypeErr then 2
  else if !rsaUnwrapOk then 1
  else if !keyLenOk then 3
  else if !symUnpadOk then 4
  else 0

end PycaCryptoCodeCert.BugInjection.Historical.H04
