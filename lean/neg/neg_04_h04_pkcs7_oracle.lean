/-
  Negative Control (H04 / CVE-2026-69247): MUST FAIL kernel type-checking (exit code 1).
  Attempts to falsely prove the pre-v50.0.0 PKCS#7 decrypt model is oracle-free on W4.
-/
import PycaCryptoCodeCert.BugInjection.Historical.H04.Witness

open PycaCryptoCodeCert.BugInjection.Historical.H04

theorem neg_must_fail :
    buggyPkcs7DecryptCode false true true false = buggyPkcs7DecryptCode true true false false := by decide
