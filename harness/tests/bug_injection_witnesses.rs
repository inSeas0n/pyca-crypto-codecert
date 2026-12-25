#![forbid(unsafe_code)]

//! Deterministic BugInjection witness tests (`H01`–`H06`, `M01`–`M02`).
//! Every witness passes on clean `pyca/cryptography@51.0.1` and panics with its exact
//! canonical `WITNESS_*` token when the corresponding patch in `patches/*.diff` is applied
//! inside an isolated `TemporaryDirectory()`.

use std::panic::{catch_unwind, AssertUnwindSafe};

use cryptography_x509_verification::types::{DNSConstraint, DNSPattern};
use pyca_crypto_codecert_harness::{buf_extracted, ec_extracted, pkcs7_extracted, x509_live};

fn run_witness(token: &str, f: impl FnOnce()) {
    let res = catch_unwind(AssertUnwindSafe(f));
    if let Err(payload) = res {
        let msg = if let Some(s) = payload.downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = payload.downcast_ref::<String>() {
            s.clone()
        } else {
            "non-string panic payload".to_string()
        };
        panic!("{token}: {msg}");
    }
}

#[test]
fn test_witness_h01() {
    run_witness("WITNESS_H01_X509_WILDCARD_PERMITTED_ESCAPE", || {
        let c = DNSConstraint::new("foo.example.com").unwrap();
        let pat = DNSPattern::new("*.example.com").unwrap();
        let mut violations = Vec::new();
        if c.permits(&pat) {
            violations.push("DNSConstraint::permits(foo.example.com) erroneously admitted *.example.com");
        }
        if x509_live::verify_name_constraints_live(Some("foo.example.com"), None, "*.example.com").is_ok() {
            violations.push("verify() erroneously accepted *.example.com under permitted foo.example.com");
        }
        assert!(violations.is_empty(), "H01 violation(s): {}", violations.join("; "));
    });
}

#[test]
fn test_witness_h02() {
    run_witness("WITNESS_H02_X509_WILDCARD_EXCLUDED_PEER_BYPASS", || {
        let c = DNSConstraint::new("bar.example.com").unwrap();
        let pat = DNSPattern::new("*.example.com").unwrap();
        let mut violations = Vec::new();
        if !c.excludes(&pat) {
            violations.push("DNSConstraint::excludes(bar.example.com) missed wildcard *.example.com");
        }
        if x509_live::verify_name_constraints_live(None, Some("bar.example.com"), "*.example.com").is_ok() {
            violations.push("verify() erroneously admitted *.example.com despite excluded bar.example.com");
        }
        assert!(violations.is_empty(), "H02 violation(s): {}", violations.join("; "));
    });
}

#[test]
fn test_witness_h03() {
    run_witness("WITNESS_H03_X509_DUP_INTERMEDIATE_BUDGET_DOS", || {
        let (calls, err) = x509_live::run_duplicate_intermediate_loop(2, 10);
        let mut violations = Vec::new();
        if calls > 128 {
            violations.push(format!("signature verification calls exploded to {calls} > 128"));
        }
        if !err.contains("Exceeded maximum signature check limit") {
            violations.push(format!("expected FatalError signature limit, got: {err}"));
        }
        assert!(violations.is_empty(), "H03 violation(s): {}", violations.join("; "));
    });
}

#[test]
fn test_witness_h04() {
    run_witness("WITNESS_H04_PKCS7_BLEICHENBACHER_ORACLE", || {
        let code_bad_rsa = pkcs7_extracted::evaluate_pkcs7_observable_code(false, true, true, false, 16);
        let code_bad_len = pkcs7_extracted::evaluate_pkcs7_observable_code(true, false, true, false, 16);
        let code_bad_sym = pkcs7_extracted::evaluate_pkcs7_observable_code(true, true, false, false, 16);
        let code_caller = pkcs7_extracted::evaluate_pkcs7_observable_code(false, false, false, true, 16);
        let mut violations = Vec::new();
        if code_bad_rsa != 1 || code_bad_len != 1 || code_bad_sym != 1 {
            violations.push(format!(
                "Bleichenbacher oracle leaked distinct failure codes: rsa={code_bad_rsa}, len={code_bad_len}, sym={code_bad_sym}"
            ));
        }
        if code_bad_rsa != code_bad_sym || code_bad_len != code_bad_sym {
            violations.push("attacker-controlled PKCS#7 errors are distinguishable".to_string());
        }
        if code_caller != 2 {
            violations.push(format!("caller TypeError swallowed (got {code_caller})"));
        }
        assert!(violations.is_empty(), "H04 violation(s): {}", violations.join("; "));
    });
}

#[test]
fn test_witness_h05() {
    run_witness("WITNESS_H05_ECC_SECT_SMALL_SUBGROUP", || {
        let mut violations = Vec::new();
        if ec_extracted::try_load_ec_public_key(2, false, true, "sect233r1") {
            violations.push("ECPublicKey::new accepted cofactor-2 SECT curve without subgroup check");
        }
        if ec_extracted::try_load_ec_public_key(4, false, true, "sect233k1") {
            violations.push("ECPublicKey::new accepted cofactor-4 SECT curve without subgroup check");
        }
        if !ec_extracted::try_load_ec_public_key(1, false, true, "secp256r1") {
            violations.push("ECPublicKey::new erroneously rejected valid cofactor-1 SECP256R1 key");
        }
        assert!(violations.is_empty(), "H05 violation(s): {}", violations.join("; "));
    });
}

#[test]
fn test_witness_h06() {
    run_witness("WITNESS_H06_FFI_NONCONTIGUOUS_BUFFER_OOB", || {
        let mut violations = Vec::new();
        if buf_extracted::eval_extract_buffer_guard(false, false, true, 1, 1, 0, 16, 16).is_ok() {
            violations.push("_extract_buffer_length accepted reversed non-contiguous buffer buf[::-1]");
        }
        if buf_extracted::eval_extract_buffer_guard(false, false, false, 2, 1, 0, 8, 16).is_ok() {
            violations.push("_extract_buffer_length accepted strided non-contiguous buffer buf[::2]");
        }
        assert!(violations.is_empty(), "H06 violation(s): {}", violations.join("; "));
    });
}

#[test]
fn test_witness_m01() {
    run_witness("WITNESS_M01_RFC5280_EXCLUDED_OVERRIDE_BYPASS", || {
        let mut violations = Vec::new();
        if x509_live::verify_name_constraints_live(
            Some("example.com"),
            Some("bar.example.com"),
            "bar.example.com",
        )
        .is_ok()
        {
            violations.push("verify() let permitted example.com override excluded bar.example.com");
        }
        if x509_live::verify_name_constraints_live(
            Some("example.com"),
            Some("bar.example.com"),
            "*.example.com",
        )
        .is_ok()
        {
            violations.push("verify() let permitted example.com override excluded bar.example.com on wildcard");
        }
        assert!(violations.is_empty(), "M01 violation(s): {}", violations.join("; "));
    });
}

#[test]
fn test_witness_m02() {
    run_witness("WITNESS_M02_FFI_PARTIAL_OVERLAP_ALIASING", || {
        let mut violations = Vec::new();
        if buf_extracted::eval_check_no_overlap(0, 16, 4, 16, 64).is_ok() {
            violations.push("check_no_overlap accepted partially overlapping spans [0,16) and [4,20)");
        }
        if buf_extracted::eval_check_no_overlap(4, 16, 0, 16, 64).is_ok() {
            violations.push("check_no_overlap accepted partially overlapping spans [4,20) and [0,16)");
        }
        assert!(violations.is_empty(), "M02 violation(s): {}", violations.join("; "));
    });
}
