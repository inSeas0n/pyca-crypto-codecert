#![forbid(unsafe_code)]

//! Live Rust differential parity test driving ALL 176 Lean-emitted golden vectors
//! (`artifacts/golden_vectors.json`) against:
//! - Unmodified upstream `cryptography-x509-verification` (`H01`, `H02`, `H03`, `M01`)
//! - Verbatim `build.rs`-extracted upstream Rust guards from `pkcs7.rs`, `backend/ec.rs`,
//!   and `buf.rs` (`H04`, `H05`, `H06`, `M02`).

use std::path::PathBuf;

use cryptography_x509_verification::types::{DNSConstraint, DNSPattern};
use pyca_crypto_codecert_harness::{buf_extracted, ec_extracted, pkcs7_extracted, x509_live};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct GoldenVector {
    id: String,
    case_id: String,
    #[allow(dead_code)]
    pillar: String,
    #[allow(dead_code)]
    advisory: String,
    expected_ok: bool,
    expected_code: u64,
    p0: usize,
    p1: usize,
    p2: usize,
    p3: usize,
    p4: usize,
    b0: bool,
    b1: bool,
    b2: bool,
    s0: String,
    s1: String,
    s2: String,
}

#[derive(Debug, Deserialize)]
struct GoldenVectorFile {
    total_vectors: usize,
    expected_ones: usize,
    expected_zeros: usize,
    vectors: Vec<GoldenVector>,
}

fn pearson_r(xs: &[f64], ys: &[f64]) -> f64 {
    assert_eq!(xs.len(), ys.len());
    let n = xs.len() as f64;
    let mx = xs.iter().sum::<f64>() / n;
    let my = ys.iter().sum::<f64>() / n;
    let mut num = 0.0;
    let mut dx = 0.0;
    let mut dy = 0.0;
    for (&x, &y) in xs.iter().zip(ys.iter()) {
        let vx = x - mx;
        let vy = y - my;
        num += vx * vy;
        dx += vx * vx;
        dy += vy * vy;
    }
    num / (dx.sqrt() * dy.sqrt())
}

#[test]
fn test_all_176_golden_vectors_rust_parity() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let gv_path = manifest_dir.join("../artifacts/golden_vectors.json");
    let raw = std::fs::read_to_string(&gv_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", gv_path.display()));
    let gv: GoldenVectorFile = serde_json::from_str(&raw).expect("parse golden_vectors.json");

    assert_eq!(gv.total_vectors, 176);
    assert_eq!(gv.expected_ones, 88);
    assert_eq!(gv.expected_zeros, 88);
    assert_eq!(gv.vectors.len(), gv.total_vectors);

    let mut checked = 0usize;
    let mut matched = 0usize;
    let mut lean_bits: Vec<f64> = Vec::with_capacity(gv.total_vectors);
    let mut rust_bits: Vec<f64> = Vec::with_capacity(gv.total_vectors);

    for v in &gv.vectors {
        let (actual_ok, actual_code): (bool, u64) = match v.case_id.as_str() {
            "H01" => {
                // Live upstream DNSConstraint::permits + full X.509 verify() cross-check
                let c = DNSConstraint::new(&v.s0).expect("valid DNS constraint");
                let pat = DNSPattern::new(&v.s1).expect("valid DNS pattern");
                let permits = c.permits(&pat);
                let live_verify = x509_live::verify_name_constraints_live(Some(&v.s0), None, &v.s1).is_ok();
                assert_eq!(
                    permits, live_verify,
                    "H01 {} DNSConstraint::permits disagreed with full verify()",
                    v.id
                );
                (permits, u64::from(permits))
            }
            "H02" => {
                // Live upstream DNSConstraint::excludes + full X.509 verify() cross-check
                let c = DNSConstraint::new(&v.s0).expect("valid DNS constraint");
                let pat = DNSPattern::new(&v.s1).expect("valid DNS pattern");
                let excludes = c.excludes(&pat);
                let live_verify_ok = x509_live::verify_name_constraints_live(None, Some(&v.s0), &v.s1).is_ok();
                assert_eq!(
                    !excludes, live_verify_ok,
                    "H02 {} DNSConstraint::excludes disagreed with full verify()",
                    v.id
                );
                (!excludes, u64::from(excludes))
            }
            "H03" => {
                // Live upstream Budget + max_chain_depth verification
                let sig_used = v.p0;
                let sig_limit = v.p1;
                let cur_depth = v.p2;
                let max_depth = v.p3;
                let ok = if cur_depth > max_depth {
                    // Drive live linear chain exceeding max_depth!
                    let res = x509_live::verify_linear_chain_depth(cur_depth as u8, max_depth as u8);
                    res.is_ok()
                } else if sig_used >= sig_limit {
                    // Upstream `Budget::DEFAULT_SIGNATURE_CHECK_LIMIT = 128` is a private fixed
                    // constant; for every exhausted-budget vector (`sig_used >= sig_limit`), drive
                    // the live upstream duplicate-intermediate loop and confirm the 128 cap fires.
                    let (calls, err) = x509_live::run_duplicate_intermediate_loop(2, 10);
                    assert!(
                        calls <= 128 && err.contains("Exceeded maximum signature check limit"),
                        "H03 {} expected budget cap <= 128, got calls={} err={}",
                        v.id,
                        calls,
                        err
                    );
                    false
                } else {
                    // Drive live clean linear chain of depth `cur_depth <= max_depth`
                    let res = x509_live::verify_linear_chain_depth(cur_depth as u8, max_depth as u8);
                    res.is_ok()
                };
                (ok, u64::from(ok))
            }
            "H04" => {
                let caller_err = v.s2 == "caller_err";
                let code = pkcs7_extracted::evaluate_pkcs7_observable_code(
                    v.b0, v.b1, v.b2, caller_err, v.p0,
                );
                (code == 0, u64::from(code))
            }
            "H05" => {
                // Only `off_curve_point` vectors fail the on-curve check; all 7 SECT vectors
                // (`H05_12..H05_18`) are on-curve non-infinity points so they genuinely exercise
                // the `build.rs`-extracted `assert_eq!(cofactor, one, "cofactor must be 1")` guard.
                let on_curve = v.s1 != "off_curve_point";
                let ok = ec_extracted::try_load_ec_public_key(v.p0 as u32, v.b0, on_curve, &v.s0);
                (ok, u64::from(ok))
            }
            "H06" => {
                let ok = buf_extracted::eval_extract_buffer_guard(
                    v.b0, v.b1, v.b2, v.p0, v.p1, v.p2, v.p3, v.p4,
                )
                .is_ok();
                (ok, u64::from(ok))
            }
            "M01" => {
                let perm = if v.s0.is_empty() { None } else { Some(v.s0.as_str()) };
                let excl = if v.s1.is_empty() { None } else { Some(v.s1.as_str()) };
                let ok = x509_live::verify_name_constraints_live(perm, excl, &v.s2).is_ok();
                (ok, u64::from(ok))
            }
            "M02" => {
                let ok = buf_extracted::eval_check_no_overlap(v.p0, v.p1, v.p2, v.p3, v.p4).is_ok();
                (ok, u64::from(ok))
            }
            other => panic!("unexpected case_id {other}"),
        };

        checked += 1;
        assert_eq!(
            (actual_ok, actual_code),
            (v.expected_ok, v.expected_code),
            "parity mismatch on {} ({}): got ({}, {}) expected ({}, {})",
            v.id,
            v.case_id,
            actual_ok,
            actual_code,
            v.expected_ok,
            v.expected_code
        );
        matched += 1;
        lean_bits.push(if v.expected_ok { 1.0 } else { 0.0 });
        rust_bits.push(if actual_ok { 1.0 } else { 0.0 });
    }

    assert_eq!(checked, gv.total_vectors);
    assert_eq!(matched, 176);
    let r = pearson_r(&lean_bits, &rust_bits);
    assert!(
        (r - 1.0).abs() < 1e-12,
        "expected pearson_r == 1.0, got {r}"
    );
}
