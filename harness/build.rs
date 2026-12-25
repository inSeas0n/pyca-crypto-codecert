#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn read_lf(path: &Path) -> String {
    let raw = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read upstream file {}: {e}", path.display()));
    raw.replace("\r\n", "\n")
}

fn find_unique(haystack: &str, needle: &str, label: &str) -> usize {
    let matches: Vec<usize> = haystack.match_indices(needle).map(|(i, _)| i).collect();
    assert_eq!(
        matches.len(),
        1,
        "build.rs anchor `{label}` must match uniquely (found {} matches)",
        matches.len()
    );
    matches[0]
}

fn extract_between(src: &str, start_anchor: &str, end_anchor: &str, label: &str) -> String {
    let start = find_unique(src, start_anchor, &format!("{label}:start"));
    let rest = &src[start..];
    let end_rel = find_unique(rest, end_anchor, &format!("{label}:end"));
    rest[..end_rel].to_string()
}

fn main() {
    println!("cargo:rerun-if-env-changed=PYCA_CRYPTO_CODECERT_REBUILD_NONCE");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let upstream_rust = manifest_dir.join("../third_party/cryptography/src/rust/src");

    let pkcs7_path = upstream_rust.join("pkcs7.rs");
    let ec_path = upstream_rust.join("backend/ec.rs");
    let buf_path = upstream_rust.join("buf.rs");

    for p in [&pkcs7_path, &ec_path, &buf_path] {
        println!("cargo:rerun-if-changed={}", p.display());
    }

    // 1. Extract H04 verbatim RFC 3218 key-unwrap block from src/rust/src/pkcs7.rs
    let pkcs7_src = read_lf(&pkcs7_path);
    let pkcs7_block = extract_between(
        &pkcs7_src,
        "// Unwrap the content encryption key.",
        "let algorithm = algorithm_type.get(py)?.call1((key,))?;",
        "H04_pkcs7_unwrap",
    );
    let pkcs7_wrapped = format!(
        "pub fn extracted_pkcs7_unwrap_key(\n    py: pyo3::Python<'_>,\n    private_key: &MockPrivateKey,\n    recipient_info: &MockRecipientInfo<'_>,\n    key_size: usize,\n) -> CryptographyResult<MockPyBytes> {{\n{}\n    Ok(key)\n}}\n",
        pkcs7_block
    );
    fs::write(out_dir.join("extracted_pkcs7_h04.rs"), pkcs7_wrapped)
        .expect("write extracted_pkcs7_h04.rs");

    // 2. Extract H05 verbatim ECPublicKey::new block from src/rust/src/backend/ec.rs
    let ec_src = read_lf(&ec_path);
    let ec_block = extract_between(
        &ec_src,
        "impl ECPublicKey {\n    fn new(",
        "#[pyo3::pymethods]\nimpl ECPublicKey {",
        "H05_ec_public_key_new",
    );
    fs::write(out_dir.join("extracted_ec_h05.rs"), ec_block)
        .expect("write extracted_ec_h05.rs");

    // 3. Extract H06 verbatim _extract_buffer_length (Py_3_11) from src/rust/src/buf.rs
    let buf_src = read_lf(&buf_path);
    let buf_extract_block = extract_between(
        &buf_src,
        "fn _extract_buffer_length(",
        "#[cfg(not(Py_3_11))]\nfn _extract_buffer_length<'p>(",
        "H06_buf_extract",
    );
    fs::write(out_dir.join("extracted_buf_h06.rs"), buf_extract_block)
        .expect("write extracted_buf_h06.rs");

    // 4. Extract M02 verbatim check_no_overlap from src/rust/src/buf.rs
    let overlap_start = find_unique(
        &buf_src,
        "pub(crate) fn check_no_overlap(",
        "M02_check_no_overlap:start",
    );
    let overlap_block = buf_src[overlap_start..].to_string();
    fs::write(out_dir.join("extracted_buf_m02.rs"), overlap_block)
        .expect("write extracted_buf_m02.rs");
}
