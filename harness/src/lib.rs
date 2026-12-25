#![forbid(unsafe_code)]

//! Safe pure-Rust verification harness (`#![forbid(unsafe_code)]`) for PycaCryptoCodeCert.
//!
//! - Direct-crate live execution: depends directly on unmodified upstream
//!   `cryptography-x509-verification` and `cryptography-x509` for Pillars P1, P2, and M01
//!   (`H01` CVE-2026-69248, `H02` CVE-2026-34073, `H03` CVE-2026-69249, `M01` RFC 5280 override).
//! - Verbatim `build.rs`-extracted upstream Rust execution: compiles the exact guard blocks
//!   extracted from `third_party/cryptography/src/rust/src/{pkcs7.rs, backend/ec.rs, buf.rs}`
//!   against pure-Rust trait shims for Pillars P3, P4, and M02 (`H04` CVE-2026-69247,
//!   `H05` CVE-2026-26007, `H06` CVE-2026-39892, `M02` `check_no_overlap`).

pub mod pkcs7_extracted {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum MockPyErr {
        ValueError(String),
        TypeError(String),
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct CryptographyError(pub MockPyErr);

    impl From<MockPyErr> for CryptographyError {
        fn from(e: MockPyErr) -> Self {
            Self(e)
        }
    }

    pub type CryptographyResult<T> = Result<T, CryptographyError>;

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct MockPyBytes(pub Vec<u8>);

    impl MockPyBytes {
        pub fn as_bytes(&self) -> &[u8] {
            &self.0
        }

        pub fn extract<T: FromMockBytes>(self) -> Result<T, MockPyErr> {
            T::from_mock(self)
        }
    }

    pub trait FromMockBytes: Sized {
        fn from_mock(b: MockPyBytes) -> Result<Self, MockPyErr>;
    }

    impl FromMockBytes for MockPyBytes {
        fn from_mock(b: MockPyBytes) -> Result<Self, MockPyErr> {
            Ok(b)
        }
    }

    pub mod pyo3 {
        use super::{MockPyBytes, MockPyErr};

        #[derive(Clone, Copy)]
        pub struct Python<'a>(pub std::marker::PhantomData<&'a ()>);

        pub mod types {
            pub type PyBytes = super::MockPyBytes;
        }

        pub type Bound<'a, T> = T;

        pub mod exceptions {
            use super::MockPyErr;

            pub struct PyValueError;
            impl PyValueError {
                pub fn new_err(msg: &str) -> MockPyErr {
                    MockPyErr::ValueError(msg.to_string())
                }
            }
        }

        impl MockPyErr {
            pub fn is_instance_of<T>(&self, _py: Python<'_>) -> bool {
                matches!(self, MockPyErr::ValueError(_))
            }
        }

        macro_rules! intern_macro {
            ($py:expr, $s:expr) => {
                $s
            };
        }
        pub(crate) use intern_macro as intern;
    }

    pub mod types {
        use super::{MockPyErr, pyo3};

        pub struct PaddingType;
        impl PaddingType {
            pub fn call0(&self) -> Result<(), MockPyErr> {
                Ok(())
            }
        }

        pub struct Pkcs1v15;
        impl Pkcs1v15 {
            pub fn get(&self, _py: pyo3::Python<'_>) -> Result<PaddingType, MockPyErr> {
                Ok(PaddingType)
            }
        }

        pub static PKCS1V15: Pkcs1v15 = Pkcs1v15;
    }

    pub mod backend {
        pub mod rand {
            use super::super::{MockPyBytes, MockPyErr, pyo3};

            pub fn get_rand_bytes(
                _py: pyo3::Python<'_>,
                size: usize,
            ) -> Result<MockPyBytes, MockPyErr> {
                Ok(MockPyBytes(vec![0xA5u8; size]))
            }
        }
    }

    pub struct MockRecipientInfo<'a> {
        pub encrypted_key: &'a [u8],
    }

    pub enum UnwrapBehavior {
        OkBytes(Vec<u8>),
        AttackerValueError(&'static str),
        CallerTypeError(&'static str),
    }

    pub struct MockPrivateKey {
        pub behavior: UnwrapBehavior,
    }

    impl MockPrivateKey {
        pub fn call_method1(
            &self,
            _name: &str,
            _args: (&[u8], &()),
        ) -> Result<MockPyBytes, MockPyErr> {
            match &self.behavior {
                UnwrapBehavior::OkBytes(v) => Ok(MockPyBytes(v.clone())),
                UnwrapBehavior::AttackerValueError(m) => Err(MockPyErr::ValueError((*m).to_string())),
                UnwrapBehavior::CallerTypeError(m) => Err(MockPyErr::TypeError((*m).to_string())),
            }
        }
    }

    // Bind `crate::backend::rand` resolution via root re-export.
    include!(concat!(env!("OUT_DIR"), "/extracted_pkcs7_h04.rs"));

    /// Evaluates the full RFC 3218 decryption observable code using the verbatim extracted
    /// `src/rust/src/pkcs7.rs` key-unwrap logic:
    /// - `0`: valid decrypt (`Ok(plaintext)`)
    /// - `1`: uniform `ValueError("Invalid padding bytes.")` from symmetric unpad
    /// - `2`: caller-side `TypeError`
    /// - `3`: distinct `ValueError` leaked directly from RSA unwrap / key-length mismatch (BUG!)
    pub fn evaluate_pkcs7_observable_code(
        rsa_unwrap_ok: bool,
        key_len_ok: bool,
        sym_unpad_ok: bool,
        caller_type_err: bool,
        key_size: usize,
    ) -> u8 {
        let py = pyo3::Python(std::marker::PhantomData);
        let behavior = if caller_type_err {
            UnwrapBehavior::CallerTypeError("TypeError for testing")
        } else if !rsa_unwrap_ok {
            UnwrapBehavior::AttackerValueError("Decryption failed.")
        } else if !key_len_ok {
            UnwrapBehavior::OkBytes(vec![0x42u8; key_size.saturating_sub(1)])
        } else {
            UnwrapBehavior::OkBytes(vec![0x11u8; key_size])
        };
        let priv_key = MockPrivateKey { behavior };
        let rec_buf = [0x00u8; 256];
        let rec_info = MockRecipientInfo {
            encrypted_key: &rec_buf,
        };
        match extracted_pkcs7_unwrap_key(py, &priv_key, &rec_info, key_size) {
            Err(CryptographyError(MockPyErr::TypeError(_))) => 2,
            Err(CryptographyError(MockPyErr::ValueError(_))) => 3,
            Ok(key) => {
                // Substituted random key (`0xA5`) never decrypts to valid padding on target ciphertext.
                let used_real_key = key.as_bytes().iter().all(|&b| b == 0x11);
                if used_real_key && sym_unpad_ok {
                    0
                } else {
                    1
                }
            }
        }
    }
}

// Re-export `backend` at crate root so verbatim `crate::backend::rand::get_rand_bytes` compiles.
pub use pkcs7_extracted::backend;

pub mod ec_extracted {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct CryptographyError(pub String);
    pub type CryptographyResult<T> = Result<T, CryptographyError>;

    pub mod pyo3 {
        #[derive(Clone, Debug)]
        pub struct Py<T>(pub T);
        #[derive(Clone, Debug)]
        pub struct PyAny(pub String);
    }

    pub mod openssl {
        use super::CryptographyError;

        pub mod bn {
            use super::CryptographyError;

            pub struct BigNumContext;
            impl BigNumContext {
                pub fn new() -> Result<Self, CryptographyError> {
                    Ok(Self)
                }
            }

            #[derive(Clone, Debug, PartialEq, Eq)]
            pub struct BigNum(pub u32);
            impl BigNum {
                pub fn new() -> Result<Self, CryptographyError> {
                    Ok(Self(0))
                }
                pub fn from_u32(v: u32) -> Result<Self, CryptographyError> {
                    Ok(Self(v))
                }
            }
        }

        pub mod ec {
            use super::{CryptographyError, bn};

            #[derive(Clone, Debug)]
            pub struct EcGroup {
                pub cofactor_val: u32,
            }
            impl EcGroup {
                pub fn cofactor(
                    &self,
                    out: &mut bn::BigNum,
                    _ctx: &mut bn::BigNumContext,
                ) -> Result<(), CryptographyError> {
                    out.0 = self.cofactor_val;
                    Ok(())
                }
            }

            #[derive(Clone, Debug)]
            pub struct EcKey {
                pub group: EcGroup,
                pub is_inf: bool,
                pub on_curve: bool,
            }
            impl EcKey {
                pub fn group(&self) -> &EcGroup {
                    &self.group
                }
            }
        }

        pub mod pkey {
            use super::{CryptographyError, ec};

            #[derive(Clone, Debug)]
            pub struct Public;

            #[derive(Clone, Debug)]
            pub struct PKey<T> {
                pub key: ec::EcKey,
                pub _marker: std::marker::PhantomData<T>,
            }
            impl PKey<Public> {
                pub fn ec_key(&self) -> Result<ec::EcKey, CryptographyError> {
                    if !self.key.on_curve {
                        return Err(CryptographyError("Point is not on the curve specified.".into()));
                    }
                    Ok(self.key.clone())
                }
            }
        }
    }

    fn check_key_infinity(ec: &openssl::ec::EcKey) -> CryptographyResult<()> {
        if ec.is_inf {
            return Err(CryptographyError(
                "Cannot load an EC public key where the point is at infinity".into(),
            ));
        }
        Ok(())
    }

    #[allow(dead_code)]
    pub struct ECPublicKey {
        pkey: openssl::pkey::PKey<openssl::pkey::Public>,
        curve: pyo3::Py<pyo3::PyAny>,
    }

    include!(concat!(env!("OUT_DIR"), "/extracted_ec_h05.rs"));

    /// Evaluates the verbatim extracted `ECPublicKey::new` from `src/rust/src/backend/ec.rs`.
    /// Returns `Ok(true)` if the key is accepted, `Ok(false)` if rejected cleanly or via
    /// the cofactor-1 assertion panic (caught inside `catch_unwind`).
    pub fn try_load_ec_public_key(
        cofactor: u32,
        is_inf: bool,
        on_curve: bool,
        curve_name: &str,
    ) -> bool {
        let pkey = openssl::pkey::PKey {
            key: openssl::ec::EcKey {
                group: openssl::ec::EcGroup {
                    cofactor_val: cofactor,
                },
                is_inf,
                on_curve,
            },
            _marker: std::marker::PhantomData,
        };
        let curve = pyo3::Py(pyo3::PyAny(curve_name.to_string()));
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ECPublicKey::new(pkey, curve)
        }));
        matches!(res, Ok(Ok(_)))
    }
}

pub mod buf_extracted {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum MockBufErr {
        TypeError(String),
        BufferError(String),
        ValueError(String),
    }

    pub mod pyo3 {
        use super::MockBufErr;
        pub type PyResult<T> = Result<T, MockBufErr>;

        #[derive(Clone, Debug)]
        pub struct PyAny {
            pub is_exact_bytes: bool,
            pub readonly: bool,
            pub c_contiguous: bool,
            pub ptr: usize,
            pub len_bytes: usize,
            pub buf_cap: usize,
        }

        pub type Borrowed<'a, 'b, T> = &'a T;

        pub mod exceptions {
            use super::MockBufErr;
            pub struct PyTypeError;
            impl PyTypeError {
                pub fn new_err(msg: impl Into<String>) -> MockBufErr {
                    MockBufErr::TypeError(msg.into())
                }
            }
            pub struct PyBufferError;
            impl PyBufferError {
                pub fn new_err(msg: impl Into<String>) -> MockBufErr {
                    MockBufErr::BufferError(msg.into())
                }
            }
            pub struct PyValueError;
            impl PyValueError {
                pub fn new_err(msg: impl Into<String>) -> MockBufErr {
                    MockBufErr::ValueError(msg.into())
                }
            }
        }

        pub mod buffer {
            use super::{MockBufErr, PyAny};

            #[derive(Clone, Debug)]
            pub struct PyBuffer<T> {
                readonly: bool,
                c_contiguous: bool,
                ptr: usize,
                len_bytes: usize,
                _m: std::marker::PhantomData<T>,
            }

            impl PyBuffer<u8> {
                pub fn get(obj: &&PyAny) -> Result<Self, MockBufErr> {
                    if obj.ptr.saturating_add(obj.len_bytes) > obj.buf_cap {
                        return Err(MockBufErr::BufferError("Buffer exceeds capacity".into()));
                    }
                    Ok(Self {
                        readonly: obj.readonly,
                        c_contiguous: obj.c_contiguous,
                        ptr: obj.ptr,
                        len_bytes: obj.len_bytes,
                        _m: std::marker::PhantomData,
                    })
                }
                pub fn readonly(&self) -> bool {
                    self.readonly
                }
                pub fn is_c_contiguous(&self) -> bool {
                    self.c_contiguous
                }
                pub fn buf_ptr(&self) -> *const u8 {
                    self.ptr as *const u8
                }
                pub fn len_bytes(&self) -> usize {
                    self.len_bytes
                }
            }
        }
    }

    fn exact_bytes_contents(pyobj: &pyo3::Borrowed<'_, '_, pyo3::PyAny>) -> Option<(usize, usize)> {
        if !pyobj.is_exact_bytes {
            return None;
        }
        if pyobj.ptr.saturating_add(pyobj.len_bytes) > pyobj.buf_cap {
            return None;
        }
        Some((pyobj.ptr, pyobj.len_bytes))
    }

    fn generate_non_convertible_buffer_error_msg(
        _pyobj: &pyo3::Borrowed<'_, '_, pyo3::PyAny>,
    ) -> String {
        "Cannot convert instance to a buffer.".to_string()
    }

    include!(concat!(env!("OUT_DIR"), "/extracted_buf_h06.rs"));
    include!(concat!(env!("OUT_DIR"), "/extracted_buf_m02.rs"));

    pub fn eval_extract_buffer_guard(
        req_mut: bool,
        is_readonly: bool,
        stride_neg: bool,
        stride: usize,
        itemsize: usize,
        base_off: usize,
        elem_len: usize,
        buf_cap: usize,
    ) -> Result<(usize, usize), MockBufErr> {
        if itemsize == 0 {
            return Err(MockBufErr::BufferError("zero itemsize".into()));
        }
        let c_contiguous = !stride_neg && stride == itemsize;
        let len_bytes = elem_len.saturating_mul(itemsize);
        let obj = pyo3::PyAny {
            is_exact_bytes: false,
            readonly: is_readonly,
            c_contiguous,
            ptr: base_off,
            len_bytes,
            buf_cap,
        };
        let obj_ref = &obj;
        let (_, ptr, len) = _extract_buffer_length(&obj_ref, req_mut)?;
        Ok((ptr, len))
    }

    pub fn eval_check_no_overlap(
        d_start: usize,
        d_len: usize,
        b_start: usize,
        b_len: usize,
        backing_cap: usize,
    ) -> Result<(), MockBufErr> {
        let backing = vec![0u8; backing_cap.max(d_start + d_len).max(b_start + b_len).max(64)];
        let data = &backing[d_start..d_start + d_len];
        let buf = &backing[b_start..b_start + b_len];
        check_no_overlap(data, buf)
    }
}

/// Live pure-Rust X.509 v3 DER certificate builder & `CountingNullOps` driving the
/// unmodified upstream `cryptography_x509_verification::verify` engine directly.
pub mod x509_live {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use cryptography_x509::certificate::{Certificate, TbsCertificate, Validity};
    use cryptography_x509::common::{Asn1ReadableOrWritable, Asn1Write, Time};
    use cryptography_x509::extensions::{
        AuthorityKeyIdentifier, BasicConstraints, Extension, GeneralSubtree, NameConstraints,
    };
    use cryptography_x509::name::{GeneralName, NameReadable, UnvalidatedIA5String};
    use cryptography_x509::oid::{
        AUTHORITY_KEY_IDENTIFIER_OID, BASIC_CONSTRAINTS_OID, KEY_USAGE_OID, NAME_CONSTRAINTS_OID,
        SUBJECT_ALTERNATIVE_NAME_OID,
    };
    use cryptography_x509_verification::ops::{CryptoOps, VerificationCertificate};
    use cryptography_x509_verification::policy::{Policy, PolicyDefinition};
    use cryptography_x509_verification::trust_store::Store;

    /// Reference P-256 self-signed CA certificate (same base key/SPKI/alg as upstream `lib.rs` test).
    pub const LOOPING_CA_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBcjCCARmgAwIBAgIBATAKBggqhkjOPQQDAjAhMR8wHQYDVQQDDBZsb29waW5n\n\
IHNlbGYtc2lnbmVkIENBMB4XDTIzMTIzMTAwMDAwMFoXDTI0MDEzMTAwMDAwMFow\n\
ITEfMB0GA1UEAwwWbG9vcGluZyBzZWxmLXNpZ25lZCBDQTBZMBMGByqGSM49AgEG\n\
CCqGSM49AwEHA0IABKAoXUGnHdfXJbSXjRjeW+PCVHmlo4KEki69N5pJUA0QyQMR\n\
v9ySOMnWf3Ea7TR4g3zdguwTP7LdpSku3uR1QkmjQjBAMA8GA1UdEwEB/wQFMAMB\n\
Af8wDgYDVR0PAQH/BAQDAgGGMB0GA1UdDgQWBBR23MGdG1Ma9iR+3CxKTafD/OE0\n\
dTAKBggqhkjOPQQDAgNHADBEAiA4RCr07KfZdM16VfGNZAQFjvC60SWIU3RRVY/L\n\
qolIOwIgCaIgj9ipK0Q0p+45UJiq+L/ncrxsweJkFq/UYubzhX0=\n\
-----END CERTIFICATE-----\n";

    #[derive(Clone)]
    pub struct CountingNullOps {
        pub verify_calls: Arc<AtomicUsize>,
    }

    impl CountingNullOps {
        pub fn new() -> (Self, Arc<AtomicUsize>) {
            let ctr = Arc::new(AtomicUsize::new(0));
            (
                Self {
                    verify_calls: Arc::clone(&ctr),
                },
                ctr,
            )
        }
    }

    impl CryptoOps for CountingNullOps {
        type Key = ();
        type Err = ();
        type CertificateExtra = ();
        type PolicyExtra = ();

        fn public_key(&self, _cert: &Certificate<'_>) -> Result<Self::Key, Self::Err> {
            Ok(())
        }

        fn verify_signed_by(
            &self,
            _cert: &Certificate<'_>,
            _key: &Self::Key,
        ) -> Result<(), Self::Err> {
            self.verify_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn clone_public_key(_key: &Self::Key) -> Self::Key {}
        fn clone_extra(_extra: &Self::CertificateExtra) -> Self::CertificateExtra {}
    }

    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(body.len() + 4);
        out.push(tag);
        let len = body.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xFF) as u8);
        }
        out.extend_from_slice(body);
        out
    }

    /// Encode a single-RDN `CN=<cn>` X.509 `Name` in DER.
    fn encode_cn_name_der(cn: &str) -> Vec<u8> {
        let oid_cn = der_tlv(0x06, &[0x55, 0x04, 0x03]);
        let val_utf8 = der_tlv(0x0C, cn.as_bytes());
        let mut atv_body = Vec::new();
        atv_body.extend_from_slice(&oid_cn);
        atv_body.extend_from_slice(&val_utf8);
        let atv = der_tlv(0x30, &atv_body);
        let rdn = der_tlv(0x31, &atv);
        der_tlv(0x30, &rdn)
    }

    /// Build a DER-encoded X.509 v3 certificate (CA or EE) parseable by `cryptography_x509`.
    pub fn build_cert_der(
        serial_byte: u8,
        issuer_cn: &str,
        subject_cn: &str,
        is_ca: bool,
        permitted_dns: Option<&str>,
        excluded_dns: Option<&str>,
        leaf_san: Option<&str>,
    ) -> Vec<u8> {
        let base_pem = pem::parse(LOOPING_CA_PEM).expect("parse base PEM");
        let base_cert =
            asn1::parse_single::<Certificate<'_>>(base_pem.contents()).expect("parse base cert");

        let issuer_der = encode_cn_name_der(issuer_cn);
        let subject_der = encode_cn_name_der(subject_cn);
        let issuer_nr = asn1::parse_single::<NameReadable<'_>>(&issuer_der).expect("issuer name");
        let subject_nr =
            asn1::parse_single::<NameReadable<'_>>(&subject_der).expect("subject name");

        let bc_bytes = asn1::write_single(&BasicConstraints {
            ca: is_ca,
            path_length: None,
        })
        .expect("write BC");
        // KeyUsage BitString: keyCertSign (bit 5 -> 0x04 with 1 unused bit) for CA,
        // digitalSignature (bit 0 -> 0x80 with 7 unused bits) for EE.
        let ku_bytes: Vec<u8> = if is_ca {
            vec![0x03, 0x02, 0x01, 0x04]
        } else {
            vec![0x03, 0x02, 0x07, 0x80]
        };

        let nc_bytes: Option<Vec<u8>> = if permitted_dns.is_some() || excluded_dns.is_some() {
            let perm_vec: Option<Vec<GeneralSubtree<'_>>> = permitted_dns.map(|d| {
                vec![GeneralSubtree {
                    base: GeneralName::DNSName(UnvalidatedIA5String(d)),
                    minimum: 0,
                    maximum: None,
                }]
            });
            let excl_vec: Option<Vec<GeneralSubtree<'_>>> = excluded_dns.map(|d| {
                vec![GeneralSubtree {
                    base: GeneralName::DNSName(UnvalidatedIA5String(d)),
                    minimum: 0,
                    maximum: None,
                }]
            });
            let nc: NameConstraints<'_, Asn1Write> = NameConstraints {
                permitted_subtrees: perm_vec.map(asn1::SequenceOfWriter::new),
                excluded_subtrees: excl_vec.map(asn1::SequenceOfWriter::new),
            };
            Some(asn1::write_single(&nc).expect("write NC"))
        } else {
            None
        };

        let san_bytes: Option<Vec<u8>> = leaf_san.map(|s| {
            let gn = [GeneralName::DNSName(UnvalidatedIA5String(s))];
            asn1::write_single(&asn1::SequenceOfWriter::new(gn)).expect("write SAN")
        });

        let aki_bytes = asn1::write_single(&AuthorityKeyIdentifier::<Asn1Write> {
            key_identifier: Some(b"pyca-crypto-codecert-aki"),
            authority_cert_issuer: None,
            authority_cert_serial_number: None,
        })
        .expect("write AKI");

        let mut exts: Vec<Extension<'_>> = Vec::new();
        exts.push(Extension {
            extn_id: BASIC_CONSTRAINTS_OID,
            critical: true,
            extn_value: &bc_bytes,
        });
        exts.push(Extension {
            extn_id: KEY_USAGE_OID,
            critical: true,
            extn_value: &ku_bytes,
        });
        if let Some(ref nc_b) = nc_bytes {
            exts.push(Extension {
                extn_id: NAME_CONSTRAINTS_OID,
                critical: true,
                extn_value: nc_b,
            });
        }
        if let Some(ref san_b) = san_bytes {
            exts.push(Extension {
                extn_id: SUBJECT_ALTERNATIVE_NAME_OID,
                critical: false,
                extn_value: san_b,
            });
        }
        if !is_ca {
            exts.push(Extension {
                extn_id: AUTHORITY_KEY_IDENTIFIER_OID,
                critical: false,
                extn_value: &aki_bytes,
            });
        }

        let serial_buf = [serial_byte];
        let tbs = TbsCertificate {
            version: 2,
            serial: asn1::BigInt::new(&serial_buf).expect("serial"),
            signature_alg: base_cert.tbs_cert.signature_alg.clone(),
            issuer: Asn1ReadableOrWritable::new_read(issuer_nr),
            validity: Validity {
                not_before: Time::UtcTime(
                    asn1::UtcTime::new(asn1::DateTime::new(2024, 1, 1, 0, 0, 0).unwrap()).unwrap(),
                ),
                not_after: Time::UtcTime(
                    asn1::UtcTime::new(asn1::DateTime::new(2034, 1, 1, 0, 0, 0).unwrap()).unwrap(),
                ),
            },
            subject: Asn1ReadableOrWritable::new_read(subject_nr),
            spki: base_cert.tbs_cert.spki.clone(),
            issuer_unique_id: None,
            subject_unique_id: None,
            raw_extensions: Some(Asn1ReadableOrWritable::new_write(
                asn1::SequenceOfWriter::new(exts),
            )),
        };

        let cert = Certificate {
            tbs_cert: tbs,
            signature_alg: base_cert.signature_alg.clone(),
            signature: base_cert.signature,
        };
        asn1::write_single(&cert).expect("write cert DER")
    }

    /// Runs live `cryptography_x509_verification::verify` for a CA with optional
    /// `(permitted_dns, excluded_dns)` NameConstraints against a leaf with `leaf_san`.
    pub fn verify_name_constraints_live(
        permitted_dns: Option<&str>,
        excluded_dns: Option<&str>,
        leaf_san: &str,
    ) -> Result<(), String> {
        let ca_der = build_cert_der(
            1,
            "PycaCodeCert Root CA",
            "PycaCodeCert Root CA",
            true,
            permitted_dns,
            excluded_dns,
            None,
        );
        let leaf_der = build_cert_der(
            2,
            "PycaCodeCert Root CA",
            "leaf.test",
            false,
            None,
            None,
            Some(leaf_san),
        );
        let ca_cert = asn1::parse_single::<Certificate<'_>>(&ca_der).expect("parse ca DER");
        let leaf_cert = asn1::parse_single::<Certificate<'_>>(&leaf_der).expect("parse leaf DER");

        let (ops, _) = CountingNullOps::new();
        let store = Store::new([VerificationCertificate::new(&ca_cert, ())]);
        let time = asn1::DateTime::new(2025, 6, 1, 0, 0, 0).unwrap();
        let policy_def = PolicyDefinition::client(ops, time, Some(8), None, None).unwrap();
        let policy = Policy::new(&policy_def, ());
        let leaf_vc = VerificationCertificate::new(&leaf_cert, ());
        cryptography_x509_verification::verify(&leaf_vc, &[], &policy, &store)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Runs live `cryptography_x509_verification::verify` with `num_dups` duplicate copies of a
    /// looping self-signed intermediate CA at `max_depth`, returning `(verify_calls, err_msg)`.
    pub fn run_duplicate_intermediate_loop(num_dups: usize, max_depth: u8) -> (usize, String) {
        let root_der = build_cert_der(1, "Trusted Root", "Trusted Root", true, None, None, None);
        let loop_der = build_cert_der(
            2,
            "Looping Intermediate",
            "Looping Intermediate",
            true,
            None,
            None,
            None,
        );
        let leaf_der = build_cert_der(
            3,
            "Looping Intermediate",
            "leaf.example.com",
            false,
            None,
            None,
            Some("leaf.example.com"),
        );

        let root_cert = asn1::parse_single::<Certificate<'_>>(&root_der).expect("parse root");
        let loop_cert = asn1::parse_single::<Certificate<'_>>(&loop_der).expect("parse loop");
        let leaf_cert = asn1::parse_single::<Certificate<'_>>(&leaf_der).expect("parse leaf");

        let (ops, ctr) = CountingNullOps::new();
        let store = Store::new([VerificationCertificate::new(&root_cert, ())]);
        let intermediates: Vec<VerificationCertificate<'_, CountingNullOps>> = (0..num_dups)
            .map(|_| VerificationCertificate::new(&loop_cert, ()))
            .collect();
        let time = asn1::DateTime::new(2025, 6, 1, 0, 0, 0).unwrap();
        let policy_def = PolicyDefinition::client(ops, time, Some(max_depth), None, None).unwrap();
        let policy = Policy::new(&policy_def, ());
        let leaf_vc = VerificationCertificate::new(&leaf_cert, ());

        let err = cryptography_x509_verification::verify(&leaf_vc, &intermediates, &policy, &store)
            .expect_err("untrusted looping chain must fail");
        (ctr.load(Ordering::SeqCst), err.to_string())
    }

    /// Runs live `cryptography_x509_verification::verify` on a clean linear chain of `chain_depth`
    /// intermediates under `max_depth`.
    pub fn verify_linear_chain_depth(chain_depth: u8, max_depth: u8) -> Result<usize, String> {
        let root_der = build_cert_der(1, "Root-0", "Root-0", true, None, None, None);
        let mut inter_ders: Vec<Vec<u8>> = Vec::new();
        for i in 1..=chain_depth {
            let issuer = if i == 1 {
                "Root-0".to_string()
            } else {
                format!("Inter-{}", i - 1)
            };
            let subj = format!("Inter-{i}");
            inter_ders.push(build_cert_der(i + 1, &issuer, &subj, true, None, None, None));
        }
        let leaf_issuer = if chain_depth == 0 {
            "Root-0".to_string()
        } else {
            format!("Inter-{chain_depth}")
        };
        let leaf_der = build_cert_der(
            100,
            &leaf_issuer,
            "leaf.example.com",
            false,
            None,
            None,
            Some("leaf.example.com"),
        );

        let root_cert = asn1::parse_single::<Certificate<'_>>(&root_der).expect("root");
        let inter_certs: Vec<Certificate<'_>> = inter_ders
            .iter()
            .map(|d| asn1::parse_single::<Certificate<'_>>(d).expect("inter"))
            .collect();
        let leaf_cert = asn1::parse_single::<Certificate<'_>>(&leaf_der).expect("leaf");

        let (ops, ctr) = CountingNullOps::new();
        let store = Store::new([VerificationCertificate::new(&root_cert, ())]);
        let inter_vcs: Vec<VerificationCertificate<'_, CountingNullOps>> = inter_certs
            .iter()
            .map(|c| VerificationCertificate::new(c, ()))
            .collect();
        let time = asn1::DateTime::new(2025, 6, 1, 0, 0, 0).unwrap();
        let policy_def = PolicyDefinition::client(ops, time, Some(max_depth), None, None).unwrap();
        let policy = Policy::new(&policy_def, ());
        let leaf_vc = VerificationCertificate::new(&leaf_cert, ());

        cryptography_x509_verification::verify(&leaf_vc, &inter_vcs, &policy, &store)
            .map(|_| ctr.load(Ordering::SeqCst))
            .map_err(|e| e.to_string())
    }
}
