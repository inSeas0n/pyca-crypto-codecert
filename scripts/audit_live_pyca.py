#!/usr/bin/env python3
"""Comment-stripped, pin-complete, fail-closed live upstream audit for pyca/cryptography@51.0.1.

Checks all 8 verified security invariants (H01–H06 + M01–M02) on comment-stripped upstream
Rust/Python files in `third_party/cryptography/`, verifies 100% LF SHA-256 pin completeness
against `artifacts/upstream_pin.json`, and fail-closed gates `ghsa_patched_verified` on
`artifacts/rc_cve_reintro_receipt.json`. Fails closed when `third_party/cryptography` is absent.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.trust_audit import strip_rust_comments_and_mask_literals  # noqa: E402

SURFACE_CHECKS: list[tuple[str, str, str, list[str]]] = [
    (
        "H01",
        "CVE-2026-69248",
        "src/rust/cryptography-x509-verification/src/types.rs",
        ["pub fn permits(", "DNSPattern::Wildcard(base) => self.contains(base)"],
    ),
    (
        "H02",
        "CVE-2026-34073",
        "src/rust/cryptography-x509-verification/src/types.rs",
        ["pub fn excludes(", "DNSPattern::Wildcard(base) => pattern.matches(&self.0) || self.contains(base)"],
    ),
    (
        "H03",
        "CVE-2026-69249",
        "src/rust/cryptography-x509-verification/src/lib.rs",
        ["DEFAULT_SIGNATURE_CHECK_LIMIT: usize = 1 << 7", "self.signature_checks.checked_sub(1)"],
    ),
    (
        "H04",
        "CVE-2026-69247",
        "src/rust/src/pkcs7.rs",
        ["get_rand_bytes(py, key_size)", "PyValueError>(py) => random_key"],
    ),
    (
        "H05",
        "CVE-2026-26007",
        "src/rust/src/backend/ec.rs",
        ["check_key_infinity(&ec)?", 'assert_eq!(cofactor, one, "cofactor must be 1")'],
    ),
    (
        "H06",
        "CVE-2026-39892",
        "src/rust/src/buf.rs",
        ["if !buf.is_c_contiguous()", "PyBufferError::new_err"],
    ),
    (
        "M01",
        "MUTANT-M01-RFC5280-EXCL",
        "src/rust/cryptography-x509-verification/src/lib.rs",
        ["excluded_subtrees", "SubtreeKind::Excluded", "if status.is_match()"],
    ),
    (
        "M02",
        "MUTANT-M02-OVERLAP-BUF",
        "src/rust/src/buf.rs",
        ["pub(crate) fn check_no_overlap(", "data_start < buf_end && buf_start < data_end"],
    ),
]


def _sha256_lf(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def run_live_audit(repo: Path) -> dict[str, Any]:
    up_dir = repo / "third_party" / "cryptography"
    pin_path = repo / "artifacts" / "upstream_pin.json"
    reintro_path = repo / "artifacts" / "rc_cve_reintro_receipt.json"

    if not up_dir.is_dir():
        return {
            "schema_version": "pyca-crypto-live-audit-v1",
            "upstream_repo": "https://github.com/pyca/cryptography",
            "upstream_tag": "51.0.1",
            "upstream_checkout_present": False,
            "ok": False,
            "status": "FAIL_UPSTREAM_CHECKOUT_MISSING",
            "auto_embargo_latched": False,
            "unpatched_defects_found": 0,
            "fixes_verified_present": 0,
            "surface_checks_passed": 0,
            "surface_checks_total": len(SURFACE_CHECKS),
            "pin_complete": False,
            "ghsa_patched_verified": False,
            "checks": {},
        }

    pin = json.loads(pin_path.read_text(encoding="utf-8"))
    pinned_files: dict[str, Any] = pin.get("files", {})
    pinned_map: dict[str, str] = pin.get("file_sha256", {})

    pin_ok = len(pinned_files) == int(pin.get("pinned_files_count", -1)) and set(pinned_files) == set(pinned_map)
    for rel, expected_sha in sorted(pinned_map.items()):
        fp = up_dir / rel
        if not fp.is_file() or _sha256_lf(fp) != expected_sha:
            pin_ok = False

    checks: dict[str, dict[str, Any]] = {}
    passed_checks = 0
    for cid, adv, rel, needles in SURFACE_CHECKS:
        fp = up_dir / rel
        in_pin = rel in pinned_map
        if not fp.is_file():
            checks[cid] = {"advisory": adv, "file": rel, "pinned": in_pin, "passed": False}
            continue
        raw = fp.read_text(encoding="utf-8")
        stripped = strip_rust_comments_and_mask_literals(raw, mask_strings=False)
        hit_all = all(needle in stripped for needle in needles)
        row_ok = in_pin and hit_all
        if row_ok:
            passed_checks += 1
        checks[cid] = {
            "advisory": adv,
            "file": rel,
            "pinned": in_pin,
            "markers_matched": hit_all,
            "passed": row_ok,
        }

    # Gate ghsa_patched_verified fail-closed on rc_cve_reintro_receipt.json
    ghsa_verified = False
    if reintro_path.is_file():
        rr = json.loads(reintro_path.read_text(encoding="utf-8"))
        ghsa_verified = (
            rr.get("verdict") == "PASS_ALL_BUGS_CAUGHT"
            and rr.get("live_repo_unchanged") is True
            and int(rr.get("passed_cases", 0)) == int(rr.get("total_cases", -1))
            and int(rr.get("total_cases", 0)) == 8
        )

    unpatched = len(SURFACE_CHECKS) - passed_checks
    embargo_latched = unpatched > 0
    all_ok = pin_ok and passed_checks == len(SURFACE_CHECKS) and ghsa_verified and not embargo_latched
    if all_ok:
        status = "CLEAR_PUBLIC_PATCHED_UPSTREAM"
    elif embargo_latched:
        status = "EMBARGO_UNPATCHED_DEFECT"
    else:
        status = "FAIL_LIVE_AUDIT"
    return {
        "schema_version": "pyca-crypto-live-audit-v1",
        "upstream_repo": "https://github.com/pyca/cryptography",
        "upstream_tag": "51.0.1",
        "upstream_commit": "0221b028c126b682abadbc37f56f6ca2a2a453f3",
        "upstream_checkout_present": True,
        "ok": all_ok,
        "status": status,
        "auto_embargo_latched": embargo_latched,
        "unpatched_defects_found": unpatched,
        "fixes_verified_present": passed_checks,
        "surface_checks_passed": passed_checks,
        "surface_checks_total": len(SURFACE_CHECKS),
        "pin_complete": pin_ok,
        "pinned_files_count": len(pinned_map),
        "ghsa_patched_verified": ghsa_verified,
        "checks": checks,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Live upstream surface audit for pyca/cryptography@51.0.1")
    ap.add_argument("--repo", default="", help="Repository root")
    ap.add_argument("--write", default="", help="Optional JSON output path (defaults to stdout-only)")
    args = ap.parse_args(argv)

    repo = Path(args.repo).resolve() if args.repo else REPO_ROOT
    res = run_live_audit(repo)
    text = json.dumps(res, indent=2) + "\n"
    if args.write:
        out = Path(args.write) if Path(args.write).is_absolute() else (repo / args.write)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8", newline="\n")
    sys.stdout.write(text)
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
