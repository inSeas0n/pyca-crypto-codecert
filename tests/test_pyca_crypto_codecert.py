#!/usr/bin/env python3
"""Archival verification & anti-regression test suite for PycaCryptoCodeCert."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.audit_live_pyca import run_live_audit  # noqa: E402
from scripts.trust_audit import run_hard_negative_self_tests, scan_trust_boundary  # noqa: E402
from scripts.verify_all import (  # noqa: E402
    EXPECTED_CORE_BYTES,
    EXPECTED_CORE_SHA256,
    EXPECTED_GOLDEN_SHA256,
    EXPECTED_MODULE_AXIOMS,
    EXPECTED_UPSTREAM_COMMIT,
    EXPECTED_UPSTREAM_TAG,
    FORBIDDEN_AXIOMS,
    FORBIDDEN_LABELS,
    HOST_LEAK_RE,
    SKIP_DIRS,
    TEXT_EXTS,
    base_env,
    classify_axiom_bucket,
    sha256_lf,
)

# Minimal strict public allowlist: only self + verified SHIPPED_ZENODO cross-references.
ALLOWED_PUBLIC_CODECERT_SLUGS = frozenset(
    {
        "pyca-crypto-codecert",
        "aiohttp-codecert",
        "sqlite-codecert",
        "libcrux-codecert",
        "wasmtime-codecert",
    }
)
CODECERT_SLUG_RE = re.compile(r"\b[a-z0-9_-]+-codecert\b", re.IGNORECASE)


def test_upstream_and_constellation_core_pins() -> None:
    up = json.loads((REPO_ROOT / "artifacts" / "upstream_pin.json").read_text(encoding="utf-8"))
    assert up["tag"] == EXPECTED_UPSTREAM_TAG
    assert up["commit"] == EXPECTED_UPSTREAM_COMMIT
    assert up["file_count"] == 14
    assert up["pinned_files_count"] == 14
    up_dir = REPO_ROOT / "third_party" / "cryptography"
    for rel, meta in up["files"].items():
        assert re.fullmatch(r"[0-9a-f]{64}", meta["sha256_lf"])
        assert up["file_sha256"][rel] == meta["sha256_lf"]
        if up_dir.is_dir():
            got_sha, got_len = sha256_lf(up_dir / rel)
            assert got_sha == meta["sha256_lf"]
            assert got_len == meta["bytes_lf"]

    cc = json.loads((REPO_ROOT / "artifacts" / "constellation_core_pin.json").read_text(encoding="utf-8"))
    vendor = REPO_ROOT / cc["vendored_path"]
    assert vendor.is_file()
    raw = vendor.read_bytes()
    assert b"\r\n" not in raw
    assert len(raw) == EXPECTED_CORE_BYTES
    assert hashlib.sha256(raw).hexdigest() == EXPECTED_CORE_SHA256
    assert cc["sha256"] == EXPECTED_CORE_SHA256


def test_verify_axioms_per_module_and_report_parity() -> None:
    va_text = (REPO_ROOT / "lean" / "VerifyAxioms.lean").read_text(encoding="utf-8")
    mod_counts: dict[str, list[int]] = {k: [0, 0] for k in EXPECTED_MODULE_AXIOMS}
    total = 0
    for line in va_text.splitlines():
        m = re.match(
            r"^/--\s+info:\s+'([^']+)'\s+(does not depend on any axioms|depends on axioms:\s*\[([^\]]*)\])\s+-/$",
            line.strip(),
        )
        if not m:
            continue
        decl, status, ax_str = m.group(1), m.group(2), m.group(3)
        for bad in FORBIDDEN_AXIOMS:
            assert bad not in line, f"Forbidden axiom {bad} in {line}"
        bucket = classify_axiom_bucket(decl)
        assert bucket in mod_counts, f"Unclassified declaration: {decl}"
        total += 1
        if status == "does not depend on any axioms":
            mod_counts[bucket][0] += 1
        else:
            assert ax_str.strip() == "propext", f"Unexpected axiom list {ax_str} for {decl}"
            mod_counts[bucket][1] += 1

    assert total == 73
    for mod, expected in EXPECTED_MODULE_AXIOMS.items():
        assert tuple(mod_counts[mod]) == expected, f"{mod}: got {tuple(mod_counts[mod])} != {expected}"

    report_path = REPO_ROOT / "docs" / "REPORT.md"
    assert report_path.is_file()
    report_txt = report_path.read_text(encoding="utf-8")
    assert "73" in report_txt and "65" in report_txt and "8" in report_txt
    for mod, (z, p) in EXPECTED_MODULE_AXIOMS.items():
        short = mod.split(".")[-1]
        assert f"`{short}` | {z} | {p} | {z + p}" in report_txt, f"REPORT.md missing module row for {short}"


def test_challenge_and_comparator_parity() -> None:
    ch_text = (REPO_ROOT / "lean" / "Challenge.lean").read_text(encoding="utf-8")
    examples = len(re.findall(r"(?m)^example\b", ch_text))
    pins = re.findall(r"(?m)^#print axioms\s+([A-Za-z0-9_.']+)", ch_text)
    z = len(re.findall(r"does not depend on any axioms -/", ch_text))
    p = len(re.findall(r"depends on axioms: \[propext\] -/", ch_text))
    assert examples == 32
    assert len(pins) == 39
    assert (z, p) == (34, 5)

    comp_root = json.loads((REPO_ROOT / "comparator.json").read_text(encoding="utf-8"))
    comp_sub = json.loads((REPO_ROOT / "comparator" / "pyca_crypto.json").read_text(encoding="utf-8"))
    assert comp_root == comp_sub
    assert "files" not in comp_root
    assert comp_root["solution_module"] == "PycaCryptoCodeCert"
    assert comp_root["theorem_names"] == pins
    assert comp_root["permitted_axioms"] == ["propext"]
    assert len(comp_root["paranoid_kernel_receipt"]["kernels_passed"]) == 5
    for rel, expected_sha in comp_root["file_sha256"].items():
        assert sha256_lf(REPO_ROOT / rel)[0] == expected_sha


def test_golden_vectors_replay_and_cross_doc_lock() -> None:
    gv_path = REPO_ROOT / "artifacts" / "golden_vectors.json"
    disk_bytes = gv_path.read_bytes()
    assert hashlib.sha256(disk_bytes).hexdigest() == EXPECTED_GOLDEN_SHA256
    assert b"\r\n" not in disk_bytes

    proc = subprocess.run(
        ["lake", "exe", "emit_golden_vectors", "--stdout"],
        cwd=str(REPO_ROOT / "lean"),
        capture_output=True,
        env=base_env(),
        check=False,
    )
    assert proc.returncode == 0
    assert proc.stdout == disk_bytes

    gv = json.loads(disk_bytes.decode("utf-8"))
    assert gv["total_vectors"] == 176
    assert gv["expected_ones"] == 88
    assert gv["expected_zeros"] == 88

    for doc_rel in ("README.md", "llms.txt", "docs/REPORT.md", "formalization.yaml"):
        dp = REPO_ROOT / doc_rel
        assert dp.is_file(), f"Required doc missing: {doc_rel}"
        assert "176" in dp.read_text(encoding="utf-8"), f"Vector count 176 missing in {doc_rel}"


def test_rust_live_parity_and_clean_witnesses() -> None:
    proc = subprocess.run(
        ["cargo", "test", "--offline", "--locked", "--", "--test-threads=1"],
        cwd=str(REPO_ROOT / "harness"),
        capture_output=True,
        text=True,
        env=base_env(),
        check=False,
    )
    assert proc.returncode == 0, f"Rust harness failed:\n{proc.stdout}\n{proc.stderr}"
    assert "test_all_176_golden_vectors_rust_parity ... ok" in proc.stdout
    assert "8 passed; 0 failed" in proc.stdout


def test_live_python_parity_receipt_and_execution() -> None:
    rec = json.loads((REPO_ROOT / "artifacts" / "parity_receipt.json").read_text(encoding="utf-8"))
    assert rec["ok"] is True
    assert rec["total_vectors"] == 176
    assert rec["matched_vectors"] == 176
    assert rec["agreement_rate"] == 1.0
    assert rec["pearson_r"] == 1.0
    assert rec["live_python_cryptography_version"] == "51.0.1"
    assert rec["zero_day_embargo_triggered"] is False
    assert rec["mismatches"] == []

    # If cryptography==51.0.1 is available in current interpreter, also execute live directly.
    try:
        import cryptography
    except ImportError:
        cryptography = None
    if cryptography is not None and getattr(cryptography, "__version__", "") == "51.0.1":
        from harness.test_py_parity import run_python_parity, summarize_parity_outcome

        live = run_python_parity(REPO_ROOT)
        assert live["ok"] is True
        assert live["matched_vectors"] == 176
        assert live["pearson_r"] == 1.0
        assert live["zero_day_embargo_triggered"] is False

        # Adversarial negative check: any mismatch MUST latch zero_day_embargo_triggered = True
        p_ok, embargo, verdict = summarize_parity_outcome(176, [{"id": "H01_1"}], 0.99)
        assert p_ok is False
        assert embargo is True
        assert verdict == "FAIL_PARITY_MISMATCH"


def test_negative_controls_lowercase_ntfs_safe_and_refuted() -> None:
    neg_dir = REPO_ROOT / "lean" / "neg"
    all_neg = sorted(neg_dir.glob("*.lean"))
    assert [p.name for p in all_neg if p.name.startswith("Neg")] == []
    neg_files = [p for p in all_neg if p.name.startswith("neg_")]
    assert len(neg_files) == 8
    for nf in neg_files:
        proc = subprocess.run(
            ["lake", "env", "lean", "-D", "warningAsError=true", "-D", "warn.sorry=true", str(nf)],
            cwd=str(REPO_ROOT / "lean"),
            capture_output=True,
            text=True,
            env=base_env(),
            check=False,
        )
        combined = (proc.stdout + "\n" + proc.stderr).lower()
        assert proc.returncode != 0
        assert "proved that the proposition" in combined or "error:" in combined
        assert "unknown module prefix" not in combined


def test_dual_tcb_and_twelve_hard_negative_self_tests() -> None:
    tcb = scan_trust_boundary(REPO_ROOT, tier1_cap_pct=5.0)
    assert tcb["ok"] is True
    assert tcb["anti_goodhart_vendor_excluded"] is True
    assert tcb["four_strata_project_owned"]["tier1_pct_project_owned"] <= 5.0
    assert tcb["four_strata_project_owned"]["partition_sum_exact"] is True
    assert tcb["security_scans"]["lean_holes_found"] == {}
    assert tcb["security_scans"]["rust_unsafe_found"] == {}
    assert tcb["security_scans"]["rust_missing_forbid_unsafe_code"] == []
    assert tcb["security_scans"]["python_forbidden_calls_found"] == {}

    st = run_hard_negative_self_tests()
    assert st["ok"] is True
    assert st["passed_checks"] == 14
    assert st["total_checks"] == 14
    assert st["checks"]["reject_lean_interpolated_sorry"] is True
    assert st["checks"]["reject_python_ast_aliased_forbidden_calls"] is True


def test_live_audit_and_missing_checkout_fail_closed() -> None:
    rep = run_live_audit(REPO_ROOT)
    if (REPO_ROOT / "third_party" / "cryptography").is_dir():
        assert rep["ok"] is True
        assert rep["status"] == "CLEAR_PUBLIC_PATCHED_UPSTREAM"
        assert rep["auto_embargo_latched"] is False
        assert rep["unpatched_defects_found"] == 0
        assert rep["fixes_verified_present"] == 8
        assert rep["ghsa_patched_verified"] is True

    # Adversarial missing-checkout check MUST fail closed
    with tempfile.TemporaryDirectory(prefix="pyca_missing_up_") as td:
        empty = Path(td)
        bad = run_live_audit(empty)
        assert bad["ok"] is False
        assert bad["upstream_checkout_present"] is False
        assert bad["status"] == "FAIL_UPSTREAM_CHECKOUT_MISSING"
        assert bad["surface_checks_passed"] == 0

    # Adversarial unpatched-surface check MUST trip auto_embargo_latched = True
    with tempfile.TemporaryDirectory(prefix="pyca_embargo_latch_") as td:
        fake = Path(td)
        (fake / "third_party" / "cryptography").mkdir(parents=True)
        (fake / "artifacts").mkdir(parents=True)
        (fake / "artifacts" / "upstream_pin.json").write_text(
            json.dumps({"pinned_files_count": 0, "files": {}, "file_sha256": {}}),
            encoding="utf-8",
        )
        latched = run_live_audit(fake)
        assert latched["ok"] is False
        assert latched["auto_embargo_latched"] is True
        assert latched["unpatched_defects_found"] == 8
        assert latched["status"] == "EMBARGO_UNPATCHED_DEFECT"


def test_cve_reintro_and_hf_harbor_exports() -> None:
    reintro = json.loads((REPO_ROOT / "artifacts" / "rc_cve_reintro_receipt.json").read_text(encoding="utf-8"))
    assert reintro["ok"] is True
    assert reintro["passed_cases"] == 8
    assert reintro["total_cases"] == 8
    assert reintro["live_repo_unchanged"] is True
    assert reintro["verdict"] == "PASS_ALL_BUGS_CAUGHT"

    hf = json.loads((REPO_ROOT / "artifacts" / "hf_bug_injection_export.json").read_text(encoding="utf-8"))
    assert hf["row_count"] == 8
    key_sets = {tuple(sorted(r.keys())) for r in hf["rows"]}
    assert len(key_sets) == 1
    for r in hf["rows"]:
        raw_lf = (REPO_ROOT / r["patch"]).read_bytes().replace(b"\r\n", b"\n")
        assert hashlib.sha256(raw_lf).hexdigest() == r["patch_sha256"]
        assert raw_lf.decode("utf-8") == r["patch_diff"]
        assert r["cve_reintro_status"] == "PASS_BUG_CAUGHT"

    seeds = json.loads((REPO_ROOT / "artifacts" / "codecert_bench_seeds.json").read_text(encoding="utf-8"))
    assert seeds["seed_count"] == 4
    assert seeds["core_cve_overlap_count"] == 0
    for s in seeds["seeds"]:
        assert s["ghsa_id"] is None

    # ESC-03 hard negatives: live run_live_audit (missing & unpatched) + direct CLI without PYTHONPATH
    from scripts.emit_exports import build_hf_export

    with tempfile.TemporaryDirectory(prefix="pyca_hf_embargo_") as td:
        tmp_repo = Path(td)
        (tmp_repo / "artifacts").mkdir(parents=True)
        # 1) Missing upstream checkout via real run_live_audit (no mock override)
        raised_missing = False
        try:
            build_hf_export(tmp_repo, reintro)
        except RuntimeError as exc:
            assert "EMBARGO_LATCHED" in str(exc)
            raised_missing = True
        assert raised_missing is True
        latched_out = json.loads((tmp_repo / "artifacts" / "hf_bug_injection_export.json").read_text(encoding="utf-8"))
        assert latched_out["row_count"] == 0
        assert latched_out["rows"] == []
        assert latched_out["auto_embargo_latched"] is True
        assert latched_out["embargo_status"] == "embargo_unpatched_or_missing"

        # 2) Unpatched upstream checkout via direct CLI without PYTHONPATH
        (tmp_repo / "third_party" / "cryptography").mkdir(parents=True)
        (tmp_repo / "artifacts" / "upstream_pin.json").write_text(
            json.dumps({"pinned_files_count": 0, "files": {}, "file_sha256": {}}),
            encoding="utf-8",
        )
        (tmp_repo / "artifacts" / "cve_reintro_spec.json").write_text(
            (REPO_ROOT / "artifacts" / "cve_reintro_spec.json").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        (tmp_repo / "patches").mkdir(parents=True)
        for pfile in (REPO_ROOT / "patches").glob("*.diff"):
            (tmp_repo / "patches" / pfile.name).write_bytes(pfile.read_bytes())
        raw_reintro = tmp_repo / "raw_reintro.json"
        raw_reintro.write_text(json.dumps(reintro), encoding="utf-8")
        cli_env = base_env()
        cli_env.pop("PYTHONPATH", None)
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(REPO_ROOT / "scripts" / "emit_exports.py"),
                "--repo",
                str(tmp_repo),
                "--raw-cve-reintro",
                str(raw_reintro),
            ],
            cwd=str(REPO_ROOT),
            env=cli_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 2, f"Expected rc=2, got {proc.returncode}: {proc.stderr}"
        assert "EMBARGO_LATCHED" in proc.stderr
        cli_out = json.loads((tmp_repo / "artifacts" / "hf_bug_injection_export.json").read_text(encoding="utf-8"))
        assert cli_out["row_count"] == 0
        assert cli_out["auto_embargo_latched"] is True


def test_hygiene_zero_leaks_and_ux_budgets() -> None:
    assert (REPO_ROOT / "llms.txt").stat().st_size <= 2560
    assert (REPO_ROOT / "AGENTS.md").stat().st_size <= 2048

    verify_rep_path = REPO_ROOT / "artifacts" / "verify_all_report.json"
    if verify_rep_path.is_file():
        vrep = json.loads(verify_rep_path.read_text(encoding="utf-8"))
        assert "elapsed_sec" not in vrep
        assert "duration_sec" not in vrep

    for root, dirs, files in os.walk(REPO_ROOT):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for fn in sorted(files):
            p = Path(root) / fn
            if p.suffix.lower() not in TEXT_EXTS and fn not in {".gitignore", ".gitattributes", "lean-toolchain"}:
                continue
            raw = p.read_bytes()
            rel = p.relative_to(REPO_ROOT).as_posix()
            assert not raw.startswith(b"\xef\xbb\xbf"), f"BOM in {rel}"
            assert b"\r\n" not in raw, f"CRLF in {rel}"
            txt = raw.decode("utf-8", errors="replace")
            assert not HOST_LEAK_RE.search(txt), f"Host-path leak in {rel}"
            for lbl in FORBIDDEN_LABELS:
                assert lbl not in txt, f"Forbidden label {lbl} in {rel}"
            for slug in CODECERT_SLUG_RE.findall(txt):
                assert slug.lower() in ALLOWED_PUBLIC_CODECERT_SLUGS, f"Disallowed slug {slug} in {rel}"
