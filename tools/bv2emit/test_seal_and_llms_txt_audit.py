#!/usr/bin/env python3
"""Unit tests for `seal_and_llms_txt_audit.py` (Wave N10: NXH-W9-01, NXH-W8-11, NXH-W9-13)."""
from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import seal_and_llms_txt_audit as audit  # noqa: E402


def _hex(tag: str) -> str:
    return hashlib.sha256(tag.encode("utf-8")).hexdigest()


def _valid_seal(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "binary_name": "companion/llama_blood.bin",
        "sha256": _hex("llama-blood-bin"),
        "net_seal": True,
        "companion_signed": True,
        "signer": "nexus-release-key",
        "signature_sha256": _hex("llama-blood-sig"),
        "network_capabilities": [],
        "blood_version": "v0.0.30",
    }
    base.update(overrides)
    return base


class TestSealAndLlmsTxtAudit(unittest.TestCase):
    def test_audit_binary_net_seal_accepts_offline_signed_patched_companion(self) -> None:
        meta = _valid_seal()
        res = audit.audit_binary_net_seal(meta, expected_sha256=str(meta["sha256"]))
        self.assertTrue(res["ok"], res["errors"])
        self.assertEqual(res["gate"], "NXH-W9-01")
        self.assertEqual(res["errors"], [])
        self.assertEqual(res["declared_net_caps"], [])
        self.assertEqual(res["unexpected_net_caps"], [])

    def test_audit_binary_net_seal_accepts_allowlisted_loopback_with_auth_proxy(self) -> None:
        meta = _valid_seal(
            network_capabilities=["tcp.loopback"],
            auth_proxy_required=True,
        )
        res = audit.audit_binary_net_seal(meta, allowed_net_caps=("tcp.loopback",))
        self.assertTrue(res["ok"], res["errors"])
        self.assertEqual(res["declared_net_caps"], ["tcp.loopback"])

        # Missing auth_proxy_required fails closed for networked companion.
        no_proxy = _valid_seal(network_capabilities=["tcp.loopback"])
        res_np = audit.audit_binary_net_seal(no_proxy, allowed_net_caps=("tcp.loopback",))
        self.assertFalse(res_np["ok"])
        self.assertTrue(any("auth_proxy_required" in e for e in res_np["errors"]))

    def test_audit_binary_net_seal_fails_closed_on_missing_sha_unsigned_net_and_version(self) -> None:
        # Missing / invalid / all-zero / mismatched SHA-256.
        for bad_sha in (None, "", "ABCD" * 16, "0" * 64, "short"):
            res = audit.audit_binary_net_seal(_valid_seal(sha256=bad_sha))
            self.assertFalse(res["ok"], msg=repr(bad_sha))
        res_mismatch = audit.audit_binary_net_seal(_valid_seal(), expected_sha256=_hex("wrong"))
        self.assertFalse(res_mismatch["ok"])
        self.assertTrue(any("mismatch" in e for e in res_mismatch["errors"]))

        # Unsigned companion / missing signer / missing signature digest / truthy int.
        res_unsigned = audit.audit_binary_net_seal(_valid_seal(companion_signed=False))
        self.assertFalse(res_unsigned["ok"])
        self.assertTrue(any("unsigned companion" in e for e in res_unsigned["errors"]))
        self.assertFalse(audit.audit_binary_net_seal(_valid_seal(companion_signed=1))["ok"])
        self.assertFalse(audit.audit_binary_net_seal(_valid_seal(signer="   "))["ok"])
        self.assertFalse(audit.audit_binary_net_seal(_valid_seal(signature_sha256="bad"))["ok"])

        # Missing net_seal or non-bool net_seal.
        self.assertFalse(audit.audit_binary_net_seal(_valid_seal(net_seal=False))["ok"])
        self.assertFalse(audit.audit_binary_net_seal(_valid_seal(net_seal=1))["ok"])

        # Missing, unexpected, duplicate, wildcard, or malformed network capability declarations.
        missing_caps = _valid_seal()
        del missing_caps["network_capabilities"]
        self.assertFalse(audit.audit_binary_net_seal(missing_caps)["ok"])

        for bad_caps in (
            ["tcp.outbound"],
            ["*"],
            ["net.*"],
            ["unrestricted"],
            ["tcp.loopback", "tcp.loopback"],
            ["bad\x00cap"],
            "tcp.loopback",
        ):
            res_cap = audit.audit_binary_net_seal(
                _valid_seal(network_capabilities=bad_caps, auth_proxy_required=True),
                allowed_net_caps=("tcp.loopback",),
            )
            self.assertFalse(res_cap["ok"], msg=repr(bad_caps))

        # Vulnerable Blood <= 0.0.28 and invalid version rejected.
        for bad_ver in ("v0.0.28", "0.0.28", "v0.0.29", "invalid"):
            res_v = audit.audit_binary_net_seal(_valid_seal(blood_version=bad_ver))
            self.assertFalse(res_v["ok"], msg=bad_ver)

        # Unsafe binary_name path traversal rejected (CWE-22).
        self.assertFalse(audit.audit_binary_net_seal(_valid_seal(binary_name="../escape"))["ok"])

    def test_audit_binary_net_seal_reads_file_and_refuses_symlink_or_reparse(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "seal.json"
            p.write_text(json.dumps(_valid_seal()), encoding="utf-8")
            self.assertTrue(audit.audit_binary_net_seal(p)["ok"])

            # Duplicate JSON key smuggled into seal file fails closed (#14912).
            dup = Path(tmp) / "dup.json"
            raw = json.dumps(_valid_seal())
            dup.write_text(raw[:-1] + ',"companion_signed":false}', encoding="utf-8")
            self.assertFalse(audit.audit_binary_net_seal(dup)["ok"])

            # Reparse/symlink refusal via os.lstat (CWE-59).
            fake_st = mock.MagicMock()
            fake_st.st_mode = 0o100644
            fake_st.st_reparse_tag = 0xA0000003
            fake_st.st_file_attributes = 0x0400
            with mock.patch("os.lstat", return_value=fake_st):
                res_sym = audit.audit_binary_net_seal(p)
            self.assertFalse(res_sym["ok"])
            self.assertTrue(any("CWE-59" in e for e in res_sym["errors"]))

    def test_validate_pack_llms_txt_valid_and_boundary_cases(self) -> None:
        inline_sheet = (
            "# bv2emit-pack\n"
            "needs: fs.read\n"
            "fails: symlink_refused, path_traversal\n"
            "provide: audit.binary_net_seal\n"
        )
        res = audit.validate_pack_llms_txt(inline_sheet)
        self.assertTrue(res["ok"], res["errors"])
        self.assertEqual(res["gate"], "NXH-W8-11")
        self.assertEqual(res["contracts"]["needs"], "fs.read")
        self.assertEqual(res["contracts"]["fails"], "symlink_refused, path_traversal")
        self.assertEqual(res["contracts"]["provide"], "audit.binary_net_seal")

        # YAML bullet style supported.
        yaml_sheet = "needs:\n  - fs.read\nfails:\n  - invalid_schema\nprovide:\n  - emit.v2\n"
        self.assertTrue(audit.validate_pack_llms_txt(yaml_sheet)["ok"])

        # Exact size boundary: 2047 bytes passes, 2048 bytes fails (< 2 KiB strict).
        header = "needs: fs.read\nfails: none\nprovide: pack\n"
        pad_ok = header + ("x" * (2047 - len(header.encode("utf-8"))))
        self.assertEqual(len(pad_ok.encode("utf-8")), 2047)
        self.assertTrue(audit.validate_pack_llms_txt(pad_ok)["ok"])
        pad_over = pad_ok + "y"
        self.assertEqual(len(pad_over.encode("utf-8")), 2048)
        res_over = audit.validate_pack_llms_txt(pad_over)
        self.assertFalse(res_over["ok"])
        self.assertTrue(any("< 2048" in e for e in res_over["errors"]))

        # Empty, whitespace-only, BOM, invalid UTF-8, missing/empty/duplicate keys, control chars.
        for bad in (
            "",
            "   \n\t\n",
            "\ufeff" + header,
            b"\xff\xfeinvalid",
            "needs: fs.read\nfails: none\n",
            "needs:\nfails: none\nprovide: pack\n",
            "needs: fs.read\nneeds: net.http\nfails: none\nprovide: pack\n",
            header + "\x00",
            header + "\x07",
            header + "\x7f",
        ):
            self.assertFalse(audit.validate_pack_llms_txt(bad)["ok"], msg=repr(bad))

        # File path validation (normal + oversized).
        with tempfile.TemporaryDirectory() as tmp:
            ok_path = Path(tmp) / "llms.txt"
            ok_path.write_text(inline_sheet, encoding="utf-8")
            self.assertTrue(audit.validate_pack_llms_txt(ok_path)["ok"])

            big_path = Path(tmp) / "big_llms.txt"
            big_path.write_bytes(pad_over.encode("utf-8"))
            self.assertFalse(audit.validate_pack_llms_txt(big_path)["ok"])

        with self.assertRaises(ValueError):
            audit.validate_pack_llms_txt(inline_sheet, max_bytes=2049)

    def test_preflight_seed_v0030_upgrade_readonly_against_real_seed_json(self) -> None:
        repo_seed = Path(__file__).resolve().parents[2] / ".github" / "release" / "seed.json"
        before_bytes = repo_seed.read_bytes()

        res = audit.preflight_seed_v0030_upgrade()
        after_bytes = repo_seed.read_bytes()
        self.assertEqual(before_bytes, after_bytes, "seed.json must never be mutated!")
        self.assertTrue(res["ok"], res["errors"])
        self.assertFalse(res["pin_mutated"])
        self.assertEqual(res["current_tag"], "v0.0.30")
        self.assertFalse(res["vulnerable_to_advisories"])
        self.assertFalse(res["upgrade_allowed"])
        self.assertEqual(res["advisory_summary"], {
            "total": 16,
            "fixed_in_0_0_29": 12,
            "critical_in_0_0_29": 2,
            "fixed_in_0_0_30": 4,
            "cve_id_assigned": 0,
            "cve_status": "unassigned",
        })
        self.assertEqual(len(res["advisories"]), 16)
        self.assertIn("GHSA-hh62-5ghf-rc9x", {a["ghsa_id"] for a in res["advisories"]})
        self.assertTrue(all(a["cve_id"] is None for a in res["advisories"]))

        # Older v0.0.28 seed is flagged as affected by advisories below 0.0.30.
        with tempfile.TemporaryDirectory() as tmp:
            old_seed = Path(tmp) / "seed.json"
            old_seed.write_text(json.dumps({
                "tag": "v0.0.28",
                "sha256": {p: _hex(f"v0.0.28-{p}") for p in audit.REQUIRED_SEED_PLATFORMS},
            }), encoding="utf-8")
            res_old = audit.preflight_seed_v0030_upgrade(seed_path=old_seed)
            self.assertTrue(res_old["ok"], res_old["errors"])
            self.assertEqual(res_old["current_tag"], "v0.0.28")
            self.assertTrue(res_old["vulnerable_to_advisories"])
            self.assertFalse(res_old["upgrade_allowed"])

    def test_preflight_seed_v0030_upgrade_validates_candidate_manifest(self) -> None:
        good_cand = {
            "tag": "v0.0.30",
            "sha256": {
                "linux-arm64": _hex("v0.0.30-linux-arm64"),
                "linux-x86_64": _hex("v0.0.30-linux-x86_64"),
                "macos-arm64": _hex("v0.0.30-macos-arm64"),
                "windows-x86_64": _hex("v0.0.30-windows-x86_64"),
            },
        }
        res_ok = audit.preflight_seed_v0030_upgrade(candidate_manifest=good_cand)
        self.assertTrue(res_ok["ok"], res_ok["errors"])
        self.assertTrue(res_ok["candidate_manifest_valid"])
        self.assertTrue(res_ok["upgrade_allowed"])
        self.assertEqual(res_ok["missing_platforms"], [])
        self.assertFalse(res_ok["pin_mutated"])

        # Tag < v0.0.30 rejected.
        old_cand = {**good_cand, "tag": "v0.0.29"}
        res_old = audit.preflight_seed_v0030_upgrade(candidate_manifest=old_cand)
        self.assertFalse(res_old["upgrade_allowed"])
        self.assertFalse(res_old["ok"])

        # Missing platform rejected.
        miss_cand = {
            "tag": "v0.0.30",
            "sha256": {k: v for k, v in good_cand["sha256"].items() if k != "windows-x86_64"},
        }
        res_miss = audit.preflight_seed_v0030_upgrade(candidate_manifest=miss_cand)
        self.assertFalse(res_miss["upgrade_allowed"])
        self.assertEqual(res_miss["missing_platforms"], ["windows-x86_64"])

        # Duplicate SHA-256 reused across platforms rejected.
        dup_sha = _hex("same")
        dup_cand = {
            "tag": "v0.0.30",
            "sha256": {p: dup_sha for p in audit.REQUIRED_SEED_PLATFORMS},
        }
        res_dup = audit.preflight_seed_v0030_upgrade(candidate_manifest=dup_cand)
        self.assertFalse(res_dup["upgrade_allowed"])
        self.assertTrue(any("duplicate digest" in e for e in res_dup["errors"]))

        # Unexpected platform or invalid digest rejected.
        extra_cand = {
            "tag": "v0.0.31",
            "sha256": {**good_cand["sha256"], "freebsd-x86_64": _hex("freebsd")},
        }
        self.assertFalse(audit.preflight_seed_v0030_upgrade(candidate_manifest=extra_cand)["upgrade_allowed"])

        zero_cand = {
            "tag": "v0.0.30",
            "sha256": {**good_cand["sha256"], "linux-arm64": "0" * 64},
        }
        self.assertFalse(audit.preflight_seed_v0030_upgrade(candidate_manifest=zero_cand)["upgrade_allowed"])

    def test_cli_readonly_preflight_and_llms_txt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            llms = Path(tmp) / "llms.txt"
            llms.write_text("needs: fs.read\nfails: none\nprovide: test\n", encoding="utf-8")
            with mock.patch("builtins.print"):
                rc = audit.main(["--validate-llms-txt", str(llms)])
            self.assertEqual(rc, 0)
            with mock.patch("builtins.print"):
                rc_seed = audit.main(["--preflight-seed"])
            self.assertEqual(rc_seed, 0)


if __name__ == "__main__":
    unittest.main()
