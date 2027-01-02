#!/usr/bin/env python3
"""Wave N10 security & supply-chain audits for `bloodv2` (pure Python stdlib).

Implements three read-only, fail-closed gates:
  - `audit_binary_net_seal` (`NXH-W9-01`): validates `.Net`/companion binary seal
    metadata (e.g., opt-in `llama.blood` companion), rejecting missing/invalid
    SHA-256 digests, unsigned companions, wildcards or unexpected network
    capability declarations, missing loopback auth-proxy guards, and vulnerable
    `<= 0.0.28` Blood compiler tags.
  - `validate_pack_llms_txt` (`NXH-W8-11`): validates offline `< 2 KiB`
    `llms.txt` capability sheets, requiring explicit non-empty
    `needs`/`fails`/`provide` keys while rejecting empty, oversized, duplicate,
    invalid-UTF-8, BOM, or control-character payloads.
  - `preflight_seed_v0030_upgrade` (`NXH-W9-13`): reads `.github/release/seed.json`
    strictly read-only (NEVER mutating it), reports the current pin,
    lists the published upstream GHSAs where published advisories affect
    versions below `0.0.30` (https://github.com/anomalyco/blood/security/advisories;
    `cve_id` unassigned), and
    checks whether a candidate `>= v0.0.30` manifest contains valid distinct
    SHA-256 digests for all 4 required platforms (`linux-arm64`, `linux-x86_64`,
    `macos-arm64`, `windows-x86_64`).

Security controls:
  - CWE-22: Safe relative name validation; rejects traversal, drive prefixes,
    absolute paths, and NUL/control bytes.
  - CWE-59: Refuses symlinks and Windows reparse points via `os.lstat` and
    `O_NOFOLLOW` + `os.fstat` identity verification (reusing `slsa_provenance_v1`).
  - CWE-78: Never invokes subprocesses or a shell.
  - CWE-400: Strict byte caps on files and `< 2048` byte cap on `llms.txt`.
  - Constant-time SHA-256 comparison via `hmac.compare_digest`.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from collections.abc import Collection
from pathlib import Path
from typing import Any

try:
    from . import slsa_provenance_v1 as _slsa
except ImportError:
    import slsa_provenance_v1 as _slsa

CAPABILITY_CONTRACT: dict[str, list[str]] = {
    "needs": ["fs.read"],
    "fails": [
        "symlink_refused",
        "reparse_point_refused",
        "path_traversal",
        "missing_sha256",
        "unsigned_companion",
        "unexpected_net_capability",
        "vulnerable_blood_version",
        "oversized_llms_txt",
        "missing_contract_key",
        "control_char_rejected",
        "invalid_seed_manifest",
    ],
    "provide": [
        "audit.binary_net_seal",
        "audit.pack_llms_txt",
        "audit.seed_v0030_preflight",
    ],
}

MAX_LLMS_TXT_BYTES = 2048
MAX_SEAL_JSON_BYTES = 256 * 1024
MAX_NET_CAPS = 64
MAX_CAP_NAME_LEN = 128
MAX_SIGNER_LEN = 256
MIN_PATCHED_BLOOD_VERSION: tuple[int, int, int] = (0, 0, 30)

REQUIRED_SEED_PLATFORMS: tuple[str, ...] = (
    "linux-arm64",
    "linux-x86_64",
    "macos-arm64",
    "windows-x86_64",
)

REQUIRED_LLMS_TXT_KEYS: tuple[str, ...] = ("needs", "fails", "provide")

_SEMVER_TAG_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)\Z")
_NET_CAP_RE = re.compile(r"^[a-z][a-z0-9_.:-]{0,127}\Z")
_WILDCARD_NET_CAPS = frozenset({"*", "all", "any", "unrestricted", "net.all", "net.*"})
_LLMS_KEY_LINE_RE = re.compile(
    r"^[ \t]*(?:[-*][ \t]+)?(?:\*\*)?(needs|fails|provide)(?:\*\*)?[ \t]*:[ \t]*(.*?)[ \t]*\Z"
)
_LLMS_LIST_ITEM_RE = re.compile(r"^[ \t]+(?:[-*])[ \t]+(.+?)[ \t]*\Z")
_ZERO_SHA256 = "0" * 64

# Published upstream anomalyco/blood GitHub Security Advisories:
# published advisories affect versions below 0.0.30
# (https://github.com/anomalyco/blood/security/advisories).
# Snapshot recorded in docs/UPSTREAM-BLOOD-SYNC-LEDGER.md (`cve_id` unassigned in GitHub API).
BLOOD_LE_0_0_28_ADVISORIES: tuple[dict[str, Any], ...] = (
    {
        "ghsa_id": "GHSA-mq3g-3x9j-x2rh",
        "severity": "critical",
        "affected": "<= 0.0.28",
        "patched_in": "0.0.29",
        "cve_id": None,
        "summary": "pkg/tls/awslc does not enforce signature-digest or minimum RSA key-size checks on peer chains",
    },
    {
        "ghsa_id": "GHSA-q227-638j-wvfx",
        "severity": "critical",
        "affected": "<= 0.0.28",
        "patched_in": "0.0.29",
        "cve_id": None,
        "summary": "bsqlite sqlite3_log forwards SQLite format strings directly to libc vsnprintf",
    },
    {
        "ghsa_id": "GHSA-rfwf-qxc5-m37h",
        "severity": "high",
        "affected": "<= 0.0.28",
        "patched_in": "0.0.29",
        "cve_id": None,
        "summary": "pkg/kv WriteTx overlay uses a fixed-seed linear-probing hash table for caller keys",
    },
    {
        "ghsa_id": "GHSA-g7fm-gc7q-44g5",
        "severity": "high",
        "affected": "<= 0.0.28",
        "patched_in": "0.0.29",
        "cve_id": None,
        "summary": "pkg/sql boolean clause combinators omit outer parentheses around OR groups",
    },
    {
        "ghsa_id": "GHSA-6cm7-gxgr-vvg9",
        "severity": "high",
        "affected": "<= 0.0.28",
        "patched_in": "0.0.29",
        "cve_id": None,
        "summary": "Release scripts interpolate unvalidated manifest fields and use a predictable seed directory",
    },
    {
        "ghsa_id": "GHSA-6gpg-65jr-9r2f",
        "severity": "high",
        "affected": "<= 0.0.28",
        "patched_in": "0.0.29",
        "cve_id": None,
        "summary": "Windows installer lacks strict -Version validation and uninstaller -PurgeCache follows junctions",
    },
    {
        "ghsa_id": "GHSA-fh5c-w35h-j4m2",
        "severity": "high",
        "affected": "<= 0.0.28",
        "patched_in": "0.0.29",
        "cve_id": None,
        "summary": "pkg/http/h2 and pkg/grpc do not bound aggregate retained inbound headers across open streams",
    },
    {
        "ghsa_id": "GHSA-mqvp-pjv7-rg64",
        "severity": "high",
        "affected": "<= 0.0.28",
        "patched_in": "0.0.29",
        "cve_id": None,
        "summary": "pkg/git parses commit and tag headers with last-wins semantics instead of positional order",
    },
    {
        "ghsa_id": "GHSA-g8fj-h9pw-wf75",
        "severity": "medium",
        "affected": "<= 0.0.28",
        "patched_in": "0.0.29",
        "cve_id": None,
        "summary": "pkg/grpc and pkg/jwt index untrusted stream IDs and JSON keys in unseeded Map/Set",
    },
    {
        "ghsa_id": "GHSA-hh62-5ghf-rc9x",
        "severity": "medium",
        "affected": "<= 0.0.28",
        "patched_in": "0.0.29",
        "cve_id": None,
        "summary": "Generated Protobuf decoders can overflow the stack on nested messages below max_depth",
    },
    {
        "ghsa_id": "GHSA-7gx4-v2c3-hjjc",
        "severity": "medium",
        "affected": "<= 0.0.28",
        "patched_in": "0.0.29",
        "cve_id": None,
        "summary": "blood rewrite --apply can execute filter commands from a repository's .git/config",
    },
    {
        "ghsa_id": "GHSA-v33x-2cfc-g365",
        "severity": "low",
        "affected": "<= 0.0.28",
        "patched_in": "0.0.29",
        "cve_id": None,
        "summary": "pkg/quic indexes peer-chosen connection IDs in an unseeded std.Map",
    },
    {
        "ghsa_id": "GHSA-q6xh-4cr9-gqgc",
        "severity": "high",
        "affected": "<= 0.0.29",
        "patched_in": "0.0.30",
        "cve_id": None,
        "summary": "Rebinding a borrowed-mode local can leave inline slot borrows active in safe code",
    },
    {
        "ghsa_id": "GHSA-44pw-pmqq-h9f9",
        "severity": "high",
        "affected": "<= 0.0.29",
        "patched_in": "0.0.30",
        "cve_id": None,
        "summary": "pkg/grammar tag-dispatch table grows quadratically with exclude and trigger length",
    },
    {
        "ghsa_id": "GHSA-jrgg-cg7q-72fw",
        "severity": "medium",
        "affected": "<= 0.0.29",
        "patched_in": "0.0.30",
        "cve_id": None,
        "summary": "pkg/walk ignore-file glob scanning can stall on crafted brace groups or unclosed classes",
    },
    {
        "ghsa_id": "GHSA-rc92-4mg4-7277",
        "severity": "medium",
        "affected": "<= 0.0.29",
        "patched_in": "0.0.30",
        "cve_id": None,
        "summary": "Non-Windows AArch64 builds with Clang 16 or 17 lack inline stack-probe support",
    },
)


def _default_seed_path() -> Path:
    return Path(__file__).resolve().parents[2] / ".github" / "release" / "seed.json"


def _parse_semver_tag(tag: Any) -> tuple[int, int, int] | None:
    if not isinstance(tag, str):
        return None
    m = _SEMVER_TAG_RE.fullmatch(tag)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _has_forbidden_control_char(text: str) -> int | None:
    for ch in text:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            return cp
        if (cp < 0x20 and ch not in ("\n", "\r", "\t")) or cp == 0x7F:
            return cp
    return None


def _read_bounded_bytes_safe(path: Path, *, max_bytes: int, label: str) -> bytes:
    """Read a regular non-symlink/non-reparse file safely with a hard byte cap (CWE-59, CWE-400)."""
    st = _slsa.refuse_if_symlink_or_reparse(path, label=label, must_exist=True, require_regular=True)
    assert st is not None
    if st.st_size > max_bytes:
        raise ValueError(f"{label} exceeds {max_bytes} bytes ({st.st_size} bytes) (CWE-400)")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f"{label} changed to non-regular file (CWE-59)")
        if not _slsa._same_file_identity(st, fst):
            raise ValueError(f"{label} identity changed during open (CWE-59)")
        if fst.st_size > max_bytes:
            raise ValueError(f"{label} exceeds {max_bytes} bytes ({fst.st_size} bytes) (CWE-400)")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(4096, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{label} exceeds {max_bytes} bytes during read (CWE-400)")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _format_advisory_summary() -> dict[str, Any]:
    fixed_29 = [a for a in BLOOD_LE_0_0_28_ADVISORIES if a["patched_in"] == "0.0.29"]
    fixed_30 = [a for a in BLOOD_LE_0_0_28_ADVISORIES if a["patched_in"] == "0.0.30"]
    critical_29 = [a for a in fixed_29 if a["severity"] == "critical"]
    cve_assigned = [a for a in BLOOD_LE_0_0_28_ADVISORIES if a["cve_id"] is not None]
    return {
        "total": len(BLOOD_LE_0_0_28_ADVISORIES),
        "fixed_in_0_0_29": len(fixed_29),
        "critical_in_0_0_29": len(critical_29),
        "fixed_in_0_0_30": len(fixed_30),
        "cve_id_assigned": len(cve_assigned),
        "cve_status": "unassigned",
    }


def _validate_seed_sha256_map(sha_map: Any, *, label: str) -> tuple[dict[str, str], list[str]]:
    errors: list[str] = []
    cleaned: dict[str, str] = {}
    if not isinstance(sha_map, dict):
        return cleaned, [f"{label}.sha256 must be a JSON object"]

    for plat in REQUIRED_SEED_PLATFORMS:
        if plat not in sha_map:
            errors.append(f"{label}.sha256 missing required platform {plat!r}")
            continue
        digest = sha_map[plat]
        if not _slsa.is_valid_sha256_hex(digest):
            errors.append(f"{label}.sha256[{plat!r}] must be 64 lowercase hex chars")
            continue
        if digest == _ZERO_SHA256:
            errors.append(f"{label}.sha256[{plat!r}] must not be all-zero placeholder")
            continue
        cleaned[plat] = digest

    extra = sorted(set(sha_map.keys()) - set(REQUIRED_SEED_PLATFORMS))
    if extra:
        errors.append(f"{label}.sha256 contains unexpected platform keys: {extra}")

    seen_digests: dict[str, str] = {}
    for plat, digest in sorted(cleaned.items()):
        prior = seen_digests.get(digest)
        if prior is not None:
            errors.append(
                f"{label}.sha256 duplicate digest reused across {prior!r} and {plat!r}"
            )
        else:
            seen_digests[digest] = plat

    return cleaned, errors


def audit_binary_net_seal(
    seal_metadata: dict[str, Any] | str | Path,
    *,
    allowed_net_caps: Collection[str] = (),
    require_signed_companion: bool = True,
    expected_sha256: str | None = None,
) -> dict[str, Any]:
    """Fail-closed audit of `.Net`/companion binary seal metadata (`NXH-W9-01`).

    Validates binary identity, lowercase SHA-256 digest (and optional expected
    digest in constant time), explicit `.Net` seal flag, companion signature
    metadata, declared network capabilities against deny-by-default
    `allowed_net_caps`, mandatory `auth_proxy_required: True` when any network
    capability is declared, and patched `Blood >= 0.0.30` when `blood_version`
    is present.
    """
    errors: list[str] = []
    if isinstance(seal_metadata, (str, Path)):
        try:
            data = _slsa.read_json_safe(Path(seal_metadata), max_bytes=MAX_SEAL_JSON_BYTES)
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            return {
                "ok": False,
                "gate": "NXH-W9-01",
                "binary_name": None,
                "sha256": None,
                "net_seal": False,
                "companion_signed": False,
                "declared_net_caps": [],
                "unexpected_net_caps": [],
                "blood_version": None,
                "errors": [f"failed to load seal metadata safely: {exc}"],
            }
    else:
        data = seal_metadata

    if not isinstance(data, dict):
        return {
            "ok": False,
            "gate": "NXH-W9-01",
            "binary_name": None,
            "sha256": None,
            "net_seal": False,
            "companion_signed": False,
            "declared_net_caps": [],
            "unexpected_net_caps": [],
            "blood_version": None,
            "errors": ["seal metadata must be a JSON object"],
        }

    # Validate caller allow-list fail-closed.
    allow_set: set[str] = set()
    if isinstance(allowed_net_caps, (str, bytes)):
        errors.append("allowed_net_caps must be a collection of capability strings, not a bare string")
    else:
        for cap in allowed_net_caps:
            if not isinstance(cap, str) or not _NET_CAP_RE.fullmatch(cap) or cap in _WILDCARD_NET_CAPS:
                errors.append(f"invalid allowed_net_caps entry: {cap!r}")
            else:
                allow_set.add(cap)

    raw_name = data.get("binary_name")
    binary_name: str | None = None
    try:
        binary_name = _slsa._validate_safe_name(raw_name, "binary_name")
    except ValueError as exc:
        errors.append(str(exc))

    sha256_val = data.get("sha256")
    valid_sha: str | None = None
    if not _slsa.is_valid_sha256_hex(sha256_val):
        errors.append("missing or invalid lowercase SHA-256 digest in 'sha256'")
    elif sha256_val == _ZERO_SHA256:
        errors.append("all-zero placeholder SHA-256 digest rejected in 'sha256'")
    else:
        valid_sha = sha256_val

    if expected_sha256 is not None:
        if not _slsa.is_valid_sha256_hex(expected_sha256):
            errors.append("expected_sha256 must be 64 lowercase hex chars")
        elif valid_sha is not None and not _slsa.digest_equal(valid_sha, expected_sha256):
            errors.append("binary SHA-256 digest mismatch against expected_sha256")

    net_seal = data.get("net_seal") is True
    if not net_seal:
        errors.append(".Net seal flag ('net_seal') must be explicitly true")

    companion_signed = data.get("companion_signed") is True
    signer = data.get("signer")
    sig_sha = data.get("signature_sha256")
    if require_signed_companion:
        if not companion_signed:
            errors.append("unsigned companion rejected ('companion_signed' must be explicitly true)")
        else:
            if not isinstance(signer, str) or not signer.strip():
                errors.append("signed companion missing non-empty 'signer'")
            elif len(signer) > MAX_SIGNER_LEN or _has_forbidden_control_char(signer) is not None:
                errors.append("invalid 'signer' string (length or control character)")
            if not _slsa.is_valid_sha256_hex(sig_sha) or sig_sha == _ZERO_SHA256:
                errors.append("signed companion missing valid lowercase 'signature_sha256'")

    raw_caps = data.get("network_capabilities")
    declared_caps: list[str] = []
    unexpected_caps: list[str] = []
    if "network_capabilities" not in data:
        errors.append("missing explicit 'network_capabilities' declaration (use [] for offline companion)")
    elif not isinstance(raw_caps, list):
        errors.append("'network_capabilities' must be a list of strings")
    elif len(raw_caps) > MAX_NET_CAPS:
        errors.append(f"'network_capabilities' exceeds {MAX_NET_CAPS} entries (CWE-400)")
    else:
        seen_caps: set[str] = set()
        for idx, cap in enumerate(raw_caps):
            if not isinstance(cap, str) or not cap:
                errors.append(f"network_capabilities[{idx}] must be a non-empty string")
                continue
            if _has_forbidden_control_char(cap) is not None:
                errors.append(f"network_capabilities[{idx}] contains forbidden control character")
                continue
            if cap in _WILDCARD_NET_CAPS or "*" in cap:
                errors.append(f"wildcard network capability rejected: {cap!r}")
                unexpected_caps.append(cap)
                continue
            if not _NET_CAP_RE.fullmatch(cap):
                errors.append(f"malformed network capability token: {cap!r}")
                unexpected_caps.append(cap)
                continue
            if cap in seen_caps:
                errors.append(f"duplicate network capability declaration: {cap!r}")
                continue
            seen_caps.add(cap)
            declared_caps.append(cap)
            if cap not in allow_set:
                unexpected_caps.append(cap)
                errors.append(f"unexpected network capability declaration: {cap!r}")

    if declared_caps and data.get("auth_proxy_required") is not True:
        errors.append(
            "auth_proxy_required must be explicitly true when network_capabilities is non-empty (NXH-W9-01)"
        )

    blood_version = data.get("blood_version")
    if blood_version is not None:
        parsed_bv = _parse_semver_tag(blood_version)
        if parsed_bv is None:
            errors.append(f"invalid 'blood_version' semver string: {blood_version!r}")
        elif parsed_bv < MIN_PATCHED_BLOOD_VERSION:
            errors.append(
                f"vulnerable Blood version {blood_version!r} rejected; "
                "NXH-W9-01 requires >= v0.0.30 (published advisories affect versions below 0.0.30: "
                "https://github.com/anomalyco/blood/security/advisories)"
            )

    return {
        "ok": len(errors) == 0,
        "gate": "NXH-W9-01",
        "binary_name": binary_name,
        "sha256": valid_sha,
        "net_seal": net_seal,
        "companion_signed": companion_signed,
        "declared_net_caps": declared_caps,
        "unexpected_net_caps": unexpected_caps,
        "blood_version": blood_version if isinstance(blood_version, str) else None,
        "errors": errors,
    }


def validate_pack_llms_txt(
    content: str | bytes | Path,
    *,
    max_bytes: int = MAX_LLMS_TXT_BYTES,
) -> dict[str, Any]:
    """Validate an offline `< 2 KiB` `llms.txt` capability sheet (`NXH-W8-11`).

    Requires explicit non-empty `needs`, `fails`, and `provide` capability
    contract keys (inline `key: value` or indented YAML bullet items) and fails
    closed on empty, oversized (`>= max_bytes`), duplicate-key, invalid-UTF-8,
    UTF-8 BOM, or control-character sheets.
    """
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not (1 <= max_bytes <= MAX_LLMS_TXT_BYTES):
        raise ValueError(f"max_bytes must be int in 1..{MAX_LLMS_TXT_BYTES}")

    raw_bytes: bytes
    if isinstance(content, Path):
        try:
            raw_bytes = _read_bounded_bytes_safe(content, max_bytes=max_bytes - 1, label="llms.txt")
        except (OSError, ValueError) as exc:
            return {
                "ok": False,
                "gate": "NXH-W8-11",
                "byte_len": None,
                "max_bytes": max_bytes,
                "contracts": {},
                "errors": [f"failed to read llms.txt safely: {exc}"],
            }
    elif isinstance(content, bytes):
        raw_bytes = content
    elif isinstance(content, str):
        try:
            raw_bytes = content.encode("utf-8")
        except UnicodeEncodeError as exc:
            return {
                "ok": False,
                "gate": "NXH-W8-11",
                "byte_len": None,
                "max_bytes": max_bytes,
                "contracts": {},
                "errors": [f"llms.txt contains invalid Unicode surrogate: {exc}"],
            }
    else:
        return {
            "ok": False,
            "gate": "NXH-W8-11",
            "byte_len": None,
            "max_bytes": max_bytes,
            "contracts": {},
            "errors": [f"llms.txt content must be str, bytes, or Path, got {type(content).__name__}"],
        }

    byte_len = len(raw_bytes)
    errors: list[str] = []
    if byte_len == 0:
        errors.append("llms.txt is empty")
    if byte_len >= max_bytes:
        errors.append(f"llms.txt byte length {byte_len} must be strictly < {max_bytes} bytes (< 2 KiB)")
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        errors.append("llms.txt must not start with a UTF-8 BOM")

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        errors.append(f"llms.txt is not valid UTF-8: {exc}")
        return {
            "ok": False,
            "gate": "NXH-W8-11",
            "byte_len": byte_len,
            "max_bytes": max_bytes,
            "contracts": {},
            "errors": errors,
        }

    if byte_len > 0 and not text.strip():
        errors.append("llms.txt contains only whitespace")

    bad_cp = _has_forbidden_control_char(text)
    if bad_cp is not None:
        errors.append(f"llms.txt contains forbidden control character U+{bad_cp:04X}")

    contracts: dict[str, str] = {}
    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        m = _LLMS_KEY_LINE_RE.fullmatch(line)
        if not m:
            idx += 1
            continue
        key, inline_val = m.group(1), m.group(2).strip()
        if key in contracts:
            errors.append(f"duplicate capability contract key: {key!r}")
            idx += 1
            continue
        if inline_val:
            contracts[key] = inline_val
            idx += 1
            continue
        # Support YAML-style indented bullet items immediately following `key:`.
        items: list[str] = []
        look = idx + 1
        while look < len(lines):
            item_m = _LLMS_LIST_ITEM_RE.fullmatch(lines[look])
            if not item_m:
                break
            items.append(item_m.group(1).strip())
            look += 1
        contracts[key] = ", ".join(items)
        idx = look

    for key in REQUIRED_LLMS_TXT_KEYS:
        if key not in contracts:
            errors.append(f"missing required capability contract key: {key!r}")
        elif not contracts[key].strip():
            errors.append(f"capability contract key {key!r} must have a non-empty value")

    return {
        "ok": len(errors) == 0,
        "gate": "NXH-W8-11",
        "byte_len": byte_len,
        "max_bytes": max_bytes,
        "contracts": contracts,
        "errors": errors,
    }


def preflight_seed_v0030_upgrade(
    seed_path: Path | str | None = None,
    *,
    candidate_manifest: dict[str, Any] | str | Path | None = None,
) -> dict[str, Any]:
    """Read-only preflight audit for upgrading `.github/release/seed.json` (`NXH-W9-13`).

    NEVER modifies `seed.json`. Reports the current pin, lists the published
    upstream GHSAs (published advisories affect versions below 0.0.30:
    https://github.com/anomalyco/blood/security/advisories; `cve_id` unassigned),
    and verifies that an optional
    candidate `>= v0.0.30` manifest contains distinct valid lowercase SHA-256
    digests for all 4 required platforms before permitting a future pin bump.
    """
    resolved_seed_path = _default_seed_path() if seed_path is None else Path(seed_path)
    errors: list[str] = []
    advisory_summary = _format_advisory_summary()

    try:
        current_raw = _slsa.read_json_safe(resolved_seed_path, max_bytes=MAX_SEAL_JSON_BYTES)
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        return {
            "ok": False,
            "gate": "NXH-W9-13",
            "seed_path": str(resolved_seed_path),
            "pin_mutated": False,
            "current_tag": None,
            "current_sha256": {},
            "current_manifest_valid": False,
            "vulnerable_to_advisories": None,
            "advisory_summary": advisory_summary,
            "advisories": list(BLOOD_LE_0_0_28_ADVISORIES),
            "candidate_provided": candidate_manifest is not None,
            "candidate_tag": None,
            "candidate_manifest_valid": False,
            "missing_platforms": list(REQUIRED_SEED_PLATFORMS),
            "upgrade_allowed": False,
            "upgrade_block_reason": f"failed to read seed.json safely: {exc}",
            "errors": [f"failed to read seed.json safely: {exc}"],
        }

    current_tag: str | None = None
    current_sha256: dict[str, str] = {}
    current_errors: list[str] = []
    if not isinstance(current_raw, dict):
        current_errors.append("seed.json must be a JSON object")
    else:
        raw_tag = current_raw.get("tag")
        parsed_cur = _parse_semver_tag(raw_tag)
        if not isinstance(raw_tag, str) or not raw_tag.startswith("v") or parsed_cur is None:
            current_errors.append(f"seed.json has invalid tag: {raw_tag!r}")
        else:
            current_tag = raw_tag
        current_sha256, sha_errs = _validate_seed_sha256_map(current_raw.get("sha256"), label="seed.json")
        current_errors.extend(sha_errs)

    parsed_current = _parse_semver_tag(current_tag) if current_tag is not None else None
    vulnerable = parsed_current is not None and parsed_current < MIN_PATCHED_BLOOD_VERSION
    errors.extend(current_errors)

    candidate_tag: str | None = None
    candidate_sha256: dict[str, str] = {}
    candidate_errors: list[str] = []
    missing_platforms: list[str] = list(REQUIRED_SEED_PLATFORMS)
    candidate_valid = False
    upgrade_allowed = False
    block_reason: str | None = None

    if candidate_manifest is None:
        block_reason = "no candidate >= v0.0.30 manifest supplied; real multi-OS verified tarballs required (NXH-W9-13)"
    else:
        cand_obj: Any
        if isinstance(candidate_manifest, (str, Path)):
            try:
                cand_obj = _slsa.read_json_safe(Path(candidate_manifest), max_bytes=MAX_SEAL_JSON_BYTES)
            except (OSError, ValueError, UnicodeDecodeError) as exc:
                cand_obj = None
                candidate_errors.append(f"failed to load candidate manifest safely: {exc}")
        else:
            cand_obj = candidate_manifest

        if not candidate_errors and not isinstance(cand_obj, dict):
            candidate_errors.append("candidate manifest must be a JSON object")
        elif not candidate_errors:
            raw_ctag = cand_obj.get("tag")
            parsed_cand = _parse_semver_tag(raw_ctag)
            if not isinstance(raw_ctag, str) or not raw_ctag.startswith("v") or parsed_cand is None:
                candidate_errors.append(f"candidate manifest has invalid tag: {raw_ctag!r}")
            else:
                candidate_tag = raw_ctag
                if parsed_cand < MIN_PATCHED_BLOOD_VERSION:
                    candidate_errors.append(
                        f"candidate tag {raw_ctag!r} must be >= v0.0.30 "
                        "(published advisories affect versions below 0.0.30: "
                        "https://github.com/anomalyco/blood/security/advisories)"
                    )
            cand_sha_map = cand_obj.get("sha256")
            if isinstance(cand_sha_map, dict):
                missing_platforms = [p for p in REQUIRED_SEED_PLATFORMS if p not in cand_sha_map]
            candidate_sha256, c_sha_errs = _validate_seed_sha256_map(cand_sha_map, label="candidate_manifest")
            candidate_errors.extend(c_sha_errs)

        if not candidate_errors:
            candidate_valid = True
            missing_platforms = []
            upgrade_allowed = True
        else:
            block_reason = "; ".join(candidate_errors)
            errors.extend(candidate_errors)

    return {
        "ok": len(current_errors) == 0 and (candidate_manifest is None or candidate_valid),
        "gate": "NXH-W9-13",
        "seed_path": str(resolved_seed_path),
        "pin_mutated": False,
        "current_tag": current_tag,
        "current_sha256": current_sha256,
        "current_manifest_valid": len(current_errors) == 0,
        "vulnerable_to_advisories": vulnerable,
        "advisory_summary": advisory_summary,
        "advisories": list(BLOOD_LE_0_0_28_ADVISORIES),
        "candidate_provided": candidate_manifest is not None,
        "candidate_tag": candidate_tag,
        "candidate_sha256": candidate_sha256,
        "candidate_manifest_valid": candidate_valid,
        "missing_platforms": missing_platforms,
        "upgrade_allowed": upgrade_allowed,
        "upgrade_block_reason": block_reason,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only Wave N10 security & supply-chain audits for bloodv2."
    )
    parser.add_argument("--audit-seal", metavar="PATH", help="Validate binary .Net seal JSON metadata.")
    parser.add_argument(
        "--allow-net-cap",
        action="append",
        default=[],
        help="Explicitly allow a named network capability during --audit-seal.",
    )
    parser.add_argument("--validate-llms-txt", metavar="PATH", help="Validate an offline <2 KiB llms.txt file.")
    parser.add_argument(
        "--preflight-seed",
        action="store_true",
        help="Read-only preflight audit of .github/release/seed.json vs v0.0.30 advisory gate.",
    )
    parser.add_argument("--seed-path", metavar="PATH", help="Override read-only seed.json path.")
    parser.add_argument(
        "--candidate-manifest",
        metavar="PATH",
        help="Optional candidate >= v0.0.30 manifest JSON to check against 4-platform SHA-256 rules.",
    )
    args = parser.parse_args(argv)

    if args.audit_seal:
        res = audit_binary_net_seal(args.audit_seal, allowed_net_caps=args.allow_net_cap)
    elif args.validate_llms_txt:
        res = validate_pack_llms_txt(Path(args.validate_llms_txt))
    elif args.preflight_seed:
        res = preflight_seed_v0030_upgrade(args.seed_path, candidate_manifest=args.candidate_manifest)
    else:
        parser.error("specify one of --audit-seal, --validate-llms-txt, or --preflight-seed")
        return 2

    print(json.dumps(res, indent=2, sort_keys=True))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
