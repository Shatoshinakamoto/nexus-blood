# Changelog (`nexus-blood` / `bloodv2`)

All notable changes to this fork are documented in this file.

## Unreleased — 2027-01-02 (`NXH-W9-13` / `NXH-W11-03`)

### Security & Compiler Seed
- **Bumped bootstrap compiler seed `v0.0.28` -> `v0.0.30` in `.github/release/seed.json` and `skills/blood/SKILL.md` (lines 18 and 178).**
  - Re-checked `anomalyco/blood` releases and advisories via GitHub API on `2027-01-02`: `v0.0.30` (`published 2027-01-01T02:42:17Z`) is the newest `v0.x` compiler release with zero published advisories affecting it. Published advisories affect versions below `0.0.30` (https://github.com/anomalyco/blood/security/advisories). Reachability of those advisories during builds has not been checked.
  - Downloaded `SHA256SUMS.txt` and all 4 official `v0.0.30` archives from `https://github.com/anomalyco/blood/releases/download/v0.0.30/`, computed local SHA-256 digests with Python `hashlib.sha256`, and verified exact 3-way match against both `SHA256SUMS.txt` and GitHub API asset `digest` values (never copied from upstream's `seed.json`):
    - `linux-arm64` (`blood-0.0.30-linux-arm64.tar.gz`, `132586960` bytes): `db755c912a1de54152ba1cb7bebcc0cf7266356416df4f29e650df3bae96a387`
    - `linux-x86_64` (`blood-0.0.30-linux-x86_64.tar.gz`, `136224757` bytes): `634709a5df3dcea0b6922ad6d48c426cfe92987f1457c4a13e678ab4915cf1ab`
    - `macos-arm64` (`blood-0.0.30-macos-arm64.tar.gz`, `130740091` bytes): `302e8fa1c7cdf15822870f8c4577eb7fd1f4796f06beedba6f545f2ac55007ed`
    - `windows-x86_64` (`blood-0.0.30-windows-x86_64.zip`, `117221685` bytes): `cd2afe5aeeb4a63d72cf7800b27bb349a99b069ddbae7592852778dbf9fddbec`
  - Added missing advisory `GHSA-hh62-5ghf-rc9x` (`medium`, `<= 0.0.28` -> `0.0.29`, generated Protobuf decoders can overflow the stack on nested messages below `max_depth`) to `docs/UPSTREAM-BLOOD-SYNC-LEDGER.md` and `tools/bv2emit/seal_and_llms_txt_audit.py`.
  - Replaced `"15 GHSAs"` / `"15 published"` wording in `docs/UPSTREAM-BLOOD-SYNC-LEDGER.md` and `tools/bv2emit/seal_and_llms_txt_audit.py` with `"published advisories affect versions below 0.0.30 (https://github.com/anomalyco/blood/security/advisories)"`.
  - Updated `tools/bv2emit/test_seal_and_llms_txt_audit.py` to assert the real `seed.json` is `v0.0.30` (16 listed advisories incl. `GHSA-hh62-5ghf-rc9x`) while keeping a temp-file negative test for `v0.0.28`.
  - See [SECURITY-LOG.md](SECURITY-LOG.md) and `HistoryTest/` for details.

### Verification & Platform Status
- `windows-x86_64`: tested locally using extracted official `blood-0.0.30-windows-x86_64.zip` (`blood 0.0.30 (#29ac5249, store vintage #0a10e4f8)`) with an isolated temp `--db` store and `--offline`:
  - `blood check --offline compiler/ir/version.blood` -> `ok: check` (exit `0`).
  - `blood check --offline compiler/drive/skill_drift_tests.blood` -> `ok: check` (exit `0`).
  - Native via MSVC `vcvars64.bat`: `compiler/ir/version_tests.blood` -> `2/2` passed (exit `0`); `std/text_tests.blood` -> `97/97` passed (exit `0`).
  - Native `skill_drift_tests.blood` subset (7 tests): `6/7` passed; `SKILL.md install versions match .github/release/seed.json` failed at line 1196 because this fork's `README.md` no longer contains `https://blood-lang.org/install.sh`. Separate Python check confirmed `SKILL.md` and `seed.json` both pin `0.0.30` (`chars=19136/19200`, `max_line=497/600`, `blood_repo=true`).
  - `python -m unittest discover -s tools/bv2emit -p "test_*.py" -t tools/bv2emit` -> `Ran 148 tests in 519.617s` `OK` (exit `0`).
- `linux-arm64`: **not built locally**.
- `linux-x86_64`: **not built locally**.
- `macos-arm64`: **not built locally**.
- No release workflow was started.
