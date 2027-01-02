# Security Log (`nexus-blood` / `bloodv2`)

Security-relevant changes, seed updates, and advisory reconciliations for this fork.

## 2027-01-02 — Bootstrap compiler seed `v0.0.28` -> `v0.0.30` (`NXH-W9-13` / `NXH-W11-03`)

- **Change:** Updated `.github/release/seed.json` and `skills/blood/SKILL.md` (lines 18 and 178) from `v0.0.28` to `v0.0.30`.
- **Advisory context:** Published advisories affect versions below `0.0.30` (https://github.com/anomalyco/blood/security/advisories). Re-checked on `2027-01-02` via `gh api repos/anomalyco/blood/security-advisories`: 16 published advisories affect `<= 0.0.28` (2 critical: `GHSA-mq3g-3x9j-x2rh`, `GHSA-q227-638j-wvfx`), 4 of those also affect `<= 0.0.29` (`GHSA-44pw-pmqq-h9f9`, `GHSA-jrgg-cg7q-72fw`, `GHSA-q6xh-4cr9-gqgc`, `GHSA-rc92-4mg4-7277`), and 0 affect `0.0.30`. `cve_id` values remain unassigned in the GitHub API snapshot.
- **Reachability statement:** Nobody has checked which of these advisories can be reached during a build.
- **Ledger correction:** Added the previously missing advisory `GHSA-hh62-5ghf-rc9x` (`medium`, `<= 0.0.28` -> `0.0.29`, generated Protobuf decoders can overflow the stack on nested messages below `max_depth`) to `docs/UPSTREAM-BLOOD-SYNC-LEDGER.md` and `tools/bv2emit/seal_and_llms_txt_audit.py`. Removed hardcoded `"15 GHSAs"` / `"15 published"` text in those files and pointed to the advisory list URL.
- **Integrity verification (3-way SHA-256 match, downloaded directly from official GitHub release `v0.0.30`):**
  - `blood-0.0.30-linux-arm64.tar.gz` (`132586960` bytes): `db755c912a1de54152ba1cb7bebcc0cf7266356416df4f29e650df3bae96a387` — local == `SHA256SUMS.txt` == GitHub API asset `digest`
  - `blood-0.0.30-linux-x86_64.tar.gz` (`136224757` bytes): `634709a5df3dcea0b6922ad6d48c426cfe92987f1457c4a13e678ab4915cf1ab` — local == `SHA256SUMS.txt` == GitHub API asset `digest`
  - `blood-0.0.30-macos-arm64.tar.gz` (`130740091` bytes): `302e8fa1c7cdf15822870f8c4577eb7fd1f4796f06beedba6f545f2ac55007ed` — local == `SHA256SUMS.txt` == GitHub API asset `digest`
  - `blood-0.0.30-windows-x86_64.zip` (`117221685` bytes): `cd2afe5aeeb4a63d72cf7800b27bb349a99b069ddbae7592852778dbf9fddbec` — local == `SHA256SUMS.txt` == GitHub API asset `digest`
- **Build & test posture:**
  - `windows-x86_64`: exercised locally with extracted `blood 0.0.30` (`version.blood` check ok, `skill_drift_tests.blood` check ok, native `version_tests.blood` `2/2`, native `std/text_tests.blood` `97/97`, native `skill_drift_tests.blood` subset `6/7` with forked `README.md` line 1196 noted, `bv2emit` unit suite `148/148`).
  - `linux-arm64`, `linux-x86_64`, `macos-arm64`: **not built locally**.
  - Experimental Blood remains `default_enabled: false` on Windows. No release workflow was started.
- **Audit status:** Pending pull request against `dev` and Claude audit before merge.
