# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.5.x` | Yes |
| `< 0.5.0` | No |

## Reporting a Vulnerability

Do not disclose vulnerabilities in public issues, discussions, or pull requests.
Report vulnerabilities privately via
[GitHub Private Vulnerability Reporting](https://github.com/rad-ox/vlint/security/advisories/new).

Include the output of `vlint --version`, your OS and architecture, the exact
command and observed result, and a minimal `vlint.toml` and V or Makefile
reproducer as applicable. Include the canonical rule ID (for example,
`ffi-tos-c-call-hazard`) if relevant. Describe the impact and any conditions
needed to trigger it. Remove credentials and unrelated private data.

## Security Model and Verification

- **Deterministic offline linting.** Given the same inputs and policy, `vlint`
  analyzes local files without network access or running the V code or Makefile
  under inspection. The repository Makefile exports
  `V_C_ERROR_BUG_REPORT_DISABLED=1` for V tooling. Toolchain installation and
  corpus fetching are separate operations and can require network access.
- **Fail-closed policy and baseline integrity.** Operational errors exit `2`:
  `VL-E001` for unavailable policy, `VL-E002` for unknown rules or invalid
  severities, `VL-E003` for invalid arguments, policy or input, `VL-E004` for
  unreadable lint input, and `VL-E005` for baseline integrity or maintenance
  failures. `VL000` parse and invalid-suppression diagnostics cannot be
  baselined and block baseline writes.
- **Pinned build inputs.** `make toolchain` checks the pinned V archive and
  compiler binary for the host platform (`linux-x64`, `linux-arm64`,
  `macos-arm64`, or `macos-x64`) against the SHA-256 values in `toolchain.lock`
  and checks the compiler version. Before patching local copies,
  `scripts/prepare-flat.sh` verifies the upstream `vlib/v/flat` and
  `vlib/v/pref` files it patches by SHA-256. `make bridge-provenance` checks the
  vendored MIT DRIFT V bridge against `bridges/drift_v/PROVENANCE.sha256`, which
  records the upstream reference and hashes of the local copy.
- **Private staged snapshot.** `scripts/pre-commit-vlint.sh` creates its snapshot
  directory with `umask 077`. It restores regular stage-0 files from exact Git
  index blobs, so checkout filters and unstaged edits cannot change the staged
  inputs, siblings, or in-repository policy it checks. An explicitly configured
  policy outside the repository is read in place.
- **Deterministic release packaging.** With identical inputs and epoch,
  `scripts/package.sh` builds a per-platform release archive (`linux-x64`,
  `linux-arm64`, `macos-arm64`) with normalized ordering, timestamps, ownership,
  permissions, and gzip metadata. `SHA256SUMS` records the archive digests
  alongside the archives and payload digests inside each archive. Checksums
  detect mismatches; they are not signatures.
- **Manual-memory checks.** `make lsan` runs the lifetime test with
  ASan, LSan, and UBSan under `-gc none`. `make sanitize` runs the broader
  `-gc none` test suite with ASan and UBSan (leak detection off by default)
  and requires the DRIFT CLI.
