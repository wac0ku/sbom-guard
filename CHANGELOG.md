# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-02

### Added

- Rules for all 12 required data fields of BSI TR-03183-2 v2.1.0 (§5.2.1, §5.2.2):
  `TR-SBOM-CREATOR`, `TR-SBOM-TIMESTAMP`, `TR-COMP-CREATOR`, `TR-COMP-NAME`,
  `TR-COMP-VERSION`, `TR-DEPENDENCIES`, `TR-DEP-COMPLETENESS`,
  `TR-PROP-EXECUTABLE`, `TR-PROP-ARCHIVE`, `TR-PROP-STRUCTURED`. 14 rules in total.
- Extended internal model and CycloneDX 1.6 parser (creators, timestamp,
  dependency graph, `bsi:component:*` properties).
- Coverage mapping against the primary source in `docs/tr-03183-2-mapping.md`.
- English `README.md`, German `README.de.md`, PyPI metadata, release workflow
  with Trusted Publishing.

### Changed

- `TR-FILENAME` now applies per component (§5.2.2), not only to the primary one.
- `TR-HASH-512` checks `externalReferences[type="distribution"].hashes` (§8.2)
  instead of the component's own `hashes`.
- All rule `section` references point to the correct TR sections.

### Not yet implemented

- `enrich`, `gen`, `archive` (stubs, exit code 2), SARIF output, SPDX input.

## [0.1.0]

### Added

- Repository skeleton (uv, ruff, pytest, GitHub Actions CI on Python 3.11-3.13).
- Internal format-neutral model and CycloneDX JSON parser.
- `sbom-guard check` with text and JSON report and a CI exit code.
- First four rules: `TR-SPEC-VERSION`, `TR-HASH-512`, `TR-LIC-SPDX`, `TR-FILENAME`.
- Conformant and broken test fixtures.

[0.2.0]: https://github.com/wac0ku/sbom-guard/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/wac0ku/sbom-guard/releases/tag/v0.1.0
