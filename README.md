# sbom-guard

**English** | [Deutsch](README.de.md)

**Checks SBOMs against the field requirements of BSI TR-03183-2 v2.1.0.**

SBOM *generation* is a solved and free problem (Syft, Trivy, cdxgen, cyclonedx-py).
What is missing is the *conformance* of the generated SBOMs to the field
requirements of **BSI TR-03183-2**. `sbom-guard` does not generate new SBOMs; it
checks existing ones and tells you, per field path, what is missing or malformed.

> [!IMPORTANT]
> **Disclaimer.** `sbom-guard` checks SBOMs against the *field requirements* of
> BSI TR-03183-2 v2.1.0. It makes **no** statement about legal or CRA compliance
> and is not legal advice.

## Status

v0.2.0 (alpha). Implemented: `sbom-guard check` for **CycloneDX** JSON. The rules
were verified against the primary source (BSI TR-03183-2 v2.1.0, PDF from
bsi.bund.de); the full field coverage is documented in
[`docs/tr-03183-2-mapping.md`](docs/tr-03183-2-mapping.md).

| Rule ID               | Requirement                                                | TR section    |
|-----------------------|------------------------------------------------------------|---------------|
| `TR-SPEC-VERSION`     | Current format version (CycloneDX >= 1.6 / SPDX >= 3.0.1)  | §4            |
| `TR-HASH-512`         | SHA-512 hash of the deliverable artifact present           | §5.2.2        |
| `TR-LIC-SPDX`         | License as SPDX identifier instead of free text            | §5.2.2 / §6.1 |
| `TR-FILENAME`         | Filename present for every component                       | §5.2.2        |
| `TR-SBOM-CREATOR`     | SBOM creator (email, otherwise URL)                        | §5.2.1        |
| `TR-SBOM-TIMESTAMP`   | Creation timestamp (RFC 3339; non-UTC is only a warning)   | §5.2.1        |
| `TR-COMP-CREATOR`     | Creator of every component (email, otherwise URL)          | §5.2.2        |
| `TR-COMP-NAME`        | Name of every component present                            | §5.2.2        |
| `TR-COMP-VERSION`     | Version of every component present                         | §5.2.2        |
| `TR-DEPENDENCIES`     | Component appears in the `dependencies` graph              | §5.2.2        |
| `TR-DEP-COMPLETENESS` | Completeness of dependencies stated                        | §5.2.2        |
| `TR-PROP-EXECUTABLE`  | `bsi:component:executable` set and valid                   | §5.2.2        |
| `TR-PROP-ARCHIVE`     | `bsi:component:archive` set and valid                      | §5.2.2        |
| `TR-PROP-STRUCTURED`  | `bsi:component:structured` set and valid                   | §5.2.2        |

**Honest coverage:** all 12 required data fields of §5.2.1 and §5.2.2 are
checked, plus the required format version (§4). "Checked" means: the field is
present and well-formed at the TR's CycloneDX 1.6 field path -- not that its
content is correct (whether the version really is the artifact's version, whether
`executable` matches the file, whether the dependency list actually *is*
complete cannot be judged from the SBOM alone). Where the TR leaves room, the
finding is only a warning (for example `aggregate: unknown`, the UTC
recommendation). Not covered: the conditional and optional fields
(§5.2.3-§5.2.5), the distinction "concluded" for licenses, and nested
`components[]`. Details and decisions:
[`docs/tr-03183-2-mapping.md`](docs/tr-03183-2-mapping.md).

The commands `enrich`, `gen` and `archive` are part of the planned scope but
**not implemented yet** (they exist as stubs and exit with code 2). SARIF output
is not implemented either.

## Installation

```bash
# from PyPI
pip install sbom-guard

# or as an isolated tool
uv tool install sbom-guard

# from the repository (development)
git clone https://github.com/wac0ku/sbom-guard
cd sbom-guard
uv sync
uv run sbom-guard --help
```

Requires Python 3.11 or newer.

## Usage

```bash
sbom-guard check <sbom.json>                 # text report, exit code for CI
sbom-guard check <sbom.json> --format json   # machine-readable
sbom-guard check <sbom.json> --spec-version 2.1.0
```

For every finding, `check` prints the **field path**, the **rule reference** (the
TR-03183-2 section) and a **severity**. Note that the report text and the
disclaimer printed by the CLI are currently in German.

### Exit codes

| Code | Meaning                                              |
|------|------------------------------------------------------|
| `0`  | Passed: no error findings (warnings do not fail)     |
| `1`  | At least one error finding (use this to fail CI)     |
| `2`  | Input or format error (and the unimplemented stubs)  |

### Example

```
$ sbom-guard check tests/fixtures/conformant.cdx.json
sbom-guard check  (tests/fixtures/conformant.cdx.json)  gegen BSI TR-03183-2 v2.1.0
14 Regel(n) ausgefuehrt.

OK - keine Befunde.

BESTANDEN  (0 Fehler, 0 Warnung(en))
```

```
$ sbom-guard check tests/fixtures/broken.cdx.json
...
NICHT BESTANDEN  (69 Fehler, 0 Warnung(en))
```

## Development

```bash
uv sync
uv run ruff check .
uv run ruff format --check .
uv run pytest
```

Tested against Python 3.11 / 3.12 / 3.13.

## Releasing

Releases are published by GitHub Actions
([`release.yml`](.github/workflows/release.yml)) when a tag `v*` is pushed. The
workflow runs the CI checks, builds with `uv build`, verifies that the tag equals
`project.version`, publishes to PyPI via Trusted Publishing (no API token in the
repository) and creates a GitHub release with the artifacts.

1. Bump the version in `pyproject.toml` and `src/sbom_guard/__init__.py`, update
   `CHANGELOG.md`, merge.
2. Tag and push: `git tag v0.2.0 && git push origin v0.2.0`.

The Trusted Publisher has to be set up once by the maintainer on pypi.org
(Publishing -> add a pending publisher): project `sbom-guard`, owner `wac0ku`,
repository `sbom-guard`, workflow `release.yml`, environment `pypi`. The GitHub
environment `pypi` must exist in the repository settings.

## Roadmap (rough)

- v0.2.0: `check` (CycloneDX) with all 12 required TR fields -- **current**
- next: `enrich`, `gen`, `archive`, SARIF output, SPDX input, further rules
- later: CVE / VEX / CSAF

## License

MIT -- see [LICENSE](LICENSE).

## References

- BSI TR-03183-2 v2.1.0 (bsi.bund.de)
- [BSI-Bund/tr-03183-cyclonedx-property-taxonomy](https://github.com/BSI-Bund/tr-03183-cyclonedx-property-taxonomy)
- Changelog: [CHANGELOG.md](CHANGELOG.md)
