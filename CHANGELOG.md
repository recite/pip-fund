# Changelog

## Unreleased

## 0.3.0 - 2027-01-02

### Changed

- Require Python 3.14 or newer and test Python 3.14 and 3.15.
- Require packaging 26.1, requests 2.32.2 and PyYAML 6.0.2 or newer.
- Skip incomplete distribution metadata so one missing file, package name
  or version cannot stop a scan of the other installed packages. Full scans
  report skipped entries and return a failure status with `--strict`.
- Use the first installed copy of each package in interpreter search order.
- Run local CI in the standard Python 3.14 slim image with Git and Make.

## 0.2.1 - 2026-10-17

### Fixed

- Use py-canon's `release.yml` workflow filename to match the PyPI trusted
  publisher configuration.

The package behavior is unchanged from 0.2.0, whose PyPI upload did not complete.

## [0.2.0] - 2026-10-17

### Added

- Explicit `--python` selection, activated-environment detection, and target
  interpreter identification in every report.
- Explicit `--project` audits, including project extras and dependency groups.
- Direct and transitive dependency graphs evaluated against the target
  interpreter's Python version and platform.
- Diagnostics for missing packages, incompatible versions, and failed funding
  lookups; `--strict` makes an incomplete report fail.
- Deterministic text, Markdown, and versioned JSON reports.
- Guarded browser opening for a single funding destination.

### Changed

- Preserve environment scanning as the default. Recognized isolated tool
  environments require activation or an explicit target.
- Replace `--json` and `--markdown` with `--format`; revise the JSON structure
  and Python API.
- Include dependencies when inspecting named packages.
- Add GitHub funding links even when installed metadata already declares
  funding, and preserve meaningful URL parameters when grouping destinations.
- Move the package into `src/` and adopt shared testing, documentation, and
  release workflows.

[0.2.0]: https://github.com/recite/pip-fund/compare/a9bda4f...8a24448bbd4b3e6f75782dcf1414fe67c1073a53
