# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.0] - 2026-12-17

### Added
- `scan --html FILE`: self-contained HTML report (inline CSS and SVG, no scripts or external assets) with the ranked table and a timeline and inter-arrival histogram for the top five channels.
- GitHub Pages live demo built from the shipped sample by `scripts/build_site.py`.
- Reading `.gz` logs and stdin (`-`); Zeek JSON with ISO-8601 timestamps or a nested `id` object.
- `--strict` for `scan` and `show`; otherwise malformed lines are skipped, counted, reported on stderr and included as `skipped_lines` in JSON output.
- Bracketed IPv6 allowlist rules (`[2001:db8::1]:443`).
- Write-up: [Finding beacons hiding in jitter](docs/WRITEUP.md).
- Ruff, mypy and coverage (95% floor) in CI, a package build check, a tag-triggered release workflow with PyPI trusted publishing, Dependabot for GitHub Actions, issue templates and a security policy.

### Changed
- Python 3.10 or newer is now required.
- Input is streamed line by line instead of being read into memory whole; `Connection` uses `__slots__`.
- IP addresses are validated and normalised to canonical form; `show` accepts addresses in any spelling.
- README ATT&CK mapping reworded to describe what is actually detected, with known blind spots listed.

### Fixed
- Connections sharing one timestamp scored as perfectly regular; a zero median gap now scores 0 for regularity and skew.
- All-zero (unknown) byte counts gave a perfect size score; they now score neutral.
- Non-finite or overflowing values (`nan`, `inf`, `1e400`), non-object JSON lines, deeply nested JSON, oversized CSV fields, UTF-8 BOMs, undecodable bytes and truncated `.gz` files no longer crash the parser or produce bad data.
- Log fields that are not IP addresses (including terminal escape sequences or markup) are rejected instead of being printed.
- `simulate` hung on `--interval 0` or jitter of 100% or more, and produced invalid addresses with more than 40 hosts; parameters are now validated.
- A bare `*` allowlist rule silently suppressed every result; it is now rejected, and ports are range-checked.
- Numeric CLI arguments (`--top`, `--min-conns`, `--port`, ...) are validated; Ctrl-C exits with status 130.

## [0.4.0] - 2026-12-17

### Added
- Initial release: `scan`, `show` and `simulate` commands; Zeek TSV/JSON and CSV parsers; five robust beaconing features combined into a 0-100 score; allowlist; JSON output; shipped samples.

[Unreleased]: https://github.com/elsyian/beaconhunter/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/elsyian/beaconhunter/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/elsyian/beaconhunter/releases/tag/v0.4.0
