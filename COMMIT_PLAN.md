# Commit plan

A suggested order for building this repository up step by step. Each commit should leave the tests passing. This is a guide only - make the commits yourself as you work through the code.

1. **`chore: initial project skeleton`**
   `pyproject.toml`, `LICENSE`, `.gitignore`, `beaconhunter/__init__.py`, `beaconhunter/models.py` (`Connection`, `PairKey`), a short `README.md` stub.

2. **`feat(parsers): read Zeek conn.log and simple CSV`**
   `beaconhunter/parsers.py` (TSV with `#fields` header, CSV, format auto-detection), `tests/test_parsers.py` (Zeek TSV + CSV cases).

3. **`feat(features): robust interval statistics`**
   `beaconhunter/features.py`: `intervals`, `mad`, `robust_cv`, `regularity_score`; first half of `tests/test_features.py`.

4. **`feat(features): bowley skew, size consistency and coverage`**
   `bowley_skewness`, `skew_score`, `size_score`, `coverage_score` plus tests.

5. **`feat(features): jitter-tolerant periodicity histogram`**
   `dominant_period`, `periodicity_score` (with half credit for missed check-ins) plus tests.

6. **`feat(scoring): group channels and combine features into 0-100 score`**
   `beaconhunter/scoring.py` (`PairScore`, `group_by_pair`, `score_pair`, `score_connections`, severity bands).

7. **`feat(simulate): simulated office traffic with planted beacons`**
   `beaconhunter/simulate.py` (browsing, DNS, chat, NTP, update checks, fast + slow beacons, CSV writer), `tests/test_detection.py` (beacons outrank benign, jitter robustness, random traffic scores low).

8. **`feat(cli): scan and simulate commands with table output`**
   `beaconhunter/cli.py`, `beaconhunter/__main__.py`, `beaconhunter/render.py` (`results_table`), console-script entry point in `pyproject.toml`.

9. **`feat(cli): show command with ASCII timeline and interval histogram`**
   `render.timeline`, `render.interval_histogram`, `render.detail_report`, `cmd_show`.

10. **`feat(allowlist): suppress known-good periodic destinations`**
    `beaconhunter/allowlist.py` (IP, CIDR, `ip:port`, `*:port`, `src=`), `--allowlist` / `--allow` flags, `samples/allowlist.txt`, allowlist tests.

11. **`feat(cli): --json output mode`**
    `PairScore.to_dict`, `--json` flag, `tests/test_cli.py`.

12. **`feat(parsers): Zeek JSON logs and Zeek writer for the simulator`**
    `parse_zeek_json`, `write_zeek`, `simulate --format zeek`, round-trip tests.

13. **`ci: run tests on Python 3.9 and 3.12`**
    `.github/workflows/ci.yml` (unit tests + CLI smoke test).

14. **`docs: sample data, real example output and scoring write-up`**
    `samples/sample.csv`, `samples/conn.log`, full `README.md` (scoring explanation, ATT&CK mapping, limitations, roadmap).
