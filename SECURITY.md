# Security policy

## Supported versions

Only the latest release receives fixes.

| Version | Supported |
|---------|-----------|
| 0.5.x   | Yes       |
| < 0.5   | No        |

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Use GitHub's private vulnerability reporting instead:

1. Go to the [Security tab](https://github.com/elsyian/beaconhunter/security) of this repository.
2. Click **Report a vulnerability** (or open [a new advisory](https://github.com/elsyian/beaconhunter/security/advisories/new) directly).
3. Describe the issue, the affected version, and steps or an input file to reproduce it. Use anonymised data only.

### What to expect

- Acknowledgement within **5 working days**.
- An initial assessment (accepted, needs more information, or out of scope) within **14 days**.
- For accepted issues, a fix and release as soon as practical, normally within **30 days**, coordinated with you. You will be credited in the advisory and changelog unless you prefer otherwise.

This is a personal open-source project maintained in spare time, so these are good-faith targets rather than guarantees.

## Scope

In scope - problems in beaconhunter's own code, for example:

- A crafted log file that causes code execution, writes outside the requested output path, or hangs / exhausts memory far beyond what its size justifies.
- Log content that ends up unescaped in the HTML report (script injection) or emits terminal control sequences.
- Packaging or release-pipeline issues that could let someone tamper with published artefacts.

Out of scope:

- Detection evasion. Beacons that use very high or non-uniform jitter, long sleeps, domain fronting or shared infrastructure are known limitations (see the README and [write-up](docs/WRITEUP.md)). Ideas to improve detection are welcome as regular issues.
- False positives on benign periodic software - tune the allowlist.
- Vulnerabilities in Python itself or in GitHub Actions used by CI.

## Safe use

beaconhunter is a defensive analysis tool. It only reads log files you give it and never connects to the network. Run it on data you are authorised to analyse, treat its scores as leads for investigation rather than verdicts, and handle the logs and generated reports as sensitive: they contain internal addresses and traffic patterns. The traffic simulator produces simulated metadata only (RFC 5737 / RFC 1918 addresses) and does not generate any real network traffic.
