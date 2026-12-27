# SOC Log Analyser

A small Python tool that parses Linux SSH authentication logs (`auth.log` style),
detects common attack patterns, and produces a SOC-style triage report.
Built as a cybersecurity portfolio project. Standard library only - no installs needed.

## Problem

Raw SSH logs are noisy. An analyst needs to quickly answer: who is attacking,
which accounts are targeted, did anything succeed, and what should happen next?

## Detection rules

| Rule | Severity | Logic |
|---|---|---|
| `success_after_failures` | Critical | Successful login after 5+ failures from same IP/user within 30 min |
| `brute_force` | High | 10+ failed logins from one IP within 10 min |
| `password_spraying` | High | Failures against 5+ different users from one IP within 60 min, max 2 per user |
| `off_hours_new_ip` | Medium | Login 23:00-06:00 from an IP the user has never used before |

Each finding includes source IP, targeted usernames, count, first/last seen,
a description, and a recommended next step.

## Usage

    PYTHONPATH=src python3 -m soc_log_analyser data/sample_auth.log --csv reports/findings.csv --html reports/report.html

Options: `--year` sets the year for syslog timestamps (default 2026).

## Sample data and results

`data/sample_auth.log` is fully synthetic (67 events, safe to publish) with four
planted attack patterns among normal logins. The tool finds all four with no
false alarms on normal activity:

- Critical: success after 14 failures (193.32.162.88)
- High: 28-failure brute force against root/admin/ubuntu (45.155.204.17)
- High: password spraying across 6 users (185.220.101.4)
- Medium: off-hours login from a new IP (103.75.201.9)

Sample outputs: `docs/sample-findings.csv`, `docs/sample-report.html`.

## Tests

    python3 -m unittest discover -s tests -v

9 unit tests cover the parser and each detection rule, including negative cases.

## Limitations

- IPv4 SSH password logins only; no key-based auth, IPv6, or other services yet
- Thresholds are fixed defaults, not tuned per environment
- Off-hours rule needs prior login history for a user to know their usual IPs
- Findings are triage leads, not proof of compromise - verify before acting

## Next improvements

- Configurable thresholds and allow-listed IPs
- JSON output for SIEM ingestion
- GeoIP / threat-intel enrichment of source IPs
