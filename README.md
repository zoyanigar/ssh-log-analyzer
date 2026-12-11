# SSH Log Analyzer

A small Python tool that reads a Linux `auth.log` file and flags suspicious SSH activity, tagging every finding with a MITRE ATT&CK technique.

## What it detects

| Detection | Severity | MITRE ATT&CK |
|---|---|---|
| Many failed logins from one IP in a short window | HIGH | T1110 Brute Force |
| One IP trying many different usernames | MEDIUM | T1110.003 Password Spraying |
| Successful login after repeated failures from the same IP | CRITICAL | T1078 Valid Accounts |
| Successful login outside working hours | LOW | T1078 Valid Accounts |

## Usage

Requires Python 3.8+. No external libraries.

```bash
python log_analyzer.py sample_logs/auth_sample.log
python log_analyzer.py /var/log/auth.log --threshold 5 --window 10 --json findings.json
```

Options: `--threshold`, `--window` (minutes), `--work-start`, `--work-end`, `--year`, `--json`.

## How an analyst would use this

- **SOC:** run it on a server's auth log during triage. CRITICAL and HIGH findings tell you which source IPs to block and which accounts to investigate first.
- **DFIR:** the `--json` output gives you timestamps and IPs to build an incident timeline, and the "success after failures" finding points at the likely moment of compromise.

## Sample data

`sample_logs/auth_sample.log` is synthetic. IPs are from reserved documentation ranges, so no real data is included.

## Ideas for next steps

- Support Windows Event Logs (Event IDs 4625 / 4624)
- GeoIP lookups and impossible-travel detection
- Export a CSV or HTML report
