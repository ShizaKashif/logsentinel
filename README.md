# Security Log Analyzer and Automated Alert System

A small Python tool that reads security logs (login records), saves them in a database, and uses detection rules to find suspicious activity such as brute-force password attacks. Every suspicious finding becomes an **alert** with a severity level and evidence.

**Course:** Cyber Security (Theory), University of Management and Technology (UMT)
**Instructor:** Zeeshan Akram

## Team

| Name | Roll No. |
|---|---|
| Shiza Kashif Hashmi | S2024105062 |
| Ayesha Mateen | S2024105058 |

## Problem

Servers produce thousands of log lines every day. Checking them by hand to find an attack (for example someone guessing a password again and again) is slow and easy to get wrong. This project does that check automatically and reports only the suspicious events.

## How it works

```
CSV log file  ->  parser (checks every row)  ->  database (SQLite)
                                                      |
                                              detection rules
                                                      |
                                           alerts saved + shown
```

1. **Parser** reads the log file and checks each row. Rows with missing data, a wrong time format or an unknown status are skipped and reported, so the program never crashes on dirty data.
2. **Database** (SQLite) keeps two tables: `events` (every log line) and `alerts` (what the rules found).
3. **Detection rules** look at the saved events and create alerts.

## Detection rules

| Rule | Severity | What it detects |
|---|---|---|
| `repeated_failed_logins` | medium | One IP address has 5 or more failed logins within 60 seconds (possible brute force). |
| `success_after_failures` | high | A successful login by the same IP and user right after 3 or more failures within 5 minutes (the attacker may have guessed the password). |
| `privileged_account_change` | high | A successful `privilege_change`, `account_created` or `added_to_admin` event (a privileged account change was observed). |
| `unusual_activity_volume` | medium | One IP produces more than 20 events within 60 seconds (event-rate threshold exceeded). |

Slow failures spread over hours do **not** raise an alert, because the rules use a time window. All thresholds (limit, window, event types) are parameters of the rule functions in `detection/rules.py` and can be changed.

## Project structure

```
logsentinel/
├── main.py              # runs everything
├── db.py                # database tables and functions
├── ingest/parser.py     # reads and checks the CSV log file
├── detection/rules.py   # detection rules
├── data/sample_logs.csv # sample log file (normal logins + attack examples + bad rows)
└── tests/test_rules.py  # tests for the rules
```

## How to run

Requires Python 3 (no extra libraries needed).

```
python main.py data/sample_logs.csv
```

Expected output (for the sample file):

```
Events saved    : 63
Bad rows skipped: 3
Alerts found    : 5

Alerts by severity: {'medium': 2, 'high': 3}
Alerts by rule    : {'repeated_failed_logins': 1, 'success_after_failures': 1, 'privileged_account_change': 2, 'unusual_activity_volume': 1}
```

If `python` does not work on Windows, try `py main.py data/sample_logs.csv`.

## Log file format

A CSV file with these columns:

```
timestamp,host,src_ip,username,event_type,status
2026-12-21 03:12:05,server1,10.0.0.99,admin,login,failure
```

- `timestamp` format: `YYYY-MM-DD HH:MM:SS`
- `status`: `success` or `failure`

## Run the tests

```
python -m unittest tests.test_rules -v
```

## Project status

- [x] CSV log import with validation and handling of bad rows
- [x] SQLite storage for events and alerts
- [x] Four detection rules (R1 to R4) with positive and negative tests
- [x] Summary of alerts by severity and rule
- [ ] JSON log support
- [ ] Evaluation on a labelled dataset (precision, recall, false positives)
- [ ] Export of alerts and summary report
