# ssh-log-anomaly-detector

A Python tool that analyzes Linux `auth.log` files and detects suspicious SSH activity using a combination of heuristic rules and an Isolation Forest ML model.

Detects four anomaly classes: brute-force attacks, logins outside a user's historical time pattern, logins from new IP addresses, and privilege escalation attempts. Each finding includes severity, a human-readable description, and the raw log evidence.

```
$ ssh-anomaly detect auth.log

  SSH Log Anomaly Detector
  File: auth.log  |  Events: 14,823  |  Time range: 2024-06-01 → 2024-06-08

  ┌──────────────────────┬────────────────┬───────────────┬──────────┬────────────────────────────────────────────────┐
  │ Timestamp            │ Source IP      │ Type          │ Severity │ Description                                    │
  ├──────────────────────┼────────────────┼───────────────┼──────────┼────────────────────────────────────────────────┤
  │ 2024-06-03 03:12:44  │ 198.51.100.42  │ brute-force   │ HIGH     │ 538 failed attempts in 60s (threshold: 10)     │
  │ 2024-06-04 03:47:21  │ 203.0.113.17   │ unusual-time  │ MEDIUM   │ alice logged in at 03:47 — baseline: 08–18     │
  │ 2024-06-05 11:23:05  │ 192.0.2.88     │ new-ip        │ MEDIUM   │ bob logged in from unseen IP (30-day baseline) │
  │ 2024-06-06 14:55:33  │ —              │ priv-esc      │ HIGH     │ 7 sudo failures then success for user charlie  │
  │ 2024-06-07 09:10:12  │ 198.51.100.99  │ ml-anomaly    │ LOW      │ Isolation Forest score: -0.41 (threshold -0.3) │
  └──────────────────────┴────────────────┴───────────────┴──────────┴────────────────────────────────────────────────┘

  Summary: 5 anomalies  (HIGH: 2  MEDIUM: 2  LOW: 1)
```

---

## How it works

```
/var/log/auth.log
       │
       ▼
  ┌─────────┐     regex + pandas     ┌──────────────────┐
  │  Parser  │ ──────────────────►  │  Structured       │
  │          │                       │  DataFrame        │
  └─────────┘                       └────────┬─────────┘
                                              │
                          ┌───────────────────┼───────────────────┐
                          ▼                   ▼                   ▼
                  ┌──────────────┐   ┌──────────────┐   ┌──────────────┐
                  │  Feature     │   │  Heuristic   │   │     ML       │
                  │  Engineering │   │  Detectors   │   │  Detector    │
                  │              │   │              │   │ (Iso Forest) │
                  │ failure_rate │   │ brute-force  │   │              │
                  │ inter_arrival│   │ unusual-time │   │  per-IP      │
                  │ login_hour   │   │ new-ip       │   │  feature     │
                  │ distinct_users   │ priv-esc     │   │  matrix      │
                  └──────────────┘   └──────┬───────┘   └──────┬───────┘
                                            │                   │
                                            └─────────┬─────────┘
                                                      ▼
                                              ┌──────────────┐
                                              │   Reporter   │
                                              │ table / json │
                                              └──────────────┘
```

**Heuristics** are fast, explainable, and zero false positives on known patterns. **Isolation Forest** catches anomalies that don't match any specific rule — unusual combinations of features that stand out statistically from the baseline.

---

## Anomaly types

| Type | Detection method | What it catches |
|---|---|---|
| **Brute-force** | Heuristic — sliding window | N failed logins from same IP within T seconds |
| **Unusual login time** | Heuristic — per-user baseline | Successful login outside a user's historical hours |
| **New IP** | Heuristic — per-user IP history | Successful login from an IP never seen in baseline period |
| **Privilege escalation** | Heuristic — event sequence | Sudo failures, root SSH attempts, failures followed by success |
| **ML anomaly** | Isolation Forest | Statistically unusual IP behavior not covered by rules |

See [`docs/anomaly-types.md`](docs/anomaly-types.md) for detection logic, tuning guidance, and example log lines for each type.

---

## Installation

```bash
git clone https://github.com/hubertwojcik/ssh-log-anomaly-detector
cd ssh-log-anomaly-detector
pip install -e .
```

Requires Python 3.11+.

---

## Usage

**Basic scan:**
```bash
ssh-anomaly detect /var/log/auth.log
```

**JSON output for downstream processing:**
```bash
ssh-anomaly detect auth.log --format json | jq '.[] | select(.severity == "HIGH")'
```

**Only HIGH severity, written to file:**
```bash
ssh-anomaly detect auth.log --quiet --output findings.txt
```

**Tune thresholds and run only heuristic detectors:**
```bash
ssh-anomaly detect auth.log \
  --detectors heuristic \
  --threshold 5 \
  --window 2m \
  --baseline-days 14
```

**Full options:**
```
Usage: ssh-anomaly detect [OPTIONS] LOGFILE

Options:
  --format [table|json|csv]   Output format  [default: table]
  --threshold INTEGER         Brute-force failure threshold  [default: 10]
  --window TEXT               Aggregation time window  [default: 1m]
  --baseline-days INTEGER     Days of history for per-user baselines  [default: 7]
  --detectors [all|heuristic|ml]  Which detectors to run  [default: all]
  --output FILE               Write results to file instead of stdout
  --quiet                     Only report HIGH severity findings
  --help                      Show this message and exit.
```

---

## Project structure

```
ssh-log-anomaly-detector/
├── src/
│   └── ssh_anomaly/
│       ├── parser.py          # auth.log → pd.DataFrame
│       ├── features.py        # per-event and per-IP feature engineering
│       ├── detectors/
│       │   ├── heuristic.py   # BruteForceDetector, UnusualTimeDetector, NewIPDetector, PrivEscDetector
│       │   └── ml.py          # IsolationForestDetector
│       ├── reporter.py        # rich table, JSON, CSV output
│       └── cli.py             # Click entrypoint
│
├── tests/
│   ├── test_parser.py
│   ├── test_features.py
│   └── test_detectors.py
│
├── data/
│   ├── generate_samples.py    # generates synthetic auth.log files with known anomalies
│   └── samples/
│       ├── normal.log         # 7 days of clean traffic — no anomalies
│       ├── bruteforce.log     # 538 failed attempts from single IP
│       ├── after_hours.log    # 3am login for a 9–17 user
│       ├── new_ip.log         # login from unseen IP
│       ├── privesc.log        # sudo failures then success
│       └── mixed.log          # all of the above with realistic noise
│
├── docs/
│   ├── anomaly-types.md       # detection logic and tuning guidance
│   └── detector-comparison.md # heuristics vs ML: what each catches
│
└── pyproject.toml
```

---

## Tech stack

| Library | Role |
|---|---|
| `pandas` | Log parsing, DataFrame operations, rolling window aggregations |
| `scikit-learn` | Isolation Forest, StandardScaler |
| `click` | CLI interface |
| `rich` | Terminal table output with color-coded severity |
| `pytest` | Test suite — integration tests on synthetic log files |

---

## Running tests

```bash
pytest -v
```

Tests use synthetic `data/samples/` files as fixtures — no mocking of internal functions. Each detector is tested end-to-end: parser → features → detector → findings.

---

## Design notes

**Why Isolation Forest?** It's unsupervised and requires no labeled attack data. Given that real auth.log data is predominantly normal traffic, it fits well — anomalies are by definition rare points in feature space.

**Why heuristics first?** Heuristics are transparent and tunable. A brute-force rule that fires on "10 failures in 60 seconds" is self-explaining in a report. The ML layer adds coverage for edge cases, not a replacement for explicit rules.

**`inter_arrival_std` as a key feature:** Automated tools like Hydra send attempts at a nearly constant rate. A human brute-forcing manually shows high inter-arrival variance. This single feature reliably separates tool-generated from manual attacks.

---

Built as a Python portfolio project — parsing, feature engineering, ML pipelines, CLI design, and end-to-end testing on realistic security data.
