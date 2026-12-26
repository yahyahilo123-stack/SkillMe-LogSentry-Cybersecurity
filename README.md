# LogSentry: Brute-force Login Detector

A beginner-friendly Python cybersecurity project that analyzes fictional authentication logs and detects repeated failed logins.

## Legal and Ethical Notice
Scanning or attacking systems you do not own or have written permission to test is illegal. This project uses only generated sample logs for educational and defensive practice.

## Week 1: Log Parsing
- Extracts timestamp, username, IP address and status with regular expressions
- Validates IP addresses with the `ipaddress` module
- Counts successful and failed logins
- Counts and skips malformed lines
- Accepts a log file path on the command line

## Week 2: Detecting Repeated Failed Logins
- Converts timestamps into `datetime` objects
- Counts failed logins per IP and per user, and shows the top 5
- Flags 5 or more failures within a 2-minute sliding window
- Flags possible password spraying (one IP failing against 4 or more usernames in the window)

### Detection Settings
Change these at the top of `logsentry.py`:

| Setting | Default |
|---|---|
| `THRESHOLD` | 5 failures |
| `WINDOW_MINUTES` | 2 minutes |
| `SPRAY_USERS` | 4 usernames |

## Project Structure
| File | Description |
|---|---|
| `logsentry.py` | Log parser and detector |
| `test_logsentry.py` | Automated tests |
| `sample_auth.log` | Fictional log data |
| `README.md` | Project documentation |

## How to Run
```
python logsentry.py
python logsentry.py another_log_file.log
```

## Run the Tests
```
pip install pytest
python -m pytest
```

## Sample Results
| Metric | Result |
|---|---|
| Total lines read | 62 |
| Valid parsed lines | 60 |
| Successful logins | 27 |
| Failed logins | 33 |
| Malformed lines | 2 |

Suspicious IP flagged: 192.168.1.99 (5 failed logins within 2 minutes).

## Technologies
Python 3, `re`, `argparse`, `ipaddress`, `datetime`, `collections` and pytest.

## Learning Outcomes
I practiced log parsing, timestamp processing, sliding time windows, configurable detection rules and automated testing.

## Author
Yahya Hilo
