🛡️ LogSentry: Authentication Log Analyzer

A beginner-friendly Python cybersecurity project that analyzes fictional authentication logs, detects suspicious login patterns, and generates security alert reports in CSV and JSON formats.

LogSentry helps demonstrate how Python can be used for defensive security monitoring by identifying repeated failed login attempts and possible password-spraying activity.

🎯 Project Objectives

- Parse authentication logs using Python.
- Analyze successful and failed login attempts.
- Identify suspicious login patterns.
- Support standard and Linux SSH authentication log formats.
- Generate structured security alert reports.
- Practice defensive cybersecurity analysis and Python programming.

⚖️ Legal and Ethical Notice

This project uses fictional, generated authentication logs for educational and defensive cybersecurity practice.

Only analyze systems and logs that you own or have explicit permission to examine.

📚 Project Development

Week 1: Authentication Log Parsing

- Extracts timestamps, usernames, IP addresses, and login statuses using regular expressions.
- Validates IP addresses using Python's "ipaddress" module.
- Counts successful and failed login attempts.
- Identifies and skips malformed records.
- Accepts log file paths through command-line arguments.

Week 2: Detecting Repeated Failed Logins

- Converts timestamps into Python datetime objects.
- Groups failed login attempts by IP address and username.
- Detects five or more failed logins within a two-minute sliding window.
- Detects possible password spraying against four or more usernames from one IP address.
- Includes automated tests using pytest.

Week 3: Real Log Formats and Alert Reports

- Supports two authentication log formats:
  - Standard LogSentry format.
  - Linux SSH authentication log format.
- Uses the "--format" command-line option to select the log format.
- Handles missing and empty files with clear error messages.
- Tracks malformed records.
- Generates security alerts.
- Exports alerts to CSV and JSON files.
- Displays a summary report in the terminal.

⚙️ Detection Settings

The detection settings are defined in "logsentry.py".

Setting| Default
"THRESHOLD"| 5 failures
"WINDOW_MINUTES"| 2 minutes
"SPRAY_USERS"| 4 usernames

📁 Project Structure

File| Description
"logsentry.py"| Main authentication log analyzer
"linux_parser.py"| Original Linux log parser
"test_logsentry.py"| Automated test suite
"sample_auth.log"| Fictional standard authentication logs
"linux_auth.log"| Fictional Linux SSH authentication logs
"alerts.csv"| Generated CSV security report
"alerts.json"| Generated JSON security report
"README.md"| Project documentation

💻 Technologies Used

- Python 3
- Regular Expressions ("re")
- Argparse
- IP Address Validation ("ipaddress")
- Datetime
- Collections
- CSV
- JSON
- Pytest
- Linux
- Git and GitHub

🚀 Installation

1. Clone the repository

git clone https://github.com/yahyahilo123-stack/SkillMe-LogSentry-Cybersecurity.git
cd SkillMe-LogSentry-Cybersecurity

2. Create a virtual environment

python3 -m venv .venv

3. Activate the virtual environment on Linux

source .venv/bin/activate

4. Install pytest

pip install pytest

▶️ How to Run

Analyze standard authentication logs

python logsentry.py --format standard --file sample_auth.log

Analyze Linux SSH authentication logs

python logsentry.py --format linux --file linux_auth.log

Run using the default configuration

python logsentry.py

The default format is "standard", and the default input file is "sample_auth.log".

📊 Generated Security Reports

After analyzing the authentication logs, LogSentry generates two report files:

- "alerts.csv" — stores security alerts in CSV format.
- "alerts.json" — stores security alerts in JSON format.

Each alert includes:

Field| Description
"time"| Time of the detected activity
"ip"| Related IP address
"user"| Related username or usernames
"count"| Number of matching events
"rule_name"| Name of the detection rule

🧪 Testing

Run the automated test suite using:

pytest -v
Current Test Results

9 passed, 0 failed

The tests cover:

- Detection of repeated failed login attempts.
- Failed attempts spread over a longer period.
- Login attempts below the detection threshold.
- Ignoring successful login attempts.
- Unsorted authentication events.
- Sliding-window boundary conditions.
- Multiple IP addresses targeting one user.
- Possible password spraying.
- Malformed log records.

📈 Sample Results

The following results were obtained using the fictional sample log files included in this project.

Standard Authentication Logs

Metric| Result
Valid login records| 60
Successful logins| 27
Failed logins| 33
Malformed records| 2
Security alerts| 1

Linux SSH Authentication Logs

Metric| Result
Valid login records| 7
Successful logins| 1
Failed logins| 6
Malformed records| 0
Security alerts| 1

Example Detection

LogSentry identified five failed login attempts associated with the fictional IP address:

"192.168.1.50"

The detection rule was:

"brute_force_by_ip"

🎓 Learning Outcomes

Through this project, I practiced:

- Python programming and file handling.
- Authentication log parsing.
- Regular expressions.
- Timestamp processing.
- Defensive security event analysis.
- Sliding-window detection logic.
- CSV and JSON report generation.
- Error handling.
- Automated testing with pytest.
- Linux command-line operations.
- Git and GitHub version control.

👨‍💻 Author

Yahya Hilo

Computer Science Student | Python Learner | Cybersecurity Enthusiast

GitHub:
https://github.com/yahyahilo123-stack

Project Repository:
https://github.com/yahyahilo123-stack/SkillMe-LogSentry-Cybersecurity

---

LogSentry is an educational project developed to strengthen my Python programming and defensive cybersecurity skills.
