# Linux Log Analyzer

This is a cleaned-up version of my Linux log analysis mini project. The goal was to keep it practical and beginner-friendly while making it easier to run from the command line, test with sample files, and export simple reports for GitHub.

## Features

- Parses log files line by line instead of loading everything at once.
- Works with both `auth.log`-style SSH logs and a small `syslog` sample.
- Detects simple SSH brute-force activity using a 60-second sliding window.
- Flags a successful login after repeated failures as a possible compromise.
- Marks suspicious `sudo` commands like `passwd`, `chmod`, and shell access.
- Supports keyword filtering such as `sudo`, `passwd`, `error`, or `segfault`.
- Exports text, JSON, and CSV reports.
- Includes a small Flask dashboard in addition to the CLI.

## Tech Stack

- Python
- Flask
- Standard library parsing and file polling

## Project Structure

```text
linux-log-analyzer/
├── app.py
├── cli.py
├── analyzer.py
├── requirements.txt
├── test_analyzer.py
├── docs/
├── logs/
│   ├── runtime/
│   └── samples/
├── output/
├── screenshots/
├── src/
│   └── linux_log_analyzer/
│       ├── core.py
│       ├── cli.py
│       ├── web.py
│       └── static/index.html
└── tests/
```

## Installation

```bash
python -m pip install -r requirements.txt
```

## Usage

Analyze the sample auth log and export a CSV of the detected threats:

```bash
python cli.py --log-file logs/samples/auth.log.sample --keywords sudo,passwd --format text --csv
```

Analyze the sample syslog file:

```bash
python cli.py --log-file logs/samples/syslog.sample --log-type syslog --keywords error,segfault --format json --save output/syslog-summary.json
```

Start the dashboard:

```bash
python app.py
```

Run tests:

```bash
python test_analyzer.py
```

## Sample Output

```text
Linux Log Analyzer - Summary
============================
Failed logins   : 51
Successful logins : 3
Sudo events     : 6
Keyword hits    : 8
Threats         : 10

- CRITICAL: SSH Brute-Force (192.168.1.100)
- HIGH: SSH Brute-Force (203.0.113.45)
- CRITICAL: Brute-Force Succeeded (172.16.0.200)
```

Example files generated in this repo:

- `output/auth-summary.txt`
- `output/syslog-summary.json`
- `output/threat_report_20260322_192525.csv`

## Screenshots

![Auth Log CLI](screenshots/auth-cli.svg)

![Syslog CLI](screenshots/syslog-cli.svg)

## Notes

- The real-time monitor uses simple file polling, so it works without extra packages like `watchdog`.
- The parser still keeps the logic readable on purpose instead of turning it into a big framework.
- More implementation notes are in [docs/implementation-notes.md](docs/implementation-notes.md).

## Future Improvements

- Add support for more log sources like `secure` on CentOS/RHEL.
- Add a small severity filter in the dashboard table.
- Improve user targeting stats for repeated brute-force attempts.
