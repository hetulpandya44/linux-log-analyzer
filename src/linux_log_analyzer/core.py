from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime
import csv
import json
import logging
from pathlib import Path
import re
import threading
import time
from typing import Any


BASE_DIR = Path(__file__).resolve().parents[2]
LOG_DIR = BASE_DIR / "logs"
SAMPLE_LOG_DIR = LOG_DIR / "samples"
RUNTIME_LOG_DIR = LOG_DIR / "runtime"
OUTPUT_DIR = BASE_DIR / "output"

for directory in (LOG_DIR, SAMPLE_LOG_DIR, RUNTIME_LOG_DIR, OUTPUT_DIR):
    directory.mkdir(parents=True, exist_ok=True)


LOGGER = logging.getLogger("linux_log_analyzer")
if not LOGGER.handlers:
    LOGGER.setLevel(logging.INFO)
    LOGGER.propagate = False
    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)s | %(message)s",
        "%Y-%m-%d %H:%M:%S",
    )

    file_handler = logging.FileHandler(RUNTIME_LOG_DIR / "linux-log-analyzer.log", encoding="utf-8")
    file_handler.setFormatter(formatter)
    LOGGER.addHandler(file_handler)


BRUTE_FORCE_THRESHOLD = 5
HIGH_SEVERITY_LIMIT = 10
CRITICAL_SEVERITY_LIMIT = 15
TIME_WINDOW_SECONDS = 60

FAILED_LOGIN_RE = re.compile(
    r"(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*?"
    r"Failed password for (?:invalid user )?(?P<user>\S+).*?"
    r"from\s+(?P<source_ip>[\d.]+)\s+port\s+(?P<port>\d+)"
)

SUCCESS_LOGIN_RE = re.compile(
    r"(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*?"
    r"Accepted (?:password|publickey) for (?P<user>\S+).*?"
    r"from\s+(?P<source_ip>[\d.]+)"
)

SUDO_RE = re.compile(
    r"(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*?"
    r"sudo.*?:\s+(?P<user>\S+)\s+:.*?COMMAND=(?P<command>.*)"
)

SYSLOG_RE = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<service>[A-Za-z0-9_.\/-]+)(?:\[(?P<pid>\d+)\])?:\s+"
    r"(?P<message>.*)$"
)

SUSPICIOUS_SUDO_COMMANDS = (
    "/bin/bash",
    "/bin/sh",
    "chmod",
    "chown",
    "passwd",
    "useradd",
    "visudo",
    "su ",
)


def parse_timestamp(timestamp_text: str) -> datetime | None:
    year = datetime.now().year
    try:
        return datetime.strptime(f"{timestamp_text.strip()} {year}", "%b %d %H:%M:%S %Y")
    except ValueError:
        return None


def normalize_keywords(keywords: list[str] | tuple[str, ...] | str | None) -> list[str]:
    if keywords is None:
        return []
    if isinstance(keywords, str):
        raw_values = keywords.split(",")
    else:
        raw_values = list(keywords)
    return [value.strip().lower() for value in raw_values if value and value.strip()]


def severity_label(count: int) -> str:
    if count >= CRITICAL_SEVERITY_LIMIT:
        return "CRITICAL"
    if count >= HIGH_SEVERITY_LIMIT:
        return "HIGH"
    return "MEDIUM"


def collect_log_data(
    log_path: str | Path,
    log_type: str = "auto",
    keywords: list[str] | tuple[str, ...] | str | None = None,
) -> dict[str, Any]:
    file_path = Path(log_path)
    if not file_path.exists():
        raise FileNotFoundError(f"Log file not found: {file_path}")

    keyword_list = normalize_keywords(keywords)
    failed_events = []
    success_events = []
    sudo_events = []
    keyword_hits = []
    event_stream = []
    detected_types = Counter()
    total_lines = 0

    with file_path.open("r", encoding="utf-8", errors="ignore") as handle:
        for raw_line in handle:
            line = raw_line.rstrip("\n")
            if not line:
                continue

            total_lines += 1
            lower_line = line.lower()
            matched_keywords = [keyword for keyword in keyword_list if keyword in lower_line]
            syslog_match = SYSLOG_RE.match(line)

            service_name = ""
            parsed_timestamp = None
            message_text = line
            if syslog_match:
                service_name = syslog_match.group("service")
                message_text = syslog_match.group("message")
                parsed_timestamp = parse_timestamp(syslog_match.group("timestamp"))

            failed_match = FAILED_LOGIN_RE.search(line)
            if failed_match:
                detected_types["auth"] += 1
                timestamp = parse_timestamp(failed_match.group("timestamp"))
                if timestamp:
                    event = {
                        "timestamp": timestamp,
                        "source_ip": failed_match.group("source_ip"),
                        "port": failed_match.group("port"),
                        "user": failed_match.group("user"),
                        "raw_line": line,
                    }
                    failed_events.append(event)
                    event_stream.append(
                        {
                            "timestamp": timestamp,
                            "event_type": "failed_login",
                            "summary": (
                                f"Failed password for {event['user']} from "
                                f"{event['source_ip']} on port {event['port']}"
                            ),
                            "raw_line": line,
                        }
                    )
                    for keyword in matched_keywords:
                        keyword_hits.append(
                            {
                                "timestamp": timestamp,
                                "keyword": keyword,
                                "service": service_name or "sshd",
                                "message": line,
                                "raw_line": line,
                            }
                        )
                continue

            success_match = SUCCESS_LOGIN_RE.search(line)
            if success_match:
                detected_types["auth"] += 1
                timestamp = parse_timestamp(success_match.group("timestamp"))
                if timestamp:
                    event = {
                        "timestamp": timestamp,
                        "user": success_match.group("user"),
                        "source_ip": success_match.group("source_ip"),
                        "raw_line": line,
                    }
                    success_events.append(event)
                    event_stream.append(
                        {
                            "timestamp": timestamp,
                            "event_type": "successful_login",
                            "summary": (
                                f"Accepted login for {event['user']} from {event['source_ip']}"
                            ),
                            "raw_line": line,
                        }
                    )
                    for keyword in matched_keywords:
                        keyword_hits.append(
                            {
                                "timestamp": timestamp,
                                "keyword": keyword,
                                "service": service_name or "sshd",
                                "message": line,
                                "raw_line": line,
                            }
                        )
                continue

            sudo_match = SUDO_RE.search(line)
            if sudo_match:
                detected_types["auth"] += 1
                timestamp = parse_timestamp(sudo_match.group("timestamp"))
                if timestamp:
                    event = {
                        "timestamp": timestamp,
                        "user": sudo_match.group("user"),
                        "command": sudo_match.group("command").strip(),
                        "raw_line": line,
                    }
                    sudo_events.append(event)
                    event_stream.append(
                        {
                            "timestamp": timestamp,
                            "event_type": "sudo",
                            "summary": f"{event['user']} ran sudo command: {event['command']}",
                            "raw_line": line,
                        }
                    )
                    for keyword in matched_keywords:
                        keyword_hits.append(
                            {
                                "timestamp": timestamp,
                                "keyword": keyword,
                                "service": service_name or "sudo",
                                "message": line,
                                "raw_line": line,
                            }
                        )
                continue

            if syslog_match:
                detected_types["syslog"] += 1

            for keyword in matched_keywords:
                keyword_hits.append(
                    {
                        "timestamp": parsed_timestamp,
                        "keyword": keyword,
                        "service": service_name or "unknown",
                        "message": message_text,
                        "raw_line": line,
                    }
                )
                event_stream.append(
                    {
                        "timestamp": parsed_timestamp or datetime.now(),
                        "event_type": "keyword_hit",
                        "summary": f"Keyword '{keyword}' matched in {service_name or 'unknown'}",
                        "raw_line": line,
                    }
                )

    if log_type == "auto":
        detected_log_type = "auth" if detected_types["auth"] >= detected_types["syslog"] else "syslog"
    else:
        detected_log_type = log_type

    event_stream.sort(key=lambda item: item["timestamp"])
    return {
        "failed": failed_events,
        "success": success_events,
        "sudo": sudo_events,
        "keyword_hits": keyword_hits,
        "events": event_stream,
        "total_lines": total_lines,
        "detected_log_type": detected_log_type,
        "keywords": keyword_list,
    }


def parse_log(
    log_path: str | Path,
    log_type: str = "auto",
    keywords: list[str] | tuple[str, ...] | str | None = None,
):
    parsed = collect_log_data(log_path, log_type=log_type, keywords=keywords)
    return parsed["failed"], parsed["success"], parsed["sudo"]


def detect_brute_force(failed_events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped = defaultdict(list)
    for event in failed_events:
        grouped[event["source_ip"]].append(event)

    threats = []
    for source_ip, events in grouped.items():
        ordered_events = sorted(events, key=lambda item: item["timestamp"])
        left = 0
        best_window = []
        for right, current_event in enumerate(ordered_events):
            current_time = current_event["timestamp"]
            while (current_time - ordered_events[left]["timestamp"]).total_seconds() > TIME_WINDOW_SECONDS:
                left += 1

            window = ordered_events[left : right + 1]
            if len(window) > len(best_window):
                best_window = window

        if len(best_window) >= BRUTE_FORCE_THRESHOLD:
            user_counter = Counter(event["user"] for event in best_window)
            start_time = best_window[0]["timestamp"]
            end_time = best_window[-1]["timestamp"]
            threats.append(
                {
                    "id": f"BF-{source_ip.replace('.', '')}-{int(start_time.timestamp())}",
                    "type": "SSH Brute-Force",
                    "source_ip": source_ip,
                    "attempt_count": len(best_window),
                    "target_users": list(user_counter.keys()),
                    "window_start": start_time.strftime("%Y-%m-%d %H:%M:%S"),
                    "window_end": end_time.strftime("%Y-%m-%d %H:%M:%S"),
                    "severity": severity_label(len(best_window)),
                    "mitre_id": "T1110",
                    "mitre_name": "Brute Force",
                    "detected_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "status": "OPEN",
                    "_window_end_dt": end_time,
                }
            )
    return threats


def detect_successful_after_brute(
    failed_events: list[dict[str, Any]],
    success_events: list[dict[str, Any]],
    brute_force_threats: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    latest_brute_window = {
        threat["source_ip"]: threat["_window_end_dt"]
        for threat in brute_force_threats
        if "_window_end_dt" in threat
    }

    compromise_alerts = []
    for event in success_events:
        brute_window_end = latest_brute_window.get(event["source_ip"])
        if brute_window_end and event["timestamp"] >= brute_window_end:
            compromise_alerts.append(
                {
                    "id": f"COMP-{event['source_ip'].replace('.', '')}-{int(event['timestamp'].timestamp())}",
                    "type": "Brute-Force Succeeded",
                    "source_ip": event["source_ip"],
                    "user": event["user"],
                    "timestamp": event["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
                    "severity": "CRITICAL",
                    "mitre_id": "T1078",
                    "mitre_name": "Valid Accounts",
                    "detected_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "status": "OPEN",
                }
            )
    return compromise_alerts


def detect_privilege_escalation(sudo_events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    alerts = []
    for event in sudo_events:
        command = event["command"].lower()
        if any(keyword in command for keyword in SUSPICIOUS_SUDO_COMMANDS):
            alerts.append(
                {
                    "id": f"PE-{event['user']}-{int(event['timestamp'].timestamp())}",
                    "type": "Suspicious sudo command",
                    "user": event["user"],
                    "command": event["command"],
                    "timestamp": event["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
                    "severity": "HIGH",
                    "mitre_id": "T1548",
                    "mitre_name": "Abuse Elevation Control Mechanism",
                    "detected_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "status": "OPEN",
                }
            )
    return alerts


def detect_privesc(sudo_events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return detect_privilege_escalation(sudo_events)


def _sanitize_threats(threats: list[dict[str, Any]]) -> list[dict[str, Any]]:
    cleaned = []
    for threat in threats:
        item = dict(threat)
        item.pop("_window_end_dt", None)
        cleaned.append(item)
    return cleaned


def _format_keyword_hits(keyword_hits: list[dict[str, Any]]) -> list[dict[str, str]]:
    formatted = []
    for hit in keyword_hits[:20]:
        formatted.append(
            {
                "time": hit["timestamp"].strftime("%H:%M:%S") if hit["timestamp"] else "--:--:--",
                "keyword": hit["keyword"],
                "service": hit["service"],
                "message": hit["message"],
            }
        )
    return formatted


def run_analysis(
    log_path: str | Path,
    log_type: str = "auto",
    keywords: list[str] | tuple[str, ...] | str | None = None,
) -> dict[str, Any]:
    parsed = collect_log_data(log_path, log_type=log_type, keywords=keywords)
    failed_events = parsed["failed"]
    success_events = parsed["success"]
    sudo_events = parsed["sudo"]

    brute_force_threats = detect_brute_force(failed_events)
    compromise_alerts = detect_successful_after_brute(failed_events, success_events, brute_force_threats)
    privilege_alerts = detect_privilege_escalation(sudo_events)
    all_threats = _sanitize_threats(brute_force_threats + compromise_alerts + privilege_alerts)

    top_ip_counter = Counter(event["source_ip"] for event in failed_events)
    top_ips = [
        {"ip": ip_value, "count": count}
        for ip_value, count in top_ip_counter.most_common(10)
    ]

    stats = {
        "total_log_lines": parsed["total_lines"],
        "failed_logins": len(failed_events),
        "successful_logins": len(success_events),
        "sudo_events": len(sudo_events),
        "keyword_hits": len(parsed["keyword_hits"]),
        "total_threats": len(all_threats),
        "critical": sum(1 for threat in all_threats if threat["severity"] == "CRITICAL"),
        "high": sum(1 for threat in all_threats if threat["severity"] == "HIGH"),
        "medium": sum(1 for threat in all_threats if threat["severity"] == "MEDIUM"),
        "unique_attacker_ips": len(top_ip_counter),
        "analyzed_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "log_file": str(log_path),
        "detected_log_type": parsed["detected_log_type"],
    }

    timeline = [
        {"time": event["timestamp"].strftime("%H:%M:%S"), "ip": event["source_ip"]}
        for event in sorted(failed_events, key=lambda item: item["timestamp"])[-30:]
    ]

    event_stream = [
        {
            "time": event["timestamp"].strftime("%H:%M:%S"),
            "event_type": event["event_type"],
            "summary": event["summary"],
            "raw_line": event["raw_line"],
        }
        for event in parsed["events"][-30:]
    ]

    return {
        "stats": stats,
        "threats": all_threats,
        "timeline": timeline,
        "top_ips": top_ips,
        "success_logins": [
            {
                "time": event["timestamp"].strftime("%H:%M:%S"),
                "user": event["user"],
                "ip": event["source_ip"],
            }
            for event in success_events
        ],
        "keyword_hits": _format_keyword_hits(parsed["keyword_hits"]),
        "event_stream": event_stream,
        "summary": {
            "keywords_used": parsed["keywords"],
            "most_targeted_ip": top_ips[0]["ip"] if top_ips else None,
            "most_targeted_attempts": top_ips[0]["count"] if top_ips else 0,
        },
    }


def format_report_as_text(results: dict[str, Any]) -> str:
    stats = results["stats"]
    lines = [
        "Linux Log Analyzer - Summary",
        "============================",
        f"Log file        : {stats['log_file']}",
        f"Detected type   : {stats['detected_log_type']}",
        f"Analyzed at     : {stats['analyzed_at']}",
        f"Total log lines : {stats['total_log_lines']}",
        f"Failed logins   : {stats['failed_logins']}",
        f"Successful logins : {stats['successful_logins']}",
        f"Sudo events     : {stats['sudo_events']}",
        f"Keyword hits    : {stats['keyword_hits']}",
        f"Threats         : {stats['total_threats']}",
        "",
        "Top Attacker IPs",
        "----------------",
    ]

    if results["top_ips"]:
        for row in results["top_ips"]:
            lines.append(f"- {row['ip']}: {row['count']} failed attempts")
    else:
        lines.append("No failed login activity found.")

    lines.extend(["", "Threats", "-------"])
    if results["threats"]:
        for threat in results["threats"]:
            subject = threat.get("source_ip") or threat.get("user") or "-"
            lines.append(f"- {threat['severity']}: {threat['type']} ({subject})")
    else:
        lines.append("No threats detected.")

    if results["keyword_hits"]:
        lines.extend(["", "Keyword Hits", "------------"])
        for hit in results["keyword_hits"]:
            lines.append(f"- [{hit['time']}] {hit['keyword']} in {hit['service']}: {hit['message']}")

    return "\n".join(lines)


def save_report(
    results: dict[str, Any],
    output_path: str | Path,
    report_format: str = "json",
) -> Path:
    output_file = Path(output_path)
    output_file.parent.mkdir(parents=True, exist_ok=True)

    if report_format == "json":
        output_file.write_text(json.dumps(results, indent=2), encoding="utf-8")
    elif report_format == "text":
        output_file.write_text(format_report_as_text(results), encoding="utf-8")
    else:
        raise ValueError("Report format must be 'json' or 'text'.")

    LOGGER.info("Saved report to %s", output_file)
    return output_file


def save_csv(threats: list[dict[str, Any]], output_dir: str | Path = OUTPUT_DIR) -> str | None:
    if not threats:
        return None

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    file_path = output_dir / f"threat_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"

    fields = []
    for threat in threats:
        for key in threat.keys():
            if key not in fields:
                fields.append(key)

    with file_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for threat in threats:
            writer.writerow({field: threat.get(field, "") for field in fields})

    LOGGER.info("Saved CSV report to %s", file_path)
    return str(file_path)


class LogMonitor:
    def __init__(self, log_path: str | Path, callback, interval: float = 2.0):
        self.log_path = Path(log_path)
        self.callback = callback
        self.interval = interval
        self._stop_event = threading.Event()
        self._thread = threading.Thread(target=self._watch, daemon=True)
        self._last_size = self.log_path.stat().st_size if self.log_path.exists() else 0

    def start(self) -> "LogMonitor":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop_event.set()
        self._thread.join(timeout=2)

    def _watch(self) -> None:
        while not self._stop_event.is_set():
            if self.log_path.exists():
                current_size = self.log_path.stat().st_size
                if current_size < self._last_size:
                    self._last_size = 0
                if current_size > self._last_size:
                    with self.log_path.open("r", encoding="utf-8", errors="ignore") as handle:
                        handle.seek(self._last_size)
                        new_data = handle.read()
                    self._last_size = current_size
                    if new_data.strip():
                        self.callback(new_data)
            time.sleep(self.interval)


def start_monitor(log_path: str | Path, callback, interval: float = 2.0) -> LogMonitor:
    monitor = LogMonitor(log_path, callback, interval=interval)
    LOGGER.info("Started log monitor for %s", log_path)
    return monitor.start()
