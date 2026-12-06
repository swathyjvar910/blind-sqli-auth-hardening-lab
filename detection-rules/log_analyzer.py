import argparse
import json
import re
from collections import defaultdict
from pathlib import Path

SQLI_PATTERNS = [
    (r"\bsleep\s*\(", "SQL_TIME_SLEEP"),
    (r"\bbenchmark\s*\(", "SQL_TIME_BENCHMARK"),
    (r"\bif\s*\(", "SQL_CONDITIONAL_IF"),
    (r"\bunion\b.*\bselect\b", "SQL_UNION_SELECT"),
    (r"(\bor\b|\band\b)\s+1\s*=\s*1", "SQL_BOOLEAN_TAUTOLOGY"),
    (r"(%27|')\s*(or|and)\b", "SQL_QUOTE_LOGIC_INJECTION"),
    (r"(%23|#|-{2,})", "SQL_COMMENT_SEQUENCE"),
]


def analyze_log(log_path: Path, slow_ms_threshold: int = 1500, brute_force_threshold: int = 5) -> dict:
    failed_by_ip = defaultdict(list)
    alerts = []
    total_events = 0

    with log_path.open("r", encoding="utf-8") as f:
        for line_num, raw_line in enumerate(f, start=1):
            line = raw_line.strip()
            if not line:
                continue
            total_events += 1

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                alerts.append({
                    "line": line_num,
                    "rule": "MALFORMED_LOG_ENTRY",
                    "severity": "LOW",
                    "mitre": "N/A",
                    "owasp": "A09:2021 Security Logging and Monitoring Failures",
                    "detail": "Could not parse JSON log line",
                })
                continue

            ip = event.get("ip", "unknown")
            path = str(event.get("path", ""))
            status = int(event.get("status", 0))
            duration_ms = int(event.get("duration_ms", 0))
            note = str(event.get("note", ""))
            ts = event.get("timestamp", "")

            haystack = f"{path} {note}"

            # 1. Check SQLi-like patterns in request path or notes
            for regex, rule_name in SQLI_PATTERNS:
                if re.search(regex, haystack, flags=re.IGNORECASE):
                    alerts.append({
                        "line": line_num,
                        "timestamp": ts,
                        "ip": ip,
                        "rule": rule_name,
                        "severity": "HIGH",
                        "mitre": "T1190 (Exploit Public-Facing Application)",
                        "owasp": "A03:2021 Injection",
                        "detail": f"Matched pattern '{rule_name}' on {path} (note={note})",
                    })
                    break

            # 2. Check response latency spikes (potential time-based blind SQLi or DoS/slow query)
            if duration_ms >= slow_ms_threshold:
                alerts.append({
                    "line": line_num,
                    "timestamp": ts,
                    "ip": ip,
                    "rule": "HIGH_RESPONSE_LATENCY",
                    "severity": "MEDIUM",
                    "mitre": "T1190 (Exploit Public-Facing Application)",
                    "owasp": "A03:2021 Injection / A04:2021 Insecure Design",
                    "detail": f"Response took {duration_ms} ms (>= {slow_ms_threshold} ms) on {path}",
                })

            # 3. Track failed login attempts and explicit lockouts
            if status == 401 and "login" in note:
                failed_by_ip[ip].append((line_num, ts, note))
            if "account_locked" in note or status == 429:
                alerts.append({
                    "line": line_num,
                    "timestamp": ts,
                    "ip": ip,
                    "rule": "ACCOUNT_LOCKOUT_TRIGGERED",
                    "severity": "MEDIUM",
                    "mitre": "T1110 (Brute Force)",
                    "owasp": "A07:2021 Identification and Authentication Failures",
                    "detail": f"Lockout/rate-limit triggered: {note}",
                })

    # 4. Flag repeated failed logins per source IP
    for ip, failures in failed_by_ip.items():
        if len(failures) >= brute_force_threshold:
            alerts.append({
                "line": failures[-1][0],
                "timestamp": failures[-1][1],
                "ip": ip,
                "rule": "REPEATED_FAILED_LOGINS",
                "severity": "HIGH",
                "mitre": "T1110.001 (Brute Force: Password Guessing)",
                "owasp": "A07:2021 Identification and Authentication Failures",
                "detail": f"{len(failures)} failed login attempts from IP {ip} (threshold={brute_force_threshold})",
            })

    return {
        "log_file": str(log_path),
        "total_events": total_events,
        "alert_count": len(alerts),
        "alerts": alerts,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze app access logs for auth and SQLi anomalies.")
    parser.add_argument("logfile", help="Path to JSON-lines access.log file")
    parser.add_argument("--slow-ms", type=int, default=1500, help="Latency threshold in ms (default: 1500)")
    parser.add_argument("--brute-force", type=int, default=5, help="Failed login count threshold (default: 5)")
    args = parser.parse_args()

    result = analyze_log(Path(args.logfile), args.slow_ms, args.brute_force)
    print(f"File: {result['log_file']} | Events parsed: {result['total_events']} | Alerts: {result['alert_count']}")
    for alert in result["alerts"]:
        print(
            f"[{alert['severity']}] Line {alert['line']} | {alert['rule']} | "
            f"{alert['mitre']} | {alert['detail']}"
        )


if __name__ == "__main__":
    main()