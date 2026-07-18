from collections import Counter
from ipaddress import ip_address
from pathlib import Path
import re
from urllib.parse import unquote_plus


IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
BRUTE_FORCE_THRESHOLD = 5
ATTACK_PATTERNS = {
    "SQL injection": (
        re.compile(r"\bunion\s+(?:all\s+)?select\b", re.IGNORECASE),
        re.compile(
            r"(?:'|\")\s*(?:or|and)\s+(?:'|\")?\d+(?:'|\")?\s*=\s*(?:'|\")?\d+",
            re.IGNORECASE,
        ),
        re.compile(
            r"\b(?:select|insert|update|delete|drop)\b.+\b(?:from|into|table|set)\b",
            re.IGNORECASE,
        ),
    ),
    "XSS": (
        re.compile(r"<script\b", re.IGNORECASE),
        re.compile(r"\bjavascript\s*:", re.IGNORECASE),
        re.compile(r"\bon(?:error|load|click)\s*=", re.IGNORECASE),
    ),
    "Path traversal": (
        re.compile(r"(?:\.\.[/\\]){2,}"),
        re.compile(r"[/\\]etc[/\\]passwd\b", re.IGNORECASE),
        re.compile(r"windows[/\\]system32\b", re.IGNORECASE),
    ),
}


def _valid_ips(line: str) -> list[str]:
    """Return valid IP addresses found in one log line."""
    valid_ips = []

    for candidate in IP_PATTERN.findall(line):
        try:
            valid_ips.append(str(ip_address(candidate)))
        except ValueError:
            continue

    return valid_ips


def analyze_lines(lines: list[str]) -> dict:
    """Analyze log lines and return SOC-oriented statistics."""
    stats = Counter()
    ip_counts = Counter()
    failed_logins = Counter()
    threat_counts = Counter()
    threats = []

    for line_number, line in enumerate(lines, start=1):
        if "INFO" in line:
            stats["INFO"] += 1
        elif "WARNING" in line:
            stats["WARNING"] += 1
        elif "ERROR" in line:
            stats["ERROR"] += 1

        found_ips = _valid_ips(line)
        ip_counts.update(found_ips)

        if "failed password" in line.lower() and found_ips:
            failed_logins[found_ips[0]] += 1

        decoded_line = unquote_plus(line)
        for threat_type, patterns in ATTACK_PATTERNS.items():
            if any(pattern.search(decoded_line) for pattern in patterns):
                threat_counts[threat_type] += 1
                threats.append(
                    {
                        "type": threat_type,
                        "line_number": line_number,
                        "source_ip": found_ips[0] if found_ips else None,
                        "evidence": line.strip()[:180],
                    }
                )

    brute_force = {
        ip: attempts
        for ip, attempts in failed_logins.most_common()
        if attempts >= BRUTE_FORCE_THRESHOLD
    }

    return {
        "total_events": sum(stats.values()),
        "info": stats["INFO"],
        "warning": stats["WARNING"],
        "error": stats["ERROR"],
        "unique_ips": sorted(ip_counts),
        "ip_activity": dict(ip_counts.most_common()),
        "brute_force": brute_force,
        "threat_count": len(threats),
        "threat_counts": dict(threat_counts),
        "threats": threats,
    }


def analyze_text(log_text: str) -> dict:
    """Analyze log content already loaded in memory."""
    return analyze_lines(log_text.splitlines())


def analyze_log(file_path: str | Path) -> dict:
    """Read and analyze a UTF-8 log file."""
    path = Path(file_path)
    log_text = path.read_text(encoding="utf-8", errors="replace")
    return analyze_text(log_text)
