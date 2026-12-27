from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta

@dataclass
class Finding:
    rule: str
    severity: str
    source_ip: str
    usernames: list
    count: int
    first_seen: object
    last_seen: object
    description: str
    recommendation: str

def _finding(rule, severity, ip, events, description, recommendation):
    return Finding(
        rule=rule,
        severity=severity,
        source_ip=ip,
        usernames=sorted(set(e.username for e in events)),
        count=len(events),
        first_seen=min(e.timestamp for e in events),
        last_seen=max(e.timestamp for e in events),
        description=description,
        recommendation=recommendation,
    )

def detect_brute_force(events, threshold=10, window_minutes=10):
    findings = []
    failures_by_ip = defaultdict(list)
    for event in events:
        if event.result == "failed":
            failures_by_ip[event.source_ip].append(event)
    for ip, failures in failures_by_ip.items():
        failures.sort(key=lambda e: e.timestamp)
        best = []
        for start in range(len(failures)):
            window = [e for e in failures[start:]
                      if e.timestamp - failures[start].timestamp <= timedelta(minutes=window_minutes)]
            if len(window) > len(best):
                best = window
        if len(best) >= threshold:
            findings.append(_finding(
                "brute_force", "high", ip, best,
                "{} failed logins from {} within {} minutes".format(len(best), ip, window_minutes),
                "Block or rate-limit the source IP and check whether any login succeeded.",
            ))
    return findings

def detect_success_after_failures(events, threshold=5, window_minutes=30):
    findings = []
    ordered = sorted(events, key=lambda e: e.timestamp)
    for event in ordered:
        if event.result != "accepted":
            continue
        prior = [e for e in ordered
                 if e.result == "failed" and e.source_ip == event.source_ip
                 and e.username == event.username
                 and timedelta(0) <= event.timestamp - e.timestamp <= timedelta(minutes=window_minutes)]
        if len(prior) >= threshold:
            findings.append(_finding(
                "success_after_failures", "critical", event.source_ip, prior + [event],
                "Successful login for {} from {} after {} failures".format(event.username, event.source_ip, len(prior)),
                "Treat as possible account compromise: force password reset, revoke sessions, review activity.",
            ))
    return findings

def detect_off_hours_new_ip(events, start_hour=23, end_hour=6):
    findings = []
    known_ips = defaultdict(set)
    for event in sorted(events, key=lambda e: e.timestamp):
        if event.result != "accepted":
            continue
        off_hours = event.timestamp.hour >= start_hour or event.timestamp.hour < end_hour
        if off_hours and known_ips[event.username] and event.source_ip not in known_ips[event.username]:
            findings.append(_finding(
                "off_hours_new_ip", "medium", event.source_ip, [event],
                "Off-hours login for {} at {} from previously unseen IP {}".format(
                    event.username, event.timestamp.strftime("%H:%M"), event.source_ip),
                "Confirm with the user whether this login was expected.",
            ))
        known_ips[event.username].add(event.source_ip)
    return findings

def detect_password_spraying(events, min_users=5, window_minutes=60, max_per_user=2):
    findings = []
    failures_by_ip = defaultdict(list)
    for event in events:
        if event.result == "failed":
            failures_by_ip[event.source_ip].append(event)
    for ip, failures in failures_by_ip.items():
        failures.sort(key=lambda e: e.timestamp)
        best = []
        for start in range(len(failures)):
            window = [e for e in failures[start:]
                      if e.timestamp - failures[start].timestamp <= timedelta(minutes=window_minutes)]
            users = set(e.username for e in window)
            per_user = {u: sum(1 for e in window if e.username == u) for u in users}
            if len(users) >= min_users and max(per_user.values()) <= max_per_user and len(window) > len(best):
                best = window
        if best:
            findings.append(_finding(
                "password_spraying", "high", ip, best,
                "Failures against {} different users from {} within {} minutes".format(
                    len(set(e.username for e in best)), ip, window_minutes),
                "Check for successful logins from this IP and enforce MFA / password policy.",
            ))
    return findings

def run_all_detectors(events):
    findings = []
    findings.extend(detect_brute_force(events))
    findings.extend(detect_success_after_failures(events))
    findings.extend(detect_off_hours_new_ip(events))
    findings.extend(detect_password_spraying(events))
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(findings, key=lambda f: (severity_order.get(f.severity, 9), f.first_seen))
