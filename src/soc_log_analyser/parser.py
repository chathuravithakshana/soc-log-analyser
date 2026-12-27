import re
from dataclasses import dataclass
from datetime import datetime

LOG_PATTERN = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+"
    r"(?P<result>Failed|Accepted) password for "
    r"(?:(?P<invalid>invalid user)\s+)?(?P<username>\S+) "
    r"from (?P<source_ip>\d{1,3}(?:\.\d{1,3}){3}) port \d+ ssh2$"
)

@dataclass
class AuthEvent:
    timestamp: datetime
    result: str
    username: str
    source_ip: str
    invalid_user: bool = False

def parse_line(line, year=2026):
    match = LOG_PATTERN.match(line.strip())
    if not match:
        return None
    timestamp = datetime.strptime(
        "{} {} {} {}".format(year, match.group("month"), match.group("day"), match.group("time")),
        "%Y %b %d %H:%M:%S",
    )
    return AuthEvent(
        timestamp=timestamp,
        result=match.group("result").lower(),
        username=match.group("username"),
        source_ip=match.group("source_ip"),
        invalid_user=match.group("invalid") is not None,
    )

def parse_log(path, year=2026):
    events, unparsed = [], []
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if not line.strip():
                continue
            event = parse_line(line, year=year)
            if event is None:
                unparsed.append(line.rstrip())
            else:
                events.append(event)
    return events, unparsed
