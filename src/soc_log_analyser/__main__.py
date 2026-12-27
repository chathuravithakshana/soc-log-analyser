import argparse
from collections import Counter
from .parser import parse_log

def main():
    parser = argparse.ArgumentParser(description="Parse SSH authentication logs")
    parser.add_argument("logfile", help="Path to auth.log-style file")
    parser.add_argument("--year", type=int, default=2026, help="Year for syslog timestamps")
    args = parser.parse_args()
    events, unparsed = parse_log(args.logfile, year=args.year)
    counts = Counter(event.result for event in events)
    print("Parsed events: {}".format(len(events)))
    print("Failed logins: {}".format(counts.get("failed", 0)))
    print("Accepted logins: {}".format(counts.get("accepted", 0)))
    print("Unique source IPs: {}".format(len(set(e.source_ip for e in events))))
    print("Unique usernames: {}".format(len(set(e.username for e in events))))
    print("Unparsed lines: {}".format(len(unparsed)))

if __name__ == "__main__":
    main()
