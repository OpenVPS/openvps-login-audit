#!/usr/bin/env python3
"""openvps-login-audit: summarize SSH logins and spot brute force.

Reads an auth log (syslog or journald style), counts failed and successful SSH
logins, groups failures by source address, and flags addresses that crossed the
failure threshold. Exit code 1 when an address is over the threshold, so cron
can pick it up.
"""

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

SYSLOG = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})")
ISO = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})")

FAILED = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+) port \d+")
INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+)")
ACCEPTED = re.compile(
    r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+) port \d+")
PAM_FAIL = re.compile(r"authentication failure;.*rhost=(?P<ip>[0-9a-fA-F.:]+)")
PAM_USER = re.compile(r"user=(?P<user>\S+)")
DISCONNECT = re.compile(r"Disconnected from (?:invalid )?user (?P<user>\S+) (?P<ip>[0-9a-fA-F.:]+)")


def parse_timestamp(line, now):
    match = ISO.match(line)
    if match:
        year, month, day, hour, minute, second = (int(part) for part in match.groups())
        return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    match = SYSLOG.match(line)
    if match:
        month_name, day, hour, minute, second = match.groups()
        month = MONTHS.get(month_name)
        if not month:
            return None
        stamp = datetime(now.year, month, int(day), int(hour), int(minute), int(second),
                         tzinfo=timezone.utc)
        if stamp - now > timedelta(days=1):
            stamp = stamp.replace(year=now.year - 1)
        return stamp
    return None


def read_events(path, now):
    events = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            lines = handle.readlines()
    except OSError as exc:
        sys.stderr.write("openvps-login-audit: cannot read %s: %s\n" % (path, exc.strerror))
        raise SystemExit(2)
    for line in lines:
        stamp = parse_timestamp(line, now)
        if stamp is None:
            continue
        match = FAILED.search(line)
        if match:
            events.append({"ts": stamp, "kind": "failed", "user": match.group("user"),
                           "ip": match.group("ip")})
            continue
        match = INVALID.search(line)
        if match:
            events.append({"ts": stamp, "kind": "failed", "user": match.group("user"),
                           "ip": match.group("ip")})
            continue
        match = ACCEPTED.search(line)
        if match:
            events.append({"ts": stamp, "kind": "accepted", "user": match.group("user"),
                           "ip": match.group("ip"), "method": match.group("method")})
            continue
        match = PAM_FAIL.search(line)
        if match:
            user_match = PAM_USER.search(line)
            events.append({"ts": stamp, "kind": "failed",
                           "user": user_match.group("user") if user_match else "unknown",
                           "ip": match.group("ip")})
            continue
        match = DISCONNECT.search(line)
        if match:
            events.append({"ts": stamp, "kind": "disconnect", "user": match.group("user"),
                           "ip": match.group("ip")})
    return events


def summarize(events, hours, threshold, top, now):
    cutoff = now - timedelta(hours=hours)
    windowed = [event for event in events if event["ts"] >= cutoff]
    failures = [event for event in windowed if event["kind"] == "failed"]
    accepted = [event for event in windowed if event["kind"] == "accepted"]

    by_ip = defaultdict(lambda: {"count": 0, "users": Counter(), "last": None})
    for event in failures:
        entry = by_ip[event["ip"]]
        entry["count"] += 1
        entry["users"][event["user"]] += 1
        if entry["last"] is None or event["ts"] > entry["last"]:
            entry["last"] = event["ts"]

    suspects = []
    for ip, entry in by_ip.items():
        if entry["count"] >= threshold:
            suspects.append({
                "ip": ip,
                "failures": entry["count"],
                "users_tried": len(entry["users"]),
                "top_users": entry["users"].most_common(3),
                "last_seen": entry["last"].strftime("%Y-%m-%dT%H:%M:%SZ"),
            })
    suspects.sort(key=lambda item: (-item["failures"], item["ip"]))

    accepted_rows = [{
        "ts": event["ts"].strftime("%Y-%m-%dT%H:%M:%SZ"),
        "user": event["user"],
        "ip": event["ip"],
        "method": event.get("method", ""),
    } for event in sorted(accepted, key=lambda item: item["ts"], reverse=True)]

    top_ips = [{"ip": ip, "failures": entry["count"]}
               for ip, entry in sorted(by_ip.items(), key=lambda pair: -pair[1]["count"])[:top]]

    return {
        "hours": hours,
        "threshold": threshold,
        "failed": len(failures),
        "accepted": len(accepted),
        "unique_ips": len(by_ip),
        "suspects": suspects,
        "top_ips": top_ips,
        "accepted_logins": accepted_rows[:top],
    }


def render_text(summary, path):
    out = ["openvps-login-audit",
           "  log: %s" % path,
           "  window: last %s hours" % summary["hours"],
           ""]
    out.append("failed: %d from %d address%s" % (summary["failed"], summary["unique_ips"],
                                                 "" if summary["unique_ips"] == 1 else "es"))
    out.append("accepted: %d" % summary["accepted"])
    if summary["top_ips"]:
        out.append("")
        out.append("top addresses by failures")
        for row in summary["top_ips"]:
            out.append("  %-16s %d" % (row["ip"], row["failures"]))
    if summary["accepted_logins"]:
        out.append("")
        out.append("accepted logins")
        for row in summary["accepted_logins"]:
            out.append("  %s  %-12s %-16s %s"
                       % (row["ts"], row["user"], row["ip"], row["method"]))
    if summary["suspects"]:
        out.append("")
        out.append("BRUTE FORCE (threshold %d)" % summary["threshold"])
        for row in summary["suspects"]:
            users = ", ".join("%s x%d" % (name, count) for name, count in row["top_users"])
            out.append("  %-16s %d failures, %d user%s, last %s"
                       % (row["ip"], row["failures"], row["users_tried"],
                          "" if row["users_tried"] == 1 else "s", row["last_seen"]))
            out.append("  %-16s tried: %s" % ("", users))
    out.append("")
    if summary["suspects"]:
        out.append("FAILED: %d address%s over %d failures"
                   % (len(summary["suspects"]),
                      "" if len(summary["suspects"]) == 1 else "es",
                      summary["threshold"]))
    else:
        out.append("OK: no address over %d failures" % summary["threshold"])
    return "\n".join(out)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="openvps-login-audit",
        description="Summarize SSH logins and flag brute force attempts.",
    )
    parser.add_argument("logs", nargs="+", help="auth log files to read")
    parser.add_argument("--hours", type=float, default=24.0,
                        help="how far back to look (default 24)")
    parser.add_argument("--threshold", type=int, default=10,
                        help="failures from one address that count as brute force (default 10)")
    parser.add_argument("--top", type=int, default=10,
                        help="how many addresses and logins to show (default 10)")
    parser.add_argument("--json", action="store_true", help="JSON output")
    opts = parser.parse_args(argv)

    now = datetime.now(timezone.utc)
    events = []
    for path in opts.logs:
        events.extend(read_events(path, now))
    summary = summarize(events, opts.hours, opts.threshold, opts.top, now)

    if opts.json:
        print(json.dumps(dict(summary, logs=opts.logs), indent=2))
    else:
        print(render_text(summary, ", ".join(opts.logs)))

    return 1 if summary["suspects"] else 0


if __name__ == "__main__":
    sys.exit(main())
