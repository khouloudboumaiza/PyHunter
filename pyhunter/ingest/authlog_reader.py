"""Lecture d'un auth.log (syslog sshd).

Supporte deux formats d'horodatage :
- syslog classique :  Nov 20 09:05:12 host sshd[123]: ...
- ISO 8601 (rsyslog récent) : 2026-11-15T22:47:47.314545+00:00 host sshd[123]: ...
"""
import re
from datetime import datetime, timezone

from pyhunter.normalize import make_event

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

TAIL = (r"sshd\[\d+\]:\s+(?P<res>Failed password|Accepted password|Accepted publickey) for "
        r"(?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")

LINE_SYSLOG = re.compile(
    r"^(?P<mon>\w{3})\s+(?P<day>\d+)\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+" + TAIL)

LINE_ISO = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:\d{2}|Z))\s+(?P<host>\S+)\s+" + TAIL)


def _event_from_match(m, ts):
    etype = "auth_failure" if m["res"].startswith("Failed") else "auth_success"
    return make_event(ts, etype, "auth.log", src_ip=m["ip"], user=m["user"],
                      service="ssh", dst_port=22, proto="tcp")


def _parse_iso_ts(value):
    value = value.replace("Z", "+00:00")
    return datetime.fromisoformat(value).astimezone(timezone.utc).timestamp()


def parse_line(line, year):
    m = LINE_SYSLOG.match(line)
    if m and m["mon"] in MONTHS:
        h, mi, s = (int(x) for x in m["time"].split(":"))
        ts = datetime(year, MONTHS[m["mon"]], int(m["day"]), h, mi, s, tzinfo=timezone.utc).timestamp()
        return _event_from_match(m, ts)

    m = LINE_ISO.match(line)
    if m:
        return _event_from_match(m, _parse_iso_ts(m["iso"]))

    return None


def read_authlog(path, year=None):
    year = year or datetime.now().year
    events = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            ev = parse_line(line.rstrip("\n"), year)
            if ev:
                events.append(ev)
    return events
