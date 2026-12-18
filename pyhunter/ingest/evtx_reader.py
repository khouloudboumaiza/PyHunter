"""Lecture de journaux Windows EVTX (événements 4625 / 4624)."""
import re
from datetime import datetime, timezone

from pyhunter.normalize import make_event


def _data(xml, name):
    m = re.search(r'<Data Name="%s">([^<]*)</Data>' % name, xml)
    return m.group(1) if m else None


def _parse_time(value):
    # ex: 2026-11-20T09:05:12.123456700Z -> on garde 6 décimales
    value = value.rstrip("Z")
    if "." in value:
        base, frac = value.split(".")
        value = base + "." + frac[:6]
        dt = datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%f")
    else:
        dt = datetime.strptime(value, "%Y-%m-%dT%H:%M:%S")
    return dt.replace(tzinfo=timezone.utc).timestamp()


def parse_record_xml(xml):
    """Transforme le XML d'un enregistrement en événement (ou None)."""
    eid = re.search(r"<EventID[^>]*>(\d+)</EventID>", xml)
    tm = re.search(r'<TimeCreated SystemTime="([^"]+)"', xml)
    if not eid or not tm or eid.group(1) not in ("4625", "4624"):
        return None
    logon_type = _data(xml, "LogonType")
    service = "rdp" if logon_type in ("10", "3") else "windows"
    etype = "auth_failure" if eid.group(1) == "4625" else "auth_success"
    ip = _data(xml, "IpAddress")
    if ip in (None, "-", ""):
        ip = None
    return make_event(_parse_time(tm.group(1)), etype, "evtx", src_ip=ip,
                      user=_data(xml, "TargetUserName"), service=service,
                      dst_port=3389 if service == "rdp" else None, proto="tcp")


def read_evtx(path):
    try:
        from Evtx.Evtx import Evtx
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError("Installez python-evtx : pip install python-evtx") from exc
    events = []
    with Evtx(path) as log:
        for record in log.records():
            ev = parse_record_xml(record.xml())
            if ev:
                events.append(ev)
    return events
