"""Schéma commun d'événements.

Chaque événement est un dict avec les clés :
ts (epoch UTC, float), type, source, src_ip, dst_ip, dst_port, proto,
user, domain, service.
"""
from datetime import datetime, timezone

DEFAULTS = {"src_ip": None, "dst_ip": None, "dst_port": None, "proto": None,
            "user": None, "domain": None, "service": None}


def make_event(ts, type, source, **kw):
    ev = dict(DEFAULTS)
    ev.update(kw)
    ev.update({"ts": float(ts), "type": type, "source": source})
    return ev


def normalize(events):
    """Valide, complète et trie les événements par date."""
    out = []
    for ev in events:
        if ev.get("ts") is None or not ev.get("type"):
            continue
        full = dict(DEFAULTS)
        full.update(ev)
        out.append(full)
    out.sort(key=lambda e: e["ts"])
    return out


def iso(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
