"""Moteur de règles YAML : fenêtre glissante par IP source."""
import operator
import re
from collections import defaultdict, deque
from pathlib import Path

import yaml

from pyhunter.detect import bruteforce, dns, dns_ml, scan
from pyhunter.normalize import iso

DETECTORS = {"bruteforce": bruteforce, "scan": scan, "dns": dns, "dns_ml": dns_ml}
OPS = {">=": operator.ge, ">": operator.gt, "<=": operator.le, "<": operator.lt, "==": operator.eq}
SEVERITIES = ("faible", "moyenne", "haute", "critique")
REQUIRED = ("id", "titre", "condition", "fenetre", "severite", "attack")


class RuleError(ValueError):
    pass


def parse_duration(value):
    m = re.fullmatch(r"\s*(\d+)\s*([smh]?)\s*", str(value))
    if not m:
        raise RuleError("Durée invalide : %r" % value)
    return int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600}[m.group(2)]


def parse_condition(cond):
    m = re.fullmatch(r"\s*(\w+)\s*(>=|>|<=|<|==)\s*(\d+(?:\.\d+)?)\s*", str(cond))
    if not m:
        raise RuleError("Condition invalide : %r" % cond)
    return m.group(1), m.group(2), float(m.group(3))


def validate_rule(rule):
    missing = [k for k in REQUIRED if k not in rule]
    if missing:
        raise RuleError("Règle %s : champs manquants %s" % (rule.get("id", "?"), missing))
    if rule["severite"] not in SEVERITIES:
        raise RuleError("Règle %s : sévérité inconnue %r" % (rule["id"], rule["severite"]))
    if "detecteur" not in rule:  # compat. avec l'exemple du cahier des charges
        rule["detecteur"] = "bruteforce" if rule.get("source") in ("auth.log", "evtx") else None
    if rule["detecteur"] not in DETECTORS:
        raise RuleError("Règle %s : détecteur inconnu %r" % (rule["id"], rule["detecteur"]))
    metric, op, thr = parse_condition(rule["condition"])
    if metric != DETECTORS[rule["detecteur"]].METRIC:
        raise RuleError("Règle %s : la métrique doit être %r pour le détecteur %r"
                        % (rule["id"], DETECTORS[rule["detecteur"]].METRIC, rule["detecteur"]))
    rule["_metric"], rule["_op"], rule["_thr"] = metric, op, thr
    rule["_window"] = parse_duration(rule["fenetre"])
    return rule


def load_rules(path):
    path = Path(path)
    files = sorted(list(path.glob("*.yaml")) + list(path.glob("*.yml"))) if path.is_dir() else [path]
    rules = []
    for f in files:
        data = yaml.safe_load(f.read_text(encoding="utf-8")) or []
        if isinstance(data, dict):
            data = [data]
        rules.extend(validate_rule(dict(r)) for r in data)
    if not rules:
        raise RuleError("Aucune règle trouvée dans %s" % path)
    return rules


def _trim(ev):
    return {k: ev[k] for k in ("ts", "type", "source", "src_ip", "dst_ip", "dst_port", "user", "domain")
            if ev.get(k) is not None} | {"time": iso(ev["ts"])}


def _burst_intervals(events, rule, det):
    """Fenêtre glissante ; fusionne les fenêtres qui se chevauchent."""
    win, intervals = deque(), []
    for ev in events:
        win.append(ev)
        while ev["ts"] - win[0]["ts"] > rule["_window"]:
            win.popleft()
        value = det.metric(win, rule)
        if OPS[rule["_op"]](value, rule["_thr"]):
            start, end = win[0]["ts"], ev["ts"]
            if intervals and start <= intervals[-1][1]:
                intervals[-1][1] = end
                intervals[-1][2] = max(intervals[-1][2], value)
            else:
                intervals.append([start, end, value])
    return intervals


def run(events, rules):
    alerts = []
    for rule in rules:
        det = DETECTORS[rule["detecteur"]]
        if hasattr(det, "prepare"):
            det.prepare(events, rule)
        groups = defaultdict(list)
        for ev in events:
            if det.select(ev, rule):
                groups[ev["src_ip"]].append(ev)
        for src_ip, evs in groups.items():
            for start, end, value in _burst_intervals(evs, rule, det):
                evidence = [e for e in evs if start <= e["ts"] <= end]
                alert = {
                    "alert_id": "%s-%s-%d" % (rule["id"], src_ip, int(start)),
                    "rule_id": rule["id"], "titre": rule["titre"], "severite": rule["severite"],
                    "attack": rule["attack"], "killchain": rule.get("killchain", ""),
                    "src_ip": src_ip, "start": start, "end": end,
                    "start_iso": iso(start), "end_iso": iso(end),
                    "metric": rule["_metric"], "value": value, "threshold": rule["_thr"],
                    "window_s": rule["_window"], "evidence_count": len(evidence),
                    "evidence": [_trim(e) for e in evidence[:10]],
                    "iocs": det.iocs(evidence, rule), "note": "",
                }
                det.annotate(alert, events, rule)
                alerts.append(alert)
    alerts.sort(key=lambda a: a["start"])
    return alerts
