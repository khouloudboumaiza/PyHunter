"""Détection de DNS suspect par entropie de Shannon (T1568.002 / T1071.004)."""
import math
from collections import Counter

METRIC = "domaines_suspects"


def shannon_entropy(text):
    if not text:
        return 0.0
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in Counter(text).values())


def domain_core(domain):
    """Nom sans TLD ni points : 'a1b2.evil.com' -> 'a1b2evil'."""
    parts = domain.lower().strip(".").split(".")
    return "".join(parts[:-1]) if len(parts) > 1 else parts[0]


def select(ev, rule):
    if ev["type"] != "dns_query" or not ev["domain"] or not ev["src_ip"]:
        return False
    core = domain_core(ev["domain"])
    return (len(core) >= rule.get("longueur_min", 16)
            and shannon_entropy(core) >= rule.get("entropie_min", 3.7))


def metric(window, rule):
    return len({e["domain"] for e in window})


def iocs(evidence, rule):
    seen, out = set(), []
    for e in evidence:
        if e["domain"] not in seen:
            seen.add(e["domain"])
            out.append({"type": "domain", "value": e["domain"]})
    return out


def annotate(alert, all_events, rule):
    pass
