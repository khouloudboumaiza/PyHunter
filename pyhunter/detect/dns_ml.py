"""Détection d'anomalies DNS par apprentissage non supervisé (Isolation Forest).

Contrairement à DNS-001 (seuil d'entropie fixe), ce détecteur apprend la
distribution statistique des domaines observés dans la capture et signale
ceux qui s'en écartent (longueur, entropie, proportion de chiffres, plus
longue suite de consonnes), sans seuil fixé à l'avance.

Si scikit-learn n'est pas installé, un repli par z-score sur l'entropie est
utilisé automatiquement : le détecteur reste fonctionnel sans dépendance
supplémentaire obligatoire.
"""
import math
from collections import Counter

METRIC = "domaines_anomalies"
VOWELS = set("aeiou")


def _entropy(s):
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


def _domain_core(domain):
    parts = domain.lower().strip(".").split(".")
    return "".join(parts[:-1]) if len(parts) > 1 else parts[0]


def _features(domain):
    core = _domain_core(domain)
    if not core:
        return (0.0, 0.0, 0.0, 0.0)
    digits = sum(c.isdigit() for c in core)
    longest_run = run = 0
    for c in core:
        if c.isalpha() and c not in VOWELS:
            run += 1
            longest_run = max(longest_run, run)
        else:
            run = 0
    return (float(len(core)), _entropy(core), digits / len(core), float(longest_run))


def _flag_with_isolation_forest(domains, feats, rule):
    from sklearn.ensemble import IsolationForest
    model = IsolationForest(contamination=rule.get("contamination", 0.15),
                            random_state=42, n_estimators=100)
    labels = model.fit_predict(feats)
    return {d for d, lab in zip(domains, labels) if lab == -1}


def _flag_with_zscore(domains, feats, rule):
    entropies = [f[1] for f in feats]
    mean = sum(entropies) / len(entropies)
    var = sum((x - mean) ** 2 for x in entropies) / len(entropies)
    std = var ** 0.5 or 1e-9
    threshold = rule.get("zscore_seuil", 2.0)
    return {d for d, e in zip(domains, entropies) if (e - mean) / std >= threshold}


def prepare(events, rule):
    """Calcule une fois les anomalies sur l'ensemble des domaines de la capture,
    puis marque chaque événement DNS concerné (clé interne '_ml_flags')."""
    domains = sorted({e["domain"] for e in events if e["type"] == "dns_query" and e.get("domain")})
    flagged, method = set(), "aucune"
    min_domains = rule.get("min_domaines_entrainement", 8)
    if len(domains) >= min_domains:
        feats = [_features(d) for d in domains]
        try:
            flagged = _flag_with_isolation_forest(domains, feats, rule)
            method = "isolation_forest"
        except ImportError:
            flagged = _flag_with_zscore(domains, feats, rule)
            method = "zscore"
    rule["_ml_method"] = method
    for e in events:
        if e["type"] == "dns_query" and e.get("domain"):
            e.setdefault("_ml_flags", {})[rule["id"]] = e["domain"] in flagged


def select(ev, rule):
    return (ev["type"] == "dns_query" and bool(ev["src_ip"])
            and ev.get("_ml_flags", {}).get(rule["id"], False))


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
    alert["note"] = ("Domaines signalés par anomalie statistique (méthode : %s), "
                     "sans seuil d'entropie fixé à l'avance." % rule.get("_ml_method", "?"))
