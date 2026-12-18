from pyhunter.detect.dns_ml import _domain_core, _entropy, _features, prepare, select
from pyhunter.detect.engine import run, load_rules
from pathlib import Path
from tests.helpers import dns, ev

RULES_DIR = Path(__file__).resolve().parent.parent / "rules_extra"
NORMAL = ["google.com", "github.com", "wikipedia.org", "microsoftonline.com", "tek-up.de",
          "amazon.com", "openai.com", "python.org"]
DGA = ["xk3j9q2vbz7wq1m4n8ab.com", "q9w8e7r6t5y4u3i2o1pz.com", "m1n2b3v4c5x6z7a8s9d0f.com"]


def test_features_shape():
    f = _features("google")
    assert len(f) == 4 and f[0] == 6.0


def test_core_extraction():
    assert _domain_core("evil.sub.example.com") == "evilsubexample"


def test_entropy_increasing_randomness():
    assert _entropy("aaaaaa") < _entropy("google") < _entropy("xk3j9q2vbz7wq1m4n8ab")


def test_prepare_flags_outliers_with_fallback_or_ml():
    rule = {"id": "T1", "contamination": 0.3, "min_domaines_entrainement": 6, "zscore_seuil": 1.0}
    events = ev(dns(NORMAL + DGA))
    prepare(events, rule)
    flagged = {e["domain"] for e in events if select(e, rule)}
    assert flagged & set(DGA)          # les domaines DGA sont repérés
    assert not (flagged & set(NORMAL))  # les domaines normaux ne le sont pas


def test_too_few_domains_flags_nothing():
    rule = {"id": "T2", "min_domaines_entrainement": 20}
    events = ev(dns(NORMAL))
    prepare(events, rule)
    assert not any(select(e, rule) for e in events)


def test_rule_loads_and_runs_end_to_end():
    rules = [r for r in load_rules(RULES_DIR) if r["id"] == "DNS-ML-001"]
    assert len(rules) == 1
    alerts = run(ev(dns(NORMAL + DGA, step=5)), rules)
    assert alerts and alerts[0]["rule_id"] == "DNS-ML-001"
    assert set(i["value"] for i in alerts[0]["iocs"]) <= set(DGA)
