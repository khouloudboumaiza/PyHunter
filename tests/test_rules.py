import pytest
from pyhunter.detect.engine import RuleError, load_rules, parse_condition, parse_duration, validate_rule


def test_parse_duration():
    assert parse_duration("60s") == 60 and parse_duration("5m") == 300 and parse_duration(10) == 10


def test_parse_condition():
    assert parse_condition("echecs_auth >= 10") == ("echecs_auth", ">=", 10.0)
    with pytest.raises(RuleError):
        parse_condition("n'importe quoi")


def test_rules_loaded(rules):
    assert {"BF-001", "BF-002", "SC-001", "DNS-001"} <= {r["id"] for r in rules}


def test_missing_field_rejected():
    with pytest.raises(RuleError):
        validate_rule({"id": "X", "titre": "t"})


def test_wrong_metric_rejected():
    rule = {"id": "X", "titre": "t", "detecteur": "scan", "condition": "echecs_auth >= 3",
            "fenetre": "10s", "severite": "haute", "attack": "T1046"}
    with pytest.raises(RuleError):
        validate_rule(rule)


def test_example_from_assignment_is_valid():
    r = validate_rule({"id": "BF-001", "titre": "Brute force SSH", "source": "auth.log",
                       "condition": "echecs_auth >= 10", "fenetre": "60s",
                       "severite": "haute", "attack": "T1110"})
    assert r["detecteur"] == "bruteforce"
