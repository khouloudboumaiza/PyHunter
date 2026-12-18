"""Tests de la corrélation des alertes en incidents."""
from pyhunter.report.incidents import correlate


def _alert(rule_id, src_ip, start, severite, attack, killchain):
    return {"alert_id": "%s-%s-%d" % (rule_id, src_ip, start), "rule_id": rule_id,
            "src_ip": src_ip, "start": start, "end": start + 10, "severite": severite,
            "attack": attack, "killchain": killchain, "titre": rule_id}


def _full_chain():
    return [
        _alert("SC-001", "10.0.0.1", 100, "moyenne", "T1046", "Reconnaissance"),
        _alert("BF-001", "10.0.0.1", 200, "critique", "T1110", "Exploitation (accès aux identifiants)"),
        _alert("DNS-001", "10.0.0.1", 300, "haute", "T1568.002", "Command and Control"),
    ]


def test_groups_by_source_ip():
    alerts = _full_chain() + [_alert("DNS-001", "10.0.0.2", 300, "haute", "T1568.002", "Command and Control")]
    inc = correlate(alerts)
    assert len(inc) == 2
    assert {i["src_ip"] for i in inc} == {"10.0.0.1", "10.0.0.2"}


def test_kill_chain_phases_ordered():
    inc = correlate(_full_chain())
    assert inc[0]["phases"] == ["Reconnaissance", "Exploitation / accès", "Commande & Contrôle"]
    assert inc[0]["kill_chain_complete"] is True


def test_incident_takes_max_severity():
    inc = correlate(_full_chain())
    assert inc[0]["severite"] == "critique"


def test_single_phase_not_complete():
    inc = correlate([_alert("DNS-001", "10.0.0.9", 50, "haute", "T1568.002", "Command and Control")])
    assert inc[0]["kill_chain_complete"] is False
    assert inc[0]["phases"] == ["Commande & Contrôle"]


def test_incidents_sorted_by_severity():
    alerts = [_alert("DNS-001", "10.0.0.2", 300, "moyenne", "T1568.002", "Command and Control")] + _full_chain()
    inc = correlate(alerts)
    assert inc[0]["src_ip"] == "10.0.0.1"  # critique en premier


def test_no_alerts_no_incidents():
    assert correlate([]) == []
