"""Tests de l'export du calque MITRE ATT&CK Navigator."""
from pyhunter.report.navigator import build_layer


def _report(alerts):
    return {"alerts": alerts, "summary": {"alerts": len(alerts)}}


def _alert(rule_id, severite, attack):
    return {"rule_id": rule_id, "severite": severite, "attack": attack}


def test_layer_structure():
    layer = build_layer(_report([_alert("BF-001", "haute", "T1110")]))
    assert layer["domain"] == "enterprise-attack"
    assert layer["versions"]["navigator"]
    assert len(layer["techniques"]) == 1
    assert layer["techniques"][0]["techniqueID"] == "T1110"


def test_one_entry_per_technique():
    layer = build_layer(_report([
        _alert("BF-001", "haute", "T1110"),
        _alert("BF-001", "critique", "T1110"),
        _alert("SC-001", "moyenne", "T1046"),
    ]))
    ids = [t["techniqueID"] for t in layer["techniques"]]
    assert sorted(ids) == ["T1046", "T1110"]


def test_keeps_max_severity_color():
    layer = build_layer(_report([
        _alert("BF-001", "haute", "T1110"),
        _alert("BF-001", "critique", "T1110"),
    ]))
    t1110 = [t for t in layer["techniques"] if t["techniqueID"] == "T1110"][0]
    assert t1110["color"] == "#c92a2a"  # couleur de 'critique'
    assert t1110["score"] == 100


def test_empty_report():
    layer = build_layer(_report([]))
    assert layer["techniques"] == []
