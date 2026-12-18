import json

from pyhunter.cli import main


def test_end_to_end(tmp_path):
    data, out = tmp_path / "data", tmp_path / "out"
    assert main(["gen-data", "--out", str(data)]) == 0
    code = main(["analyze", "--pcap", str(data / "capture.pcap"), "--auth", str(data / "auth.log"),
                 "--year", "2026", "--offline", "--cache", str(tmp_path / "c.sqlite"), "--out", str(out)])
    assert code == 0
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert {a["rule_id"] for a in report["alerts"]} == {"SC-001", "BF-001", "DNS-001"}
    # le client légitime 10.0.0.20 ne doit déclencher aucune alerte
    assert "10.0.0.20" not in {a["src_ip"] for a in report["alerts"]}
    assert {t["id"] for t in report["mitre_attack"]} == {"T1046", "T1110", "T1568.002"}
    html = (out / "report.html").read_text(encoding="utf-8")
    assert "BF-001" in html and "T1110" in html


def test_no_input_is_an_error():
    assert main(["analyze"]) == 2


def test_bad_rules_path(tmp_path):
    (tmp_path / "bad.yaml").write_text("- id: X\n  titre: t\n", encoding="utf-8")
    (tmp_path / "a.log").write_text("", encoding="utf-8")
    assert main(["analyze", "--auth", str(tmp_path / "a.log"), "--rules", str(tmp_path)]) == 2


def test_missing_input_file(tmp_path):
    assert main(["analyze", "--auth", str(tmp_path / "absent.log")]) == 2
