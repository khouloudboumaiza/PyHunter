from pyhunter.detect.dns import domain_core, shannon_entropy
from pyhunter.detect.engine import run
from tests.helpers import dns, ev, failures, syns

DGA = ["xk3j9q2vbz7wq1m4n8ab.com", "q9w8e7r6t5y4u3i2o1pz.com", "m1n2b3v4c5x6z7a8s9d0f.com",
       "p0o9i8u7y6t5r4e3w2q1l.com"]


def ids(alerts):
    return [a["rule_id"] for a in alerts]


# --- brute force ---
def test_bruteforce_detected(rules):
    alerts = run(ev(failures(12, 1)), rules)
    assert ids(alerts) == ["BF-001"] and alerts[0]["value"] == 12


def test_bruteforce_slow_not_detected(rules):
    assert run(ev(failures(12, 30)), rules) == []  # 12 échecs étalés sur 6 min


def test_bruteforce_below_threshold(rules):
    assert run(ev(failures(9, 1)), rules) == []


def test_bruteforce_rdp_rule(rules):
    alerts = run(ev(failures(15, 1, source="evtx", service="rdp")), rules)
    assert ids(alerts) == ["BF-002"]


def test_bruteforce_escalates_when_success_follows(rules):
    from pyhunter.normalize import make_event
    f = failures(12, 1)
    ok = make_event(f[-1]["ts"] + 10, "auth_success", "auth.log", src_ip="10.0.0.66", user="admin", service="ssh")
    alert = run(ev(f, [ok]), rules)[0]
    assert alert["severite"] == "critique" and "compromission" in alert["note"]


def test_two_ips_two_alerts(rules):
    alerts = run(ev(failures(12, 1, ip="1.1.1.1"), failures(12, 1, ip="2.2.2.2")), rules)
    assert sorted(a["src_ip"] for a in alerts) == ["1.1.1.1", "2.2.2.2"]


# --- scan ---
def test_scan_detected(rules):
    alerts = run(ev(syns(30, 0.1)), rules)
    assert ids(alerts) == ["SC-001"] and alerts[0]["attack"] == "T1046"


def test_same_port_not_a_scan(rules):
    assert run(ev(syns(100, 0.05, same_port=True)), rules) == []


# --- DNS ---
def test_entropy_values():
    assert shannon_entropy("google") < 2.5
    assert shannon_entropy("xk3j9q2vbz7wq1m4n8ab") > 3.7
    assert domain_core("a1b2.evil.com") == "a1b2evil"


def test_dns_dga_detected(rules):
    alerts = run(ev(dns(DGA)), rules)
    assert ids(alerts) == ["DNS-001"]
    assert {i["value"] for i in alerts[0]["iocs"]} == set(DGA)


def test_dns_normal_not_detected(rules):
    normal = ["google.com", "microsoftonline.com", "github.com", "wikipedia.org", "tek-up.de"]
    assert run(ev(dns(normal)), rules) == []
