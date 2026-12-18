from pyhunter.datagen import generate
from pyhunter.ingest.authlog_reader import parse_line, read_authlog
from pyhunter.ingest.evtx_reader import parse_record_xml
from pyhunter.ingest.pcap_reader import read_pcap

EVTX_XML = """<Event><System><EventID>4625</EventID>
<TimeCreated SystemTime="2026-11-20T09:05:12.123456700Z"/></System>
<EventData><Data Name="TargetUserName">administrator</Data><Data Name="LogonType">10</Data>
<Data Name="IpAddress">10.0.0.66</Data></EventData></Event>"""


def test_authlog_failed_line():
    ev = parse_line("Nov 20 09:05:12 srv01 sshd[2211]: Failed password for invalid user admin "
                    "from 10.0.0.66 port 51234 ssh2", 2026)
    assert ev["type"] == "auth_failure" and ev["src_ip"] == "10.0.0.66" and ev["user"] == "admin"


def test_authlog_ignores_noise():
    assert parse_line("Nov 20 09:05:12 srv01 CRON[1]: session opened", 2026) is None


def test_evtx_xml_parsing():
    ev = parse_record_xml(EVTX_XML)
    assert ev["type"] == "auth_failure" and ev["service"] == "rdp" and ev["src_ip"] == "10.0.0.66"


def test_generated_data_readable(tmp_path):
    pcap, auth = generate(tmp_path)
    kinds = {e["type"] for e in read_pcap(str(pcap))}
    assert kinds == {"tcp_syn", "dns_query"}
    assert sum(e["type"] == "auth_failure" for e in read_authlog(auth, 2026)) == 46
