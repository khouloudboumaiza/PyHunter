"""Génère des données de laboratoire SYNTHÉTIQUES (auth.log + capture.pcap).

Scénario : l'attaquant 10.0.0.66 scanne le serveur 10.0.0.9, force le mot de
passe SSH puis se connecte ; la machine 10.0.0.30 contacte des domaines DGA.
Aucun trafic réel n'est utilisé.
"""
import random
import string
from datetime import datetime, timezone
from pathlib import Path

ATTACKER, SERVER, CLIENT, INFECTED = "10.0.0.66", "10.0.0.9", "10.0.0.20", "10.0.0.30"


def base_ts(year=2026):
    return datetime(year, 11, 20, 9, 0, 0, tzinfo=timezone.utc).timestamp()


def _syslog(ts, text):
    dt = datetime.fromtimestamp(ts, tz=timezone.utc)
    return "%s %2d %s srv01 sshd[%d]: %s" % (dt.strftime("%b"), dt.day, dt.strftime("%H:%M:%S"),
                                              2000 + int(ts) % 500, text)


def write_authlog(path, year=2026, seed=42):
    rng = random.Random(seed)
    t0 = base_ts(year)
    lines = [(t0 + 60, "Accepted password for alice from %s port 50122 ssh2" % CLIENT),
             (t0 + 200, "Failed password for bob from %s port 50210 ssh2" % CLIENT),
             (t0 + 260, "Accepted password for bob from %s port 50212 ssh2" % CLIENT)]
    users = ["root", "admin", "ubuntu", "test", "oracle"]
    for i in range(45):  # brute force : 45 échecs en ~30 s
        u = rng.choice(users)
        pre = "invalid user " if u in ("test", "oracle") else ""
        lines.append((t0 + 310 + i * 0.7, "Failed password for %s%s from %s port %d ssh2"
                      % (pre, u, ATTACKER, rng.randint(40000, 60000))))
    lines.append((t0 + 345, "Accepted password for admin from %s port 51999 ssh2" % ATTACKER))
    lines.sort()
    Path(path).write_text("\n".join(_syslog(ts, txt) for ts, txt in lines) + "\n", encoding="utf-8")


def write_pcap(path, year=2026, seed=42):
    from scapy.layers.dns import DNS, DNSQR
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.utils import wrpcap

    rng = random.Random(seed)
    t0 = base_ts(year)
    pkts = []

    def add(ts, pkt):
        pkt.time = ts
        pkts.append(pkt)

    # trafic normal
    for i in range(5):
        add(t0 + 10 + i * 30, IP(src=CLIENT, dst=SERVER) / TCP(sport=40000 + i, dport=443, flags="S"))
    for i, d in enumerate(["google.com", "microsoftonline.com", "tek-up.de", "github.com", "wikipedia.org"]):
        add(t0 + 20 + i * 40, IP(src=CLIENT, dst="8.8.8.8") / UDP(sport=5000 + i, dport=53) / DNS(rd=1, qd=DNSQR(qname=d)))
    # scan de ports : 60 ports en ~6 s
    for i, port in enumerate(range(1, 61)):
        add(t0 + 300 + i * 0.1, IP(src=ATTACKER, dst=SERVER) / TCP(sport=44444, dport=port, flags="S"))
    # DGA : 8 domaines aléatoires en ~70 s
    alphabet = string.ascii_lowercase + string.digits
    for i in range(8):
        name = "".join(rng.choice(alphabet) for _ in range(rng.randint(20, 26))) + ".com"
        add(t0 + 400 + i * 9, IP(src=INFECTED, dst="8.8.8.8") / UDP(sport=6000 + i, dport=53) / DNS(rd=1, qd=DNSQR(qname=name)))
    pkts.sort(key=lambda p: p.time)
    wrpcap(str(path), pkts)


def generate(out_dir, year=2026, seed=42):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    write_authlog(out / "auth.log", year, seed)
    write_pcap(out / "capture.pcap", year, seed)
    return out / "capture.pcap", out / "auth.log"
