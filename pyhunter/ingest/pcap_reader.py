"""Lecture d'un PCAP avec scapy : SYN TCP et requêtes DNS."""
from pyhunter.normalize import make_event


def read_pcap(path):
    from scapy.layers.dns import DNS, DNSQR
    from scapy.layers.inet import IP, TCP
    from scapy.utils import PcapReader

    events = []
    with PcapReader(path) as reader:
        for pkt in reader:
            if not pkt.haslayer(IP):
                continue
            ip = pkt[IP]
            ts = float(pkt.time)
            if pkt.haslayer(TCP) and int(pkt[TCP].flags) == 0x02:  # SYN seul
                events.append(make_event(ts, "tcp_syn", "pcap", src_ip=ip.src, dst_ip=ip.dst,
                                         dst_port=int(pkt[TCP].dport), proto="tcp"))
            elif pkt.haslayer(DNS) and pkt.haslayer(DNSQR) and pkt[DNS].qr == 0:
                qname = pkt[DNSQR].qname
                if isinstance(qname, bytes):
                    qname = qname.decode("utf-8", "replace")
                events.append(make_event(ts, "dns_query", "pcap", src_ip=ip.src, dst_ip=ip.dst,
                                         dst_port=53, proto="udp", domain=qname.rstrip(".").lower()))
    return events
