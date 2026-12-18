"""Détection de scan de ports (T1046) : SYN vers N ports distincts."""
METRIC = "ports_distincts"


def select(ev, rule):
    return ev["type"] == "tcp_syn" and bool(ev["src_ip"]) and ev["dst_port"] is not None


def metric(window, rule):
    return len({(e["dst_ip"], e["dst_port"]) for e in window})


def iocs(evidence, rule):
    return [{"type": "ip", "value": evidence[0]["src_ip"]}] if evidence else []


def annotate(alert, all_events, rule):
    pass
