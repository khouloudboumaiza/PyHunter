from pyhunter.normalize import make_event, normalize

T0 = 1_700_000_000.0


def failures(n, step, ip="10.0.0.66", source="auth.log", service="ssh"):
    return [make_event(T0 + i * step, "auth_failure", source, src_ip=ip, user="root", service=service)
            for i in range(n)]


def syns(n, step, ip="10.0.0.66", same_port=False):
    return [make_event(T0 + i * step, "tcp_syn", "pcap", src_ip=ip, dst_ip="10.0.0.9",
                       dst_port=443 if same_port else 1 + i) for i in range(n)]


def dns(domains, step=5, ip="10.0.0.30"):
    return [make_event(T0 + i * step, "dns_query", "pcap", src_ip=ip, dst_ip="8.8.8.8", domain=d)
            for i, d in enumerate(domains)]


def ev(*lists):
    return normalize([e for lst in lists for e in lst])
