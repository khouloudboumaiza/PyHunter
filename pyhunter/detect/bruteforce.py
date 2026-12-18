"""Détection de brute force SSH / RDP (T1110)."""
METRIC = "echecs_auth"


def select(ev, rule):
    if ev["type"] != "auth_failure" or not ev["src_ip"]:
        return False
    if rule.get("source") and ev["source"] != rule["source"]:
        return False
    if rule.get("service") and ev["service"] != rule["service"]:
        return False
    return True


def metric(window, rule):
    return len(window)


def iocs(evidence, rule):
    return [{"type": "ip", "value": evidence[0]["src_ip"]}] if evidence else []


def annotate(alert, all_events, rule):
    """Si l'IP réussit à se connecter juste après, l'alerte devient critique."""
    for ev in all_events:
        if (ev["type"] == "auth_success" and ev["src_ip"] == alert["src_ip"]
                and alert["end"] <= ev["ts"] <= alert["end"] + 300):
            alert["note"] = ("Connexion réussie depuis la même IP après les échecs "
                             "(compromission possible, compte : %s)" % ev["user"])
            alert["severite"] = "critique"
            return
