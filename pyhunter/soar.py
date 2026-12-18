"""Envoi du rapport PyHunter vers un workflow SOAR (Shuffle, TheHive via webhook).

Réalise concrètement le « fil rouge » du module : PyHunter détecte et enrichit,
puis transmet ses alertes à un playbook de réponse (Projet 3) via un simple
webhook HTTP JSON, sans dépendance à un outil SOAR particulier.
"""


def build_payload(report):
    """Charge utile JSON envoyée au webhook (format générique Shuffle / TheHive)."""
    return {
        "source": "PyHunter",
        "generated_at": report["generated_at"],
        "summary": report["summary"],
        "alerts": [
            {
                "alert_id": a["alert_id"], "rule_id": a["rule_id"], "titre": a["titre"],
                "severite": a["severite"], "attack": a["attack"], "src_ip": a["src_ip"],
                "start": a["start_iso"], "end": a["end_iso"],
                "iocs": a["iocs"], "note": a["note"],
            }
            for a in report["alerts"]
        ],
    }


def send_webhook(report, url, timeout=5.0, session=None):
    """POST le rapport vers l'URL de webhook. Ne lève jamais d'exception :
    retourne toujours un statut exploitable, y compris si le SOAR est injoignable."""
    if session is None:
        import requests
        session = requests
    payload = build_payload(report)
    try:
        resp = session.post(url, json=payload, timeout=timeout)
    except Exception as exc:
        return {"sent": False, "status": "error", "detail": str(exc), "alerts_sent": 0}
    ok = 200 <= resp.status_code < 300
    return {"sent": ok, "status": "ok" if ok else "http_error",
            "http_code": resp.status_code, "alerts_sent": len(payload["alerts"]) if ok else 0}
