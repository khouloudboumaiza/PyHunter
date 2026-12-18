"""Correspondance MITRE ATT&CK (sous-ensemble utilisé par les règles)."""

TECHNIQUES = {
    "T1046": ("Network Service Discovery", "Discovery"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1110.001": ("Brute Force: Password Guessing", "Credential Access"),
    "T1568.002": ("Dynamic Resolution: Domain Generation Algorithms", "Command and Control"),
    "T1071.004": ("Application Layer Protocol: DNS", "Command and Control"),
}


def describe(technique_id):
    name, tactic = TECHNIQUES.get(technique_id, ("Technique inconnue", "?"))
    return {"id": technique_id, "name": name, "tactic": tactic,
            "url": "https://attack.mitre.org/techniques/" + technique_id.replace(".", "/") + "/"}
