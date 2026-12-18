"""Faux serveur SOAR pour la démonstration de PyHunter.

Lance un petit serveur HTTP local qui joue le rôle d'un SOAR (Shuffle / TheHive).
Il reçoit les alertes envoyées par PyHunter via --webhook-url et les affiche.

Utilisation (dans un terminal à part, depuis le dossier du projet) :
    python demo_soar_server.py

Puis, dans un autre terminal :
    python -m pyhunter analyze --pcap labdata\\capture.pcap --auth labdata\\auth.log \\
        --year 2026 --offline --out report_lab \\
        --webhook-url http://127.0.0.1:5001/api/v1/alerts

Arrêter le serveur : Ctrl + C
"""
import json
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer

HOST, PORT = "127.0.0.1", 5001


class SoarHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw)
        except Exception:
            data = {}

        print("\n" + "=" * 64)
        print("  ALERTES RECUES PAR LE SOAR  —  %s" % datetime.now().strftime("%H:%M:%S"))
        print("=" * 64)
        print("  source     :", data.get("source"))
        print("  genere le  :", data.get("generated_at"))
        summary = data.get("summary", {})
        print("  resume     :", json.dumps(summary, ensure_ascii=False))
        print("  -" * 31)
        for a in data.get("alerts", []):
            print("   [%-8s] %-9s %-16s %s  (%s)"
                  % (a.get("rule_id"), a.get("severite"), a.get("src_ip"),
                     a.get("attack"), a.get("titre", "")))
            # ici, un vrai SOAR declencherait un playbook : bloquer l'IP, ouvrir un ticket, etc.
        print("=" * 64)
        print("  -> playbook de reponse declenche (simulation)\n")

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"status":"ok","received":true}')

    def log_message(self, *args):
        pass  # silence des logs HTTP bruts


if __name__ == "__main__":
    print("Faux SOAR en ecoute sur http://%s:%d/api/v1/alerts" % (HOST, PORT))
    print("En attente des alertes de PyHunter...  (Ctrl+C pour arreter)")
    try:
        HTTPServer((HOST, PORT), SoarHandler).serve_forever()
    except KeyboardInterrupt:
        print("\nServeur SOAR arrete.")
