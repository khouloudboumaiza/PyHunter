# PyHunter

Outil en ligne de commande qui analyse un **PCAP** et des **journaux d'authentification** (auth.log, EVTX)
d'une machine compromise **en laboratoire**, sans SIEM, pour détecter l'attaque, la qualifier (sévérité,
MITRE ATT&CK, Kill Chain) et la documenter (rapport HTML + JSON).

```
Ingestion -> Normalisation -> Détection (règles YAML + ML) -> Corrélation en incidents
          -> Enrichissement (VirusTotal + cache) -> Rapport (HTML/JSON + ATT&CK Navigator) -> SOAR
```

**Points forts :** 4 règles YAML + un détecteur par apprentissage automatique (Isolation Forest),
corrélation des alertes en **incidents** le long de la kill chain, export **MITRE ATT&CK Navigator**,
enrichissement VirusTotal (cache + hors ligne), envoi des alertes à un **SOAR** (webhook), CLI enrichie
(`rich`) et **51 tests** automatisés.

## 1. Installation

Prérequis : Python 3.10+ (3.11 recommandé). Sous Windows, installer **Npcap** n'est utile que pour
*capturer* du trafic ; la lecture de fichiers .pcap n'en a pas besoin.

```bash
python -m venv .venv
# Windows (PowerShell) : .venv\Scripts\Activate.ps1      Linux/Mac : source .venv/bin/activate
pip install -r requirements.txt
pip install -e .          # optionnel : installe la commande `pyhunter`
```

Sans `pip install -e .`, remplacez `pyhunter` par `python -m pyhunter` dans toutes les commandes.

## 2. Lancer (démo en 3 commandes)

```bash
python -m pyhunter gen-data --out data              # 1) génère auth.log + capture.pcap synthétiques
python -m pyhunter analyze --pcap data/capture.pcap --auth data/auth.log --year 2026 --offline --out report
# 2) ouvrir report/report.html dans le navigateur
```

Résultat attendu : 3 alertes
`SC-001` scan de ports (T1046), `BF-001` brute force SSH critique car suivi d'une connexion réussie (T1110),
`DNS-001` DNS à forte entropie (T1568.002).

> `--year 2026` : les lignes syslog n'ont pas d'année. Les données générées utilisent 2026.

### Options de `analyze`

| Option | Rôle |
|---|---|
| `--pcap`, `--auth`, `--evtx` | Sources (au moins une) |
| `--rules` | Dossier ou fichier YAML (défaut : `rules/`) |
| `--out` | Dossier du rapport (défaut : `report/`) |
| `--year` | Année de l'auth.log |
| `--offline` | Enrichissement depuis le cache uniquement, aucun appel réseau |
| `--cache` | Fichier SQLite du cache (défaut : `.pyhunter_cache.sqlite`) |
| `--vt-delay` | Délai entre deux appels VirusTotal (15 s pour le plan gratuit) |

## 3. Enrichissement VirusTotal

```bash
# Linux/Mac
export VT_API_KEY="votre_cle"
# Windows PowerShell
$env:VT_API_KEY="votre_cle"

python -m pyhunter analyze --pcap data/capture.pcap --auth data/auth.log --year 2026 --out report
```

- La clé n'est **jamais** dans le code : variable d'environnement `VT_API_KEY`.
- Les IP privées (10.x, 192.168.x...) ne sont pas envoyées à VirusTotal.
- Les domaines DGA synthétiques seront « inconnus de VirusTotal » : c'est normal.
- 2e exécution : les réponses viennent du cache. `--offline` interdit tout appel réseau.

## 4. Tests

```bash
python -m pytest -v
```

51 tests : une détection positive et une négative par règle, la fenêtre de temps, le chargement des règles,
le détecteur ML, la corrélation en incidents, l'export Navigator, le cache / mode hors ligne / erreurs API
(API simulée, aucun accès réseau), l'envoi SOAR, les lecteurs de logs, et un test de bout en bout.

## 5. Écrire une règle YAML

```yaml
- id: BF-001
  titre: Brute force SSH
  detecteur: bruteforce        # bruteforce | scan | dns
  source: auth.log             # auth.log | evtx | pcap
  condition: echecs_auth >= 10 # métrique imposée par le détecteur
  fenetre: 60s                 # s, m ou h
  severite: haute              # faible | moyenne | haute | critique
  attack: T1110
  killchain: Exploitation
```

| Détecteur | Métrique | Paramètres optionnels |
|---|---|---|
| `bruteforce` | `echecs_auth` | `service` (ssh, rdp) |
| `scan` | `ports_distincts` | - |
| `dns` | `domaines_suspects` | `entropie_min` (3.7), `longueur_min` (16) |

Modifier un seuil = modifier un YAML, sans toucher au code. Ajoutez un détecteur en créant un module dans
`pyhunter/detect/` (fonctions `select`, `metric`, `iocs`, `annotate`) et en l'enregistrant dans `DETECTORS`
(`engine.py`).

## 6. Utiliser vos propres données de labo

- PCAP : capturez avec Wireshark pendant un `nmap -sS` entre deux VM isolées.
- auth.log : copiez `/var/log/auth.log` de la VM cible après un `hydra` de labo.
- EVTX : exportez le journal Sécurité d'une VM Windows de test (événements 4625/4624).

**Contrainte du sujet : uniquement des données synthétiques ou de laboratoire, aucun trafic réel.**

## 7. Structure

```
pyhunter/  cli.py  normalize.py  attack.py  datagen.py  soar.py
  ingest/  pcap_reader.py  authlog_reader.py  evtx_reader.py
  detect/  engine.py  scan.py  bruteforce.py  dns.py  dns_ml.py
  enrich/  virustotal.py  cache.py
  report/  json_report.py  html.py  navigator.py  incidents.py  templates/report.html.j2
rules/        bruteforce.yaml  scan.yaml  dns.yaml       (4 règles : BF-001, BF-002, SC-001, DNS-001)
rules_extra/  dns_ml.yaml                                (détecteur ML : DNS-ML-001)
data/   auth.log  capture.pcap      (synthétiques)
tests/  docs/  rapport/
```

## 8. Limites connues

- Les lignes auth.log n'ont pas d'année et sont lues en UTC.
- Seuls les paquets TCP SYN et les requêtes DNS UDP sont extraits du PCAP.
- L'entropie DNS peut produire des faux positifs sur des domaines légitimes très longs : ajustez `entropie_min`.
