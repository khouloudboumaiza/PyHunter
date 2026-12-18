# Rapport d'analyse : PyHunter

**Module CyberOps · ING-5-SSIR-S9-P3 · 2026-2027**
Auteur : Khouloud Boumaiza · Date : 16/11/2026

## 1. Contexte et périmètre

Labo réalisé avec deux machines virtuelles isolées (réseau host-only, sans accès Internet) :

| Rôle | IP | Machine |
|---|---|---|
| Attaquant | 192.168.10.139 | Kali Linux (nmap, hydra, dig) |
| Victime | 192.168.10.141 | Ubuntu Server (OpenSSH) |

Outils utilisés : `tcpdump` (capture réseau sur la victime), `nmap`, `hydra`, `dig` (sur l'attaquant),
PyHunter (analyse). Aucune donnée réelle n'a été utilisée ; le trafic a été généré volontairement dans un
environnement de laboratoire fermé.

## 2. Scénario d'attaque et Kill Chain

| Phase Kill Chain | Observation | Règle | ATT&CK |
|---|---|---|---|
| Exploitation (tentative 1) | 34 échecs SSH en 29 s, sans succès | BF-001 (haute) | T1110 |
| Reconnaissance | Scan de 1000 ports TCP en 3 s | SC-001 (moyenne) | T1046 |
| Exploitation (tentative 2, réussie) | 55 échecs puis connexion réussie au compte `labuser` | BF-001 (critique) | T1110 |
| Command & Control | 8 requêtes DNS à forte entropie en 45 s | DNS-001 (haute, x2) | T1568.002 |

> Dans ce labo, la reconnaissance (scan) a été exécutée après la première tentative de brute force, pour
> des raisons pratiques de manipulation. Dans un scénario réel, l'ordre naturel serait reconnaissance →
> exploitation → C2, ce qui reste observable dans les deux tentatives de brute force ci-dessus.

## 3. Chronologie détaillée (UTC, 15/11/2026)

| Heure | Événement | Détail |
|---|---|---|
| 22:47:47 – 22:48:56 | **Brute force SSH (1ère tentative)** | 55 échecs depuis 192.168.10.139 sur le compte `labuser` |
| 22:48:56 | **Connexion SSH réussie** | Compte `labuser` compromis depuis 192.168.10.139 → alerte élevée à **critique** |
| 22:53:21 – 22:53:24 | **Scan de ports TCP** | 1000 ports scannés (nmap -sS -p 1-1000) sur 192.168.10.141 |
| 22:53:26 – 22:53:55 | **Brute force SSH (2ème tentative)** | 34 échecs supplémentaires depuis 192.168.10.139 |
| 22:54:24 – 22:55:09 | **Requêtes DNS à forte entropie** | 8 domaines générés aléatoirement (DGA), résolus par 192.168.10.141 vers/depuis 192.168.10.139 |

## 4. Méthode de détection

Les événements sont extraits du PCAP (paquets TCP SYN, requêtes DNS) et du journal `auth.log`
(format ISO 8601 de rsyslog : `2026-11-15T22:47:47.314545+00:00 ...`), normalisés dans un schéma commun,
puis évalués par une fenêtre glissante par IP source :

- **BF-001** : ≥ 10 échecs d'authentification en 60 s.
- **SC-001** : ≥ 15 ports TCP distincts contactés en 10 s.
- **DNS-001** : ≥ 3 domaines à forte entropie de Shannon (≥ 3.7, longueur ≥ 16) en 300 s.

La sévérité de BF-001 est automatiquement relevée à **critique** lorsqu'une connexion réussie suit les
échecs depuis la même IP (voir alerte du 22:47:47 : passage de « haute » à « critique » après détection
d'une connexion réussie au compte `labuser`).

## 5. Enrichissement des IOC

| IOC | Type | Verdict VirusTotal | Source |
|---|---|---|---|
| 192.168.10.139 | IP | Non interrogée (adresse privée) | — |
| 8 domaines DGA (ex. `wwaozs078k9ag6xvwen00s.com`) | domaine | Inconnu de VirusTotal | API puis cache |

Les 8 domaines générés aléatoirement ne sont pas référencés par VirusTotal, ce qui est attendu : ils sont
nouvellement créés par le script de simulation et n'ont jamais été observés sur Internet. La seconde
exécution de PyHunter a confirmé que ces résultats proviennent du cache local, sans nouvel appel réseau.

## 6. Évaluation

- **Vrais positifs** : 5 alertes générées sur 5 attendues (scan, 2x brute force, 2x DNS).
- **Faux positif identifié** : l'alerte DNS-001 apparaît deux fois (sources 192.168.10.139 et 192.168.10.141).
  Cela s'explique par la capture bidirectionnelle du trafic DNS : chaque requête et sa réponse associée
  apparaissent avec les deux IP comme « source » selon le sens du paquet, alors qu'une seule machine
  (192.168.10.139, le poste attaquant) est réellement à l'origine des requêtes DGA. **Limite identifiée** :
  le détecteur DNS ne distingue pas encore le rôle (client/serveur) dans l'échange.
- **Résultat de la suite de tests** : 33 tests automatisés (pytest), tous passés, couvrant chaque règle de
  détection (cas positif et cas négatif), le format de log ISO 8601, le cache VirusTotal et le mode hors
  ligne.

## 7. Lien avec NIST SP 800-61r2

- **Préparation** : règles de détection écrites et testées en amont (YAML, pytest).
- **Détection et analyse** : réalisées par PyHunter (ce rapport).
- **Confinement / éradication / récupération** : voir `procedure_reponse.md`.
- **Activités post-incident** : leçons apprises ci-dessous.

## 8. Leçons apprises et améliorations possibles

- Le compte `labuser` a été compromis en 55 tentatives sur un mot de passe faible : nécessité d'une
  politique de mot de passe forte et/ou d'une authentification par clé SSH.
- Absence de verrouillage de compte (`fail2ban` ou équivalent) après plusieurs échecs consécutifs.
- Amélioration du détecteur DNS : distinguer la direction des paquets (requête émise vs réponse reçue)
  pour éviter la double alerte observée.
- Ajout possible d'une règle de détection de reconnaissance combinée (scan suivi de brute force sur la
  même IP, dans une fenêtre de temps donnée) pour corréler les deux phases automatiquement.
