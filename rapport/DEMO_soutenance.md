# PyHunter — Guide de démonstration (soutenance)

> But : montrer le projet qui tourne, en ~7 minutes.
> Tout se fait depuis le dossier du projet, dans PowerShell.

## Préparation (avant de commencer)
Ouvre **2 terminaux** PowerShell dans le dossier du projet :
```
cd C:\Users\PC\Desktop\cyberops\pyhunter-project
.venv\Scripts\activate
```
(tu dois voir `(.venv)` au début de la ligne)

> Première fois ? installe les dépendances : `pip install -r requirements.txt`

Le 2e terminal ne sert qu'à l'étape SOAR. Laisse-le prêt.

---

## Pitch de départ (15 secondes, à dire)
> « PyHunter analyse une capture réseau et des journaux d'authentification, **sans SIEM**,
> pour détecter une attaque, la **corréler en incident** le long de la kill chain, la
> qualifier (MITRE ATT&CK) et produire un rapport — avec en plus un détecteur par
> **apprentissage automatique**, un export **ATT&CK Navigator** et l'envoi des alertes
> à un **SOAR**. Les données viennent d'un labo isolé à 2 VMs — aucune donnée réelle. »

---

## Étape 1 — Les tests passent (qualité du code)
```
python -m pytest -q
```
**Ce qui s'affiche :** `51 passed`.
**À dire :** « 51 tests automatisés valident chaque composant : détection, corrélation,
ML, enrichissement, SOAR et export Navigator. »

---

## Étape 2 — Analyse des traces réelles du labo (le cœur)
```
python -m pyhunter analyze --pcap labdata\capture.pcap --auth labdata\auth.log --year 2026 --offline --out report_lab
```
**Ce qui s'affiche :**
- `2947 événements, 4 règles, 5 alertes` + un **tableau coloré** par sévérité ;
- un bloc **« Incidents corrélés »** : l'hôte `192.168.10.139` est signalé avec la mention
  **KILL CHAIN COMPLÈTE** (Reconnaissance → Exploitation → Commande & Contrôle).

**À dire :** « Au lieu d'alertes isolées, PyHunter les regroupe par hôte et reconstruit
l'histoire de l'attaque : l'IP attaquante enchaîne scan, force brute réussie, puis C2 —
c'est une compromission complète. »

---

## Étape 3 — Le rapport HTML (très visuel)
```
start report_lab\report.html
```
**À montrer :**
- en haut, le **donut** des sévérités + les cartes (5 alertes, 2 incidents, 9 IOC) ;
- la section **« Incidents corrélés »** avec la timeline kill-chain en pastilles ;
- la chronologie, le détail des preuves, l'enrichissement IOC et la table MITRE ATT&CK.

**Note (si on demande pourquoi VirusTotal = 0) :** « Ce sont des domaines DGA générés
en labo, jamais vus sur Internet — donc inconnus de VirusTotal. Ça confirme qu'aucune
donnée réelle n'a été utilisée. »

---

## Étape 4 — Export MITRE ATT&CK Navigator (effet "SOC pro")
Le fichier `report_lab\navigator_layer.json` est généré automatiquement.
1. Va sur **https://mitre-attack.github.io/attack-navigator/**
2. **Open Existing Layer → Upload from local** → choisis `report_lab\navigator_layer.json`
3. La matrice ATT&CK s'affiche avec les techniques détectées **colorées par sévérité**
   (T1110 en rouge = critique, T1568.002 en orange, T1046 en jaune).

**À dire :** « PyHunter exporte ses détections au format standard du MITRE ATT&CK
Navigator — l'outil qu'utilisent les SOC pour visualiser la couverture d'une attaque. »

> Pas d'Internet pendant la soutenance ? montre le fichier `navigator_layer.json` et
> explique qu'il se charge sur le Navigator officiel.

---

## Étape 5 — Détection par apprentissage automatique (ML)
```
python -m pyhunter analyze --pcap labdata\capture.pcap --auth labdata\auth.log --year 2026 --offline --rules rules_extra --out report_ml_lab
```
**Ce qui s'affiche :** 2 alertes `DNS-ML-001` (méthode Isolation Forest).
**À dire :** « Au lieu d'un seuil d'entropie fixe, ce détecteur **apprend** la distribution
des domaines et isole les anomalies — il retrouve le domaine DGA sans réglage manuel. »

---

## Étape 6 — Intégration SOAR (2 terminaux)
**Terminal 2** — lance le faux SOAR :
```
python demo_soar_server.py
```
**Terminal 1** — relance l'analyse en envoyant les alertes au SOAR :
```
python -m pyhunter analyze --pcap labdata\capture.pcap --auth labdata\auth.log --year 2026 --offline --out report_lab --webhook-url http://127.0.0.1:5001/api/v1/alerts
```
**Ce qui s'affiche :**
- Terminal 1 : `SOAR : 5 alerte(s) envoyée(s) à ...`
- Terminal 2 : les 5 alertes reçues + « playbook de réponse déclenché ».

**À dire :** « PyHunter transmet ses alertes à un SOAR (Shuffle / TheHive) via un webhook,
pour déclencher la réponse. Et si le SOAR est injoignable, l'analyse ne plante pas. »

Arrête le serveur avec **Ctrl + C**.

---

## Questions probables du jury (réponses courtes)
- **Corrélation en incident ?** → on regroupe les alertes par IP source et on les ordonne
  le long de la kill chain ; 3 phases = compromission complète.
- **Pourquoi des règles YAML ?** → séparer la détection du code ; changer un seuil = éditer
  un fichier.
- **Pourquoi le ML en plus de DNS-001 ?** → DNS-001 = seuil fixe, explicable ;
  ML = adaptatif, sans réglage. Complémentaires.
- **BF-001 critique vs haute ?** → critique si une connexion réussie suit les échecs
  depuis la même IP (compromission confirmée).
- **VirusTotal renvoie 0 ?** → domaines DGA de labo, inconnus d'Internet.

---

## Si quelque chose ne marche pas
- `ModuleNotFoundError` → `pip install -r requirements.txt` (venv activé).
- `(.venv)` absent → relance `.venv\Scripts\activate`.
- Port 5001 déjà pris → change le port dans `demo_soar_server.py` **et** dans l'URL.
