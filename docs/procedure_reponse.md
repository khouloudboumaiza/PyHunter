# Procédure de réponse à incident (SOC) : compromission SSH par brute force

Référence : NIST SP 800-61r2. Incident réel observé en laboratoire le 15/11/2026.
Alertes sources : PyHunter (BF-001 critique, SC-001, DNS-001).

## 0. Résumé de l'incident

Le compte `labuser` de la machine 192.168.10.141 a été compromis par force brute SSH depuis
192.168.10.139, après un échec initial (34 tentatives) puis une seconde campagne réussie (55 tentatives,
connexion acceptée à 22:48:56 UTC le 15/11/2026). Un scan de 1000 ports a précédé cette seconde tentative.
Des requêtes DNS à forte entropie, compatibles avec un comportement de type DGA, ont été observées environ
5 minutes après la compromission.

## 1. Détection et analyse

1. Ouvrir `report_lab/report.html`, lire les alertes par ordre chronologique.
2. Confirmer dans les données brutes :
   - `auth.log` : 89 lignes `Failed password for labuser from 192.168.10.139`, puis une ligne
     `Accepted password for labuser from 192.168.10.139` à 22:48:56.
   - `capture.pcap` : 1000 paquets SYN vers 192.168.10.141 (22:53:21–22:53:24), puis 8 requêtes DNS
     (22:54:24–22:55:09).
3. Confirmer que l'IP 192.168.10.139 est bien le poste attaquant identifié (pas un scanner de
   vulnérabilités autorisé).
4. Qualifier la sévérité : **critique**, car une connexion a réellement réussi (pas seulement une
   tentative). Ouvrir un ticket d'incident avec les horodatages, IOC et captures ci-dessus en pièces
   jointes.

## 2. Confinement

- **Immédiat** : bloquer l'IP 192.168.10.139 au pare-feu de 192.168.10.141.
  ```bash
  sudo ufw deny from 192.168.10.139
  ```
- Isoler la machine 192.168.10.141 du reste du réseau (ici déjà en réseau host-only isolé ; en production,
  basculer sur un VLAN de quarantaine).
- **Verrouiller immédiatement le compte `labuser`** (compte confirmé compromis) :
  ```bash
  sudo passwd -l labuser
  ```
- Bloquer les 8 domaines DGA observés au niveau DNS/proxy, par précaution, même si VirusTotal ne les
  signale pas encore.
- Préserver les preuves avant toute autre action : copie de `/var/log/auth.log`, de la capture réseau, et
  horodatage de chaque action dans le journal d'incident.

## 3. Éradication

- Vérifier l'absence de persistance laissée par l'attaquant une fois connecté :
  ```bash
  cat /home/labuser/.ssh/authorized_keys   # clé SSH ajoutée ?
  crontab -l -u labuser                    # tâche cron ajoutée ?
  last labuser                             # autres connexions réussies de ce compte ?
  ```
- Supprimer tout artefact suspect trouvé (clé SSH non reconnue, tâche cron, fichier déposé).
- Changer le mot de passe du compte `labuser` par un mot de passe fort, ou passer à une authentification
  par clé uniquement.
- Corriger la cause racine : mot de passe faible facilement trouvé par dictionnaire en moins de 90
  tentatives.
- Durcir la configuration SSH : désactiver l'authentification par mot de passe
  (`PasswordAuthentication no`), installer `fail2ban`, restreindre l'accès SSH par IP/VPN.

## 4. Récupération

- Débloquer le compte `labuser` uniquement après réinitialisation du mot de passe (ou migration vers une
  clé SSH).
- Remettre la machine en service progressivement, avec surveillance renforcée : relancer PyHunter sur les
  nouveaux journaux pendant 7 à 14 jours pour confirmer l'absence de récidive.
- Valider le retour à la normale : plus d'échecs d'authentification suspects, trafic DNS cohérent avec
  l'usage habituel, aucune connexion depuis 192.168.10.139.

## 5. Post-incident (rapport de clôture)

| Élément | Détail |
|---|---|
| Cause racine | Mot de passe faible sur le compte `labuser`, absence de limitation des tentatives de connexion |
| Impact | Compromission d'un compte utilisateur standard ; aucune élévation de privilège observée dans ce labo |
| Durée de l'incident | Du premier échec (22:47:47) à la compromission confirmée (22:48:56), soit 69 secondes |
| Actions correctives | Durcissement SSH, `fail2ban`, authentification par clé, sensibilisation aux mots de passe forts |
| Leçon apprise | Un compte sans limitation de tentatives peut être compromis en moins de 100 essais avec une liste de mots de passe courte |
