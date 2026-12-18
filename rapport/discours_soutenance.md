# PyHunter — Discours de soutenance (16 slides)

> Durée visée : 8–10 min. Parle lentement, regarde le jury, ne lis pas mot à mot.
> Le texte en français = ce que tu dis. La ligne 👉 = l'idée en derja (pour toi).

---

## Slide 1 — Page de garde
« Bonjour. Je suis Khouloud Boumaiza, et avec Ameny Dhaoudy nous vous présentons notre projet
CyberOps : **PyHunter**, un outil intelligent de détection de menaces réseau et d'analyse
d'incidents. Notre idée tient en une phrase : transformer les données en sécurité. »
👉 t3arraf b rou7ek w bel projet f jomla.

## Slide 2 — Plan
« Voici le plan. D'abord le contexte et la problématique ; ensuite PyHunter et son architecture ;
puis les modules de détection, la corrélation des incidents, MITRE ATT&CK, le Machine Learning et
le SOAR ; et enfin les résultats et la conclusion. »
👉 9ol el plan bserعa، ما تطoّlش.

## Slide 3 — Contexte & Problématique
« Aujourd'hui, une cyberattaque laisse plusieurs traces, réparties entre le trafic réseau et les
journaux système. Le problème, c'est que ces alertes isolées sont difficiles à interpréter :
l'analyste doit reconstituer le déroulement de l'attaque et évaluer sa gravité. Notre problématique
est donc : **comment analyser automatiquement ces traces pour détecter, qualifier et documenter une
attaque, sans dépendre d'un SIEM ?** »
👉 el attaque tخلّي traces mبعثرين، w el alertes wa7edhom s3ib tefhemhom.

## Slide 4 — Présentation de PyHunter
« PyHunter est un outil en ligne de commande écrit en Python. Il analyse une capture réseau PCAP et
les journaux d'authentification. Il détecte les comportements suspects, qualifie les alertes par
sévérité, les associe aux techniques MITRE ATT&CK, les corrèle en incidents, génère des rapports,
et transmet les alertes vers un SOAR. Il se place donc entre la collecte des preuves et la réponse. »
👉 PyHunter = outil Python ya7lel pcap+logs، yekchef، y9ayyem، w yeb3ath lel réponse.

## Slide 5 — Architecture du laboratoire
« Pour tester sans aucune donnée réelle, nous avons construit un laboratoire isolé à trois machines :
Kali Linux comme attaquant, un serveur Ubuntu comme victime, et un poste Windows pour l'analyse avec
PyHunter. Tout se passe sur un réseau Host-Only, sans accès à Internet. »
👉 labo m3zoul، 2 VM + poste analyse، 7atta données réelles.

## Slide 6 — Architecture technique (pipeline)
« Voici l'architecture. À gauche, les entrées : le PCAP, le fichier auth.log et les journaux Windows.
Au centre, PyHunter, qui enchaîne l'ingestion, la normalisation, la détection par règles et Machine
Learning, la corrélation en incidents, et l'enrichissement. À droite, les sorties : un rapport
HTML/JSON, un export MITRE ATT&CK Navigator, et l'envoi au SOAR. Chaque étape alimente la suivante. »
👉 entrées → PyHunter → sorties، kol étape t3addi lel li ba3dha.

## Slide 7 — Module de détection (règles YAML)
« La détection repose sur des règles écrites en YAML, séparées du code et chargées au démarrage.
Nous avons quatre règles : BF-001 pour la force brute SSH, BF-002 pour le RDP, SC-001 pour le scan de
ports, et DNS-001 pour les requêtes DNS à forte entropie. Chaque règle a une condition, une fenêtre de
temps, une source et une technique MITRE. Point important : BF-001 passe automatiquement en sévérité
**critique** si une connexion réussie suit les échecs — cela veut dire que le compte a été compromis. »
👉 règles YAML monfaslin 3la el code؛ BF-001 ywalli critique ki famma connexion réussie.

## Slide 8 — Enrichissement des IOC
« Pour chaque indicateur de compromission, PyHunter interroge l'API VirusTotal pour obtenir sa
réputation, puis stocke le résultat dans un cache SQLite, ce qui permet de fonctionner même hors ligne.
Les adresses IP privées ne sont jamais envoyées, par respect de la confidentialité. »
👉 kol IOC yetsa2al 3lih VirusTotal، m3a cache + offline؛ IP privées ma tetbaathech.

## Slide 9 — Corrélation & Kill Chain
« Une liste d'alertes isolées ne suffit pas. PyHunter regroupe les alertes par adresse IP source et
les ordonne selon les phases de la Kill Chain, pour reconstruire l'histoire de l'attaque. Sur notre
laboratoire, les cinq alertes ont été corrélées en deux incidents. L'hôte 192.168.10.139 présente une
**kill chain complète** — reconnaissance, accès, puis commande et contrôle — donc une compromission. »
👉 yjammaa el alertes b hôte 3la toul el kill chain → incident؛ el attaquant 3andou kill chain complète.

## Slide 10 — MITRE ATT&CK Navigator
« MITRE ATT&CK est le référentiel standard des techniques d'attaque. PyHunter associe chaque détection
à une technique : T1110 pour la force brute, T1046 pour la découverte de services, T1568.002 pour les
algorithmes de génération de domaines. Il exporte même un calque au format officiel du MITRE ATT&CK
Navigator, où les techniques détectées apparaissent colorées selon leur sévérité. »
👉 kol détection marbouta b technique MITRE؛ export lel Navigator officiel.

## Slide 11 — Machine Learning (Isolation Forest)
« En plus des règles, nous avons ajouté un détecteur par Machine Learning, basé sur l'algorithme
Isolation Forest. Au lieu d'un seuil fixe, il apprend la distribution des domaines et isole ceux qui
sont statistiquement anormaux, à partir de quatre caractéristiques : la longueur, l'entropie, la
proportion de chiffres, et la plus longue suite de consonnes. Il retrouve le domaine malveillant sans
aucun seuil réglé à la main. Les deux approches sont complémentaires. »
👉 ML yet3allem w ylawwej el anomalies bla seuil fixe؛ complémentaire m3a el règle.

## Slide 12 — Intégration SOAR (Shuffle)
« PyHunter ne s'arrête pas à la détection. Il construit une charge utile JSON et la transmet, par
webhook HTTP, à une plateforme SOAR comme Shuffle. Le SOAR reçoit les alertes et peut déclencher un
workflow de réponse. Il faut distinguer la transmission des alertes de l'exécution réelle du
confinement ; les réponses envisagées sont le blocage d'IP, l'ouverture de ticket et la notification. »
👉 yeb3ath el alertes lel SOAR (Shuffle) b webhook؛ el SOAR yebda el réponse.

## Slide 13 — Scénario & résultats
« Voici le scénario exécuté : une reconnaissance par scan de mille ports en trois secondes ; une force
brute SSH de cinquante-cinq puis trente-quatre échecs ; une connexion réussie au compte labuser ; et
huit requêtes DNS à forte entropie pour la commande et contrôle. Chaque phase a bien été détectée. Au
total : 2947 événements analysés, 5 alertes corrélées en 2 incidents, et 51 tests automatisés réussis. »
👉 el scénario kámel t'kachef؛ 2947 événements، 5 alertes، 51 tests. (ما تخلّطش événements m3a alertes !)

## Slide 14 — Limites & perspectives
« Nous restons honnêtes sur les limites : le scénario a été testé en laboratoire isolé ; le détecteur
DNS peut produire une alerte en double ; et le Machine Learning génère quelques faux positifs. Comme
perspectives : mieux distinguer l'émetteur et le récepteur DNS, réduire les faux positifs, renforcer la
sécurité SSH, et développer les playbooks de réponse SOAR. »
👉 limites: labo، double alerte DNS، faux positifs؛ perspectives: ta7sinat.

## Slide 15 — Conclusion
« En conclusion, PyHunter offre une chaîne complète : détection par règles et par Machine Learning,
qualification par sévérité, corrélation en incidents, intégration MITRE ATT&CK, intégration SOAR
validée avec Shuffle, et une suite de 51 tests automatisés. Pour résumer : **PyHunter transforme des
traces techniques dispersées en informations exploitables pour comprendre et qualifier une
cyberattaque.** »
👉 récap el apports + el jomla el 9awiya.

## Slide 16 — Merci
« Merci pour votre attention. Nous sommes prêts à répondre à vos questions. »
👉 chokr + questions.

---

## Questions probables du jury (réponses courtes)
- **Pourquoi sans SIEM ?** → montrer qu'on peut détecter et corréler avec un outil léger, en Python.
- **Pourquoi le ML en plus des règles ?** → la règle a un seuil fixe (contournable) ; le ML est
  adaptatif, sans réglage. Ils sont complémentaires.
- **BF-001 critique vs haute ?** → critique si une connexion réussie suit les échecs (compte compromis).
- **VirusTotal renvoie 0 ?** → ce sont des domaines DGA de laboratoire, jamais vus sur Internet, donc
  inconnus de VirusTotal — ça prouve qu'aucune donnée réelle n'a été utilisée.
- **Le SOAR marche vraiment ?** → oui, testé avec Shuffle : les 5 alertes arrivent dans le workflow.
- **Différence événements / alertes ?** → 2947 = tous les événements analysés ; 5 = seulement les
  alertes retenues après détection.

## Conseils de présentation
- Parle doucement, respire. Chaque slide ≈ 30–40 secondes.
- Tu fais l'intro + slides 1–8 ; Ameny fait 9–16 (ou partagez autrement).
- Finis par la phrase forte de la conclusion avant « Merci ».
- Garde le `demo_soar_server.py` et le labo prêts si le jury demande une démo.
