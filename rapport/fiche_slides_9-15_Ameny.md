# PyHunter — Fiche d'explication des slides 9 à 15
### (pour bien comprendre et savoir quoi dire au jury)

> Chaque slide a 3 parties :
> **① Ce qu'il faut comprendre** (l'idée, en simple) ·
> **② Ce que tu dis au jury** (texte prêt, en français) ·
> **③ Questions probables + réponses**
>
> Rappel chiffres clés du projet : **2947 événements → 5 alertes → 2 incidents → 51 tests réussis.**
> Lab : Kali (attaquant `192.168.10.139`) · Ubuntu victime (`192.168.10.141`) · Windows (analyse).

---

## 🔗 Slide 9 — Corrélation & Kill Chain

**① Ce qu'il faut comprendre**
Après la détection, PyHunter a une liste d'alertes **séparées** (un scan, une force brute, du DNS...). Seules, elles noient l'analyste. La corrélation **raconte l'histoire** : on regroupe les alertes **par IP source** (= un incident par machine attaquante), puis on les **range dans l'ordre de la Kill Chain** (Reconnaissance → Accès → Commande & Contrôle). Si une machine traverse plusieurs phases, c'est une **compromission confirmée**, pas une simple tentative.

**② Ce que tu dis au jury**
« Une liste d'alertes isolées ne suffit pas : l'analyste est vite noyé. PyHunter regroupe les alertes **par IP source** — chaque groupe devient un **incident** — puis les ordonne selon la **Cyber Kill Chain**. Sur nos données, les cinq alertes forment **deux incidents**. L'hôte **192.168.10.139** réunit les trois phases : reconnaissance (le scan), accès (la force brute réussie), puis commande et contrôle (le DNS). PyHunter le marque **"kill chain complète"** : c'est une compromission. On passe de "cinq alertes techniques" à "une machine est compromise, voici le déroulé de l'attaque". »

**③ Questions probables**
- *Qu'est-ce qui sépare deux incidents ?* → L'**IP source** : chaque adresse attaquante forme son propre incident.
- *Pourquoi la Kill Chain et pas une simple liste ?* → L'**ordre** raconte l'intention : recon → accès → C2 = une attaque aboutie, pas des événements au hasard.

---

## 🎯 Slide 10 — MITRE ATT&CK Navigator

**① Ce qu'il faut comprendre**
MITRE ATT&CK est un **dictionnaire mondial** des techniques d'attaque : chaque technique a un code (ex : T1110 = force brute). PyHunter **étiquette** chaque détection avec son code MITRE, puis **exporte un fichier** (`navigator_layer.json`) qui se charge sur l'outil officiel **ATT&CK Navigator** : on voit la matrice des techniques, **colorée par sévérité**. C'est le langage commun des SOC.

**② Ce que tu dis au jury**
« Pour parler le même langage que les analystes du monde entier, PyHunter associe chaque détection à une technique **MITRE ATT&CK** : **T1110** pour la force brute, **T1046** pour la découverte de services (le scan), **T1568.002** pour la génération de domaines (le DGA). Il exporte ensuite un **calque au format officiel du MITRE ATT&CK Navigator**, coloré par sévérité — rouge pour critique, orange, jaune. C'est exactement l'outil qu'utilisent les SOC pour visualiser la couverture d'une attaque. »

**③ Questions probables**
- *C'est quoi MITRE ATT&CK ?* → Une base de connaissances standard des tactiques et techniques d'attaquants, organisée par phases.
- *Le Navigator, c'est vous qui l'avez codé ?* → Non, c'est l'outil **officiel** du MITRE ; nous produisons un fichier à son format standard, qu'il affiche directement.

---

## 🧠 Slide 11 — Machine Learning (Isolation Forest)

**① Ce qu'il faut comprendre**
En plus des règles (seuils fixes), PyHunter a un détecteur qui **apprend tout seul**. Pour chaque domaine DNS, il calcule **4 caractéristiques** : longueur, entropie (niveau d'aléatoire), proportion de chiffres, plus longue suite de consonnes. L'algorithme **Isolation Forest** isole les points atypiques : un domaine normal (google, youtube) ressemble aux autres, difficile à isoler ; un domaine de malware (`x7k9qz2mfp...`) est rare et bizarre, **facile à isoler → anomalie**. Avantage : **aucun seuil à régler à la main**.

> 🎓 Image simple : dans une classe où tout le monde mesure ~1m70 et une personne mesure 2m10, pas besoin de définir "grand" — l'intrus se repère tout seul. L'Isolation Forest fait pareil, mais sur les 4 caractéristiques du domaine.

**② Ce que tu dis au jury**
« En plus des règles, nous avons un détecteur par **apprentissage automatique**, un **Isolation Forest**. Au lieu d'un seuil d'entropie fixe, il **apprend la distribution** des domaines observés à partir de **quatre caractéristiques** — longueur, entropie, proportion de chiffres, et plus longue suite de consonnes — et **isole les anomalies**. Un domaine de malware est atypique, donc facile à isoler. Il retrouve le domaine malveillant **sans aucun réglage manuel**. Les deux approches sont **complémentaires** : la règle est explicable, le ML est adaptatif et détecte l'imprévu. »

**③ Questions probables**
- *Pourquoi Isolation Forest ?* → C'est **non supervisé** (pas de données étiquetées) et efficace pour détecter des **anomalies rares** noyées dans du trafic normal — exactement notre cas.
- *Et si scikit-learn n'est pas installé ?* → PyHunter **bascule automatiquement** sur une méthode plus simple (z-score sur l'entropie) : il reste fonctionnel sans dépendance obligatoire.
- *Résultat sur vos données ?* → Il a signalé **4 domaines anomalies**, sans seuil fixé à l'avance.

---

## 🚨 Slide 12 — Intégration SOAR

**① Ce qu'il faut comprendre**
Détecter ne suffit pas, il faut **réagir**. Un **SOAR** (Security Orchestration, Automation and Response) est la plateforme qui **automatise la réponse** : bloquer l'IP, ouvrir un ticket, notifier l'équipe. PyHunter **passe le relais** : il construit une **charge JSON** (source, résumé, liste des alertes avec IP, sévérité, MITRE, IOC) et l'envoie par **webhook** (un POST HTTP) au SOAR, via l'option `--webhook-url`. Testé avec un serveur local **et** avec un vrai SOAR, **Shuffle**. Important : si le SOAR est injoignable, **l'analyse ne plante pas**.

**② Ce que tu dis au jury**
« PyHunter ne s'arrête pas à la détection. Il construit une **charge utile JSON** et la transmet par **webhook** à un **SOAR** comme **Shuffle**, qui peut déclencher un **workflow de réponse** : blocage d'IP, ouverture de ticket, notification. Nous l'avons prouvé deux fois : avec un serveur local qui reçoit les cinq alertes, puis avec le vrai SOAR **Shuffle** qui les a bien reçues avec la mention *source : PyHunter*. Et si le SOAR est injoignable, l'envoi échoue proprement mais **le rapport reste produit** — l'envoi est en "best effort", jamais bloquant. »

**③ Questions probables**
- *Pourquoi un webhook et pas une intégration directe ?* → Pour rester **indépendant du produit** : un webhook JSON marche avec Shuffle, TheHive, n'importe quel SOAR.
- *Le playbook bloque vraiment l'IP ?* → PyHunter **transmet et déclenche** le workflow ; le blocage réel dépend de l'intégration pare-feu côté SOAR — c'est une perspective. On a prouvé la chaîne jusqu'à la réception.

---

## 📊 Slide 13 — Scénario & résultats

**① Ce qu'il faut comprendre**
C'est le récapitulatif : l'attaque jouée dans le lab, et ce que PyHunter en a tiré. **Ne pas confondre** : **2947 événements** = tous les paquets/lignes de log bruts ; **5 alertes** = ce que PyHunter a jugé suspect ; **2 incidents** = les alertes regroupées ; **51 tests** = la qualité du code.

**② Ce que tu dis au jury**
« Le scénario : un **scan de mille ports** en trois secondes ; une **force brute SSH** avec 55 puis 34 échecs ; une **connexion réussie** au compte labuser ; et **huit requêtes DNS à forte entropie**. Chaque phase a été détectée. Au total : **2947 événements analysés**, **5 alertes** regroupées en **2 incidents**, et **51 tests automatisés** réussis. »

> ⚠️ **Piège à éviter :** ne jamais dire "2947 alertes". 2947 = **événements** (données brutes). Les **alertes** sont **5**.

**③ Questions probables**
- *Différence entre événement et alerte ?* → Un événement = une donnée brute (un paquet, une ligne de log). Une alerte = un comportement suspect reconstruit à partir de plusieurs événements.
- *Pourquoi seulement 5 alertes pour 2947 événements ?* → C'est le but : **filtrer le bruit** et ne remonter que ce qui compte.

---

## ⚠️ Slide 14 — Limites & perspectives

**① Ce qu'il faut comprendre**
Montrer qu'on est **lucides** : on connaît les limites de notre travail. Ça rassure le jury (un bon ingénieur connaît les faiblesses de son outil) et ça ouvre sur la suite.

**② Ce que tu dis au jury**
« Soyons honnêtes sur les limites. D'abord, le scénario a été joué dans un **labo isolé** : il reste à confronter l'outil à du trafic réel, plus bruité. Ensuite, le détecteur DNS peut produire une **alerte en double**, car il voit le trafic dans les deux sens. Enfin, le ML génère **quelques faux positifs**. Nos perspectives : **distinguer l'émetteur du récepteur** DNS pour supprimer les doublons, **réduire les faux positifs**, **renforcer la détection SSH**, et **développer les playbooks** côté SOAR pour automatiser complètement la réponse. »

**③ Questions probables**
- *Pourquoi l'alerte DNS apparaît deux fois ?* → La capture enregistre le trafic **dans les deux sens** (requête et réponse) ; le moteur voit les deux IP. On compte le corriger en distinguant émetteur et récepteur.
- *Comment réduire les faux positifs du ML ?* → Plus de données d'entraînement et un ajustement du paramètre de contamination.

---

## ✅ Slide 15 — Conclusion

**① Ce qu'il faut comprendre**
Résumer la **chaîne complète** en une phrase et finir sur la **valeur** du projet : transformer des traces techniques éparpillées en information utile.

**② Ce que tu dis au jury**
« Pour conclure, PyHunter offre une **chaîne complète** : détection par **règles et par Machine Learning**, qualification, **corrélation en incidents**, étiquetage **MITRE ATT&CK**, et intégration **SOAR validée avec Shuffle** — le tout garanti par **51 tests automatisés**. En une phrase : **PyHunter transforme des traces techniques dispersées en informations exploitables pour comprendre et qualifier une cyberattaque.** Merci de votre attention, nous sommes prêtes à répondre à vos questions. »

**③ Questions probables**
- *Qu'est-ce qui distingue PyHunter d'un simple script ?* → La **chaîne complète** (détection → corrélation → MITRE → réponse SOAR) et la **qualité** (règles séparées du code, 51 tests, ML avec repli).
- *Ça remplace un SIEM ?* → Non, c'est un outil **léger et autonome** qui fonctionne **sans SIEM** ; il peut alimenter un SOAR en aval.

---

### 🎤 Conseils de présentation (pour Ameny)
- Parle **doucement**, ~30 secondes par slide.
- Sur chaque slide : dis **l'idée** d'abord, puis **le chiffre/la preuve**.
- Le piège n°1 du jury : **événements (2947) ≠ alertes (5)**. Ne jamais confondre.
- Si tu ne sais pas une réponse : reste calme, dis ce que tu sais, et renvoie à la slide concernée.
