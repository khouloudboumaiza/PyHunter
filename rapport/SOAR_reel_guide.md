# Connecter PyHunter à un vrai SOAR (Shuffle Cloud)

> Objectif : remplacer le faux serveur par un vrai SOAR qui reçoit les alertes de PyHunter.
> Durée : ~10 minutes. Aucune installation. Besoin d'Internet.

---

## Étape 1 — Créer un compte Shuffle
1. Va sur **https://shuffler.io/register**
2. Inscris-toi (email + mot de passe) et connecte-toi.

## Étape 2 — Créer un workflow
1. Clique sur **Workflows** (menu de gauche) → **New Workflow**.
2. Donne un nom : `PyHunter Alerts` → **Done**.
3. Tu arrives sur une page avec un canvas (zone de travail vide).

## Étape 3 — Ajouter le déclencheur Webhook
1. En haut, clique sur l'onglet **Triggers**.
2. **Glisse-dépose** le bloc **Webhook** sur le canvas.
3. Clique sur le bloc Webhook. Un panneau s'ouvre à droite.
4. **Copie l'URL du webhook** (elle ressemble à) :
   ```
   https://shuffler.io/api/v1/hooks/webhook_xxxxxxxx-xxxx-xxxx
   ```
5. Clique sur **Start** (le webhook passe en "running").
6. Clique sur **Save** (en haut à droite) pour enregistrer le workflow.

## Étape 4 — Envoyer les vraies alertes depuis PyHunter
Dans ton terminal (venv activé), colle la commande avec **ton** URL copiée :
```
python -m pyhunter analyze --pcap labdata\capture.pcap --auth labdata\auth.log --year 2026 --offline --out report_lab --webhook-url https://shuffler.io/api/v1/hooks/webhook_xxxxxxxx-xxxx-xxxx
```
Résultat attendu dans le terminal :
```
SOAR : 5 alerte(s) envoyée(s) à https://shuffler.io/...
```

## Étape 5 — Vérifier la réception dans Shuffle
1. Dans Shuffle, ouvre ton workflow.
2. En bas, onglet **Runs** (ou l'icône d'exécution) → tu vois une exécution récente.
3. Clique dessus → tu vois le **JSON reçu** : `source: PyHunter`, les 5 alertes, les IOC.
   → **Le vrai SOAR a bien reçu tes alertes.** ✅

## Étape 6 (bonus) — Déclencher une vraie réponse
1. Dans le workflow, onglet **Apps** → cherche **Email** (ou **Shuffle Tools**).
2. Glisse le bloc après le Webhook, relie-les (tire une flèche du Webhook vers l'app).
3. Configure l'action, par exemple **Send email** :
   - *Recipients* : ton email
   - *Subject* : `Alerte PyHunter : $exec.summary.alerts alertes`
   - *Body* : `Incident détecté sur $exec.alerts.0.src_ip`
   *(les `$exec...` récupèrent les champs du JSON envoyé par PyHunter)*
4. **Save**, puis relance la commande de l'étape 4.
   → Tu reçois un **email automatique** : c'est la réponse automatisée du SOAR.
   *(On peut remplacer "Email" par la création d'un ticket TheHive.)*

---

## À dire au jury
> « PyHunter envoie un webhook JSON standard. Je le branche sur un vrai SOAR, Shuffle,
> sans modifier une seule ligne de code — seule l'URL change. Shuffle reçoit les alertes
> et déclenche un playbook (ici un email ; en production, blocage d'IP ou ticket TheHive). »

## Sécurité / plan B
- **Teste tout la veille** : compte créé, webhook en "running", commande qui marche.
- **Garde `demo_soar_server.py` prêt** : si l'Internet ou Shuffle tombe pendant la
  soutenance, tu fais la démo avec le faux serveur (même résultat visible).
- Ne mets jamais de vraies données ni de vraie clé dans le workflow public.
