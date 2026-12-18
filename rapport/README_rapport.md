# Rapport PyHunter — version mise à jour

Ce dossier contient le rapport **mis à jour**, qui ajoute au rapport initial les 3 fonctionnalités
développées après sa première rédaction :

1. **Détection par apprentissage automatique** (Isolation Forest, règle `DNS-ML-001`) — section 6
2. **Intégration SOAR** (webhook HTTP JSON) — section 7
3. **Interface CLI enrichie** (`rich`, tableau coloré) — section 4.3

Et met à jour les chiffres : **4 règles** (BF-001, BF-002, SC-001, DNS-001), **41 tests** automatisés.

## Fichiers

| Fichier | Rôle |
|---|---|
| `rapport_pyhunter.pdf` | Le rapport final compilé (16 pages) — **c'est celui à rendre** |
| `rapport_pyhunter.tex` | La source LaTeX, si tu veux modifier quoi que ce soit |
| `figures/` | Toutes les images utilisées (captures du labo + sorties réelles) |

## Comment recompiler (si tu modifies le .tex)

**Option 1 — Overleaf (le plus simple)**
1. Va sur overleaf.com → New Project → Upload Project
2. Zippe ce dossier (`rapport_pyhunter.tex` + `figures/`) et téléverse-le
3. Compilateur : **pdfLaTeX**. Clique sur *Recompile*.

**Option 2 — en local** (si LaTeX est installé)
```bash
pdflatex rapport_pyhunter.tex
pdflatex rapport_pyhunter.tex   # 2 fois, pour la table des matières
```

## À savoir

- Les figures 1 à 14 (captures du labo) proviennent de ton rapport initial.
- Les 3 nouvelles captures (`fig_cli_rich`, `fig_ml_report`, `fig_soar`) reproduisent la **sortie
  réelle** de l'outil sur les données du laboratoire (`labdata/`).
- Le détecteur ML signale bien le domaine DGA `ok68ajfw9xoishcdqgpl7a.com` ; il produit aussi
  quelques faux positifs (domaines internes rares), ce qui est documenté honnêtement dans les
  sections 6 et 9 — c'est le comportement attendu d'une méthode non supervisée.
