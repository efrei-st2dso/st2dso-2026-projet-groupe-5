# Projet ST2DSO – coffre de documents Portelune

- Énoncé : `enonces/Projet - Chaîne DevSecOps.pdf`.
- Livrables : `docs/projet/` (`menaces.md`, `chaine.md`, `decisions.md`, `architecture.svg`).
- Support de présentation et vidéo de secours de la démo dans `docs/projet/` avant 9 h 10 le 10/12.
- Accès Azure : `AZURE.md`. Usage de l'IA : `JOURNAL_IA.md`.

## Organisation du dépôt

| Dossier ou fichier | Contenu |
|---|---|
| `app/` | API du coffre (FastAPI), jobs `purge` et `admin`, tests dont la matrice d'autorisation |
| `infra/` | Terraform : stockage, Container App, jobs, Application Insights, alertes |
| `policy/` | Règles Rego R1 à R7 appliquées au plan Terraform, et leurs tests |
| `.semgrep/` | Règles Semgrep propres au coffre |
| `.github/workflows/` | `pr`, `livraison`, `surveillance`, `test-detection`, `agent` |
| `scripts/` | Installation vérifiée des outils, init Terraform, preuve de la production (E3) |
| `.trivyignore.yaml` | Exceptions datées aux contrôles de vulnérabilités |

## Lancer en local

```bash
cd app
pip install --require-hashes --no-deps -r requirements.txt && pip install -r requirements-dev.txt
python -m pytest -v                      # tests, dont C03
uvicorn coffre.api:app --reload          # stockage en mémoire, documentation sur /docs
```

## Réglages GitHub à faire une fois (administrateur du dépôt)

1. **Variable** `ALERT_EMAIL` (Settings → Secrets and variables → Actions) : adresse de l'astreinte.
2. **Environnement** `production` (Settings → Environments) :
   - « Required reviewers » : les membres du groupe (équipe `groupe-5`) ;
   - « Prevent self-review » coché ;
   - « Deployment branches » limité à `main`.
3. **Ruleset** sur `main` :
   - PR obligatoire, 1 approbation ;
   - « Require review from Code Owners » ;
   - « Require approval of the most recent reviewable push » ;
   - « Dismiss stale approvals » ;
   - contrôles requis : tous les jobs de `pr.yml` ;
   - aucun contournement.
4. **Dependabot** : activer « Dependabot security updates » (Settings → Advanced Security).
5. Après le premier run de `livraison` : si Container Apps ne peut pas tirer l'image, passer le package GHCR en public (le dépôt l'est déjà).

## Créer un compte agent

L'agent exécute `python -m coffre.admin empreinte` sur son poste, puis transmet l'empreinte. Un membre lance ensuite le workflow `agent` (Actions → agent → Run workflow), et un autre l'approuve.

## Prouver ce qui tourne en production (E3)

```bash
scripts/prouver-prod.sh   # digest servi, signature, commit, workflow, run, dépendances
```
