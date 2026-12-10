# Journal IA – projet groupe 5

Une ligne par tâche confiée à une IA, conformément à la charte IA du cours. Outil utilisé : Claude (Anthropic).

## Règles que nous nous sommes fixées

- Aucun changement n'arrive sur `main` sans PR relue et approuvée par un membre du groupe, et aucun déploiement sans approbation de l'environnement `production` par un autre membre. L'IA n'a jamais eu de droit d'approbation.
- Aucune donnée personnelle ni aucun secret de production n'a été fourni à l'IA. Les documents de démonstration sont des fichiers de test générés.
- Les choix de conception sont relus contre nos TP 1 à 4 et contre l'énoncé : un contrôle ou une décision sans trace (commit ou run) n'est pas retenu.

## Tâches confiées

| Date | Tâche confiée | Vérifié comment | Erreur de l'IA repérée |
|---|---|---|---|
| 2026-12-08 | Première version du code : API (`app/`), Terraform (`infra/`), règles Rego (`policy/`), règles Semgrep, workflows, et première version des livrables `docs/projet/` | Relecture de la [PR #1](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/pull/1) par Maxence02, 7 contrôles de `pr.yml` verts, tests locaux (24 tests dont la matrice d'autorisation) | `CODEOWNERS` listait un compte qui n'est pas membre du groupe : retiré avant la fusion |
| 2026-12-09 | Reprise des livrables à partir de nos TP 1 à 4 (méthode de menaces, constats Checkov et Trivy, signature d'image), ajout de Trivy config à C07 | Résultats de scanner cités dans `chaine.md` confrontés au run de la PR #1 ; leçons des TP confrontées à nos rendus | Aucune |
| 2026-12-09 | Démonstration de blocage : PR volontairement fautive (route d'export sans contrôle du propriétaire) | [PR #2](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/pull/2) bloquée par C04 et C03, comme attendu | Aucune |
| 2026-12-10 | Diagnostic de l'échec 403 `listSecrets` de la surveillance #1 et correctif | Issue [#8](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/issues/8), relecture et approbation de la [PR #9](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/pull/9), surveillance #2 et livraison #2 verts | Erreur de conception initiale de l'IA : les plans de lecture rafraîchissaient les Container Apps, ce que l'identité de lecture n'a pas le droit de faire. Invisible avant le premier déploiement |
| 2026-12-10 | Configuration Dependabot | PR Dependabot #4 à #7 ouvertes et passées dans la chaîne | Label `dependances` utilisé dans `dependabot.yml` mais jamais créé dans le dépôt : créé |
| 2026-12-10 | Mise à jour des liens de trace dans `decisions.md` et `chaine.md`, support de présentation, fiches de préparation à la soutenance | Liens confrontés aux runs et PR du dépôt ; support réduit à 7 diapositives à la demande du groupe | Une section de `chaine.md` contenait un élément que le formateur a demandé de ne pas mettre : retirée |
| 2026-12-10 | Diagnostic de l'échec de connexion du compte agent de démo et correctif de `agent.yml` | Hash vérifié localement contre le mot de passe ; relecture de la PR ; nouveau run `agent` puis connexion réussie sur le coffre | Erreur de l'IA dans `agent.yml` : la surcharge du job `admin` remplaçait aussi sa commande, donc le job lançait l'API au lieu de créer le compte, et le run était vert sans attendre le résultat. Correctif : commande repassée, et le run attend la fin réelle du job |
