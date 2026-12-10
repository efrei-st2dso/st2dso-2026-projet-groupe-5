# Chaîne DevSecOps

## Architecture de l'infrastructure en production

![Architecture de l'infrastructure en production](architecture.svg)

**Identités.** Aucune n'a de secret.

| Identité | Utilisée par | Droits | Comment elle est obtenue |
|---|---|---|---|
| Plan (`AZURE_CLIENT_ID_PLAN`) | Jobs de PR, de `main`, surveillance, test de détection | Lecture du resource group, état Terraform | Jeton OIDC, sujet `pull_request` ou `ref:refs/heads/main` |
| Déploiement (`AZURE_CLIENT_ID_DEPLOY`) | Jobs `environment: production` seulement | Contributor sur le resource group, rôles Blob | Jeton OIDC, sujet `environment:production` |
| Identité managée de `projet-g5-coffre`, `purge`, `admin` | Application et jobs | Storage Blob Data Contributor sur le compte du coffre | Attribuée par Terraform, aucune clé |
| `GITHUB_TOKEN` | Publication GHCR, signature | Écriture du package, le temps du job | Éphémère |

Les membres du groupe ont le portail Azure en lecture seule. Le compte de stockage refuse les clés partagées (`shared_access_key_enabled = false`) : seule une identité Entra ID lit les documents.

## Chaîne, du commit à l'exploitation

```mermaid
flowchart LR
  subgraph PR["Pull request : identité de lecture au mieux"]
    C02[C02 Gitleaks] --- C03[C03 tests + matrice d'autorisation] --- C04[C04 Semgrep] --- C05[C05 Trivy dépendances]
    C06[C06 zizmor] --- C07[C07 Checkov] --- C08[C08 Rego sur le plan] --- C09a[C09 Trivy image]
  end
  PR -->|C01 revue d'un autre + CODEOWNERS| MAIN[main]
  MAIN --> IMG[build] --> C09[C09 Trivy] --> C10[C10 signature, SBOM, provenance] --> GHCR[(GHCR par digest)]
  GHCR --> PLAN[plan + C08 Rego]
  PLAN --> C11{C11 approbation production par une autre personne}
  C11 --> C12[C12 vérification signature] --> APPLY[terraform apply] --> C13[C13 version servie]
  C13 -.-> OPS["Exploitation : C14 image prod 6 h, C15 Dependabot, C16 dérive, C17 D4, C18 D1-D5, C19 test de détection, C20 journal Blob, C21 purge J+30"]
```

### Notre règle de placement

Un contrôle **bloque** seulement si les trois conditions sont réunies :
1. son résultat est fiable ;
2. le développeur peut corriger lui-même ;
3. laisser passer viole une exigence.

Sinon il **alerte**. Ce qui change sans commit (bases de CVE, état réel de l'infra, efficacité des alertes) tourne en **périodique**. Une exception est écrite dans le code, à côté de ce qu'elle concerne, et relue par CODEOWNERS :
- `.trivyignore.yaml`, avec `expired_at` à 14 jours au plus ;
- annotations `#checkov:skip`, avec leur justification.

### Contrôles

| Contrôle | Étape | Ce qu'il détecte | Bloque, alerte ou périodique | Pourquoi |
|---|---|---|---|---|
| C01 Règles de `main` : PR obligatoire, 1 approbation d'un autre, revue CODEOWNERS, approbation du dernier push, contrôles C02 à C09 requis, aucun contournement | Merge | Code non relu, modification après approbation | Bloque | E1. Le développeur ESN propose, il n'approuve pas |
| C02 Gitleaks sur tout l'historique | PR | Secret commité | Bloque | E2. TP 2 : une clé supprimée par un commit suivant reste lisible dans l'historique. Il faut bloquer **avant** le push, d'autant que le dépôt est public |
| C03 Tests, dont la matrice d'autorisation : chaque route `/dossiers/{id}` appelée par le propriétaire, un autre agent, sans session et avec un jeton de dépôt. Le test échoue aussi si une nouvelle route n'est pas dans la matrice | PR | Agent qui lit le dossier d'un autre (M1), lien de dépôt qui donnerait accès en lecture | Bloque | M1 est notre risque applicatif n°1, invisible pour un scanner générique |
| C04 Semgrep : règles maison (`verifier_proprietaire()` obligatoire, pas de donnée personnelle dans le journal) et règles `ERROR` du jeu Python | PR | Route sans contrôle d'accès, injection, donnée personnelle journalisée | Bloque sur `ERROR`, affiche les `WARNING` | Les règles maison sont précises. Les `WARNING` génériques sont trop bruyantes pour bloquer |
| C05 Trivy sur `requirements.txt` (toutes les dépendances, transitives comprises, verrouillées avec empreintes) | PR | CVE dans une dépendance | Bloque si critique **et** corrigeable, affiche les hautes | E4. TP 4 : le SBOM comptait 156 composants pour 12 lignes dans `requirements.txt`. Nous verrouillons donc les 56 dépendances Python réelles, pas seulement les directes |
| C06 zizmor sur `.github/workflows/` | PR | Injection de template, action non épinglée, permissions trop larges | Bloque à partir de la sévérité moyenne | Le pipeline est une cible (M3, M5), absent de notre threat model du TP 1 (critique C11), et le dépôt est public |
| C07 Checkov **et** Trivy config sur `infra/` | PR | Configuration dangereuse connue | Checkov : bloque sur tout résultat non trié. Trivy : bloque à partir de HIGH | TP 3 : chaque scanner a vu ce que l'autre ratait (Checkov avait raté `https_traffic_only_enabled`). Ici, Trivy a trouvé AZU-0061. Les résultats acceptés sont annotés dans le code |
| C08 Conftest : règles Rego R1 à R7 sur le **plan** | PR et `plan` (sans refresh), puis `production` (plan complet) avant apply | Stockage public, TLS, HTTP (R1-R3, reprises du TP 3), clé de stockage (R4), image hors registre ou sans digest (R5), absence de rétention (R6), rôle trop large (R7) | Bloque | E5. Conclusion du TP 3 : nos exigences non négociables deviennent des règles déterministes sur le plan réel, indépendantes des noms d'attributs que cherchent les scanners |
| C09 Trivy sur l'image construite, en PR et sur `main` | PR, build | CVE de l'image, OS de base compris | Bloque si critique et corrigeable | C05 ne voit pas les paquets de l'image de base |
| C10 Signature cosign sans clé, SBOM CycloneDX attestée, provenance SLSA GitHub | Build | (Preuve) qui a produit l'image, avec quoi | Bloque si une étape échoue | E3. Au TP 4, le SBOM n'était qu'un artefact de run (90 jours). Ici, il est attesté et lié au digest |
| C11 Environnement GitHub `production` : approbateurs internes, « Prevent self-review », branche `main` seule | Avant déploiement | Déploiement voulu par une seule personne | Bloque | E1. C'est aussi la seule porte vers l'identité de déploiement |
| C12 `cosign verify` et `gh attestation verify` sur le digest, juste avant `apply` | Déploiement | Image non signée par `livraison.yml` sur `main` (M4) | Bloque | E1 et E3. Reprend le TP 4 (identité = dépôt + workflow + branche) et déploie le digest vérifié, pas un tag (fenêtre TOCTOU) |
| C13 `/health` doit renvoyer le SHA déployé | Après déploiement | Déploiement partiel ou image différente | Bloque (run rouge) | Ferme la boucle E3 côté service |
| C14 Toutes les 6 h : signature de l'image **réellement** servie, puis Trivy avec la base du jour | Exploitation | Image remplacée hors pipeline, CVE publiée après le déploiement | Périodique, issue `astreinte` | E4 : les 72 h commencent à la publication, pas au prochain commit |
| C15 Dependabot (pip, Docker, Actions, Terraform) | Exploitation | Version corrigée disponible | Périodique, ouvre une PR | Fournit le correctif, qui repasse toute la chaîne |
| C16 Chaque nuit, `terraform plan -detailed-exitcode` ciblé sur le stockage, la rétention, les journaux et les alertes, et contrôle des rôles posés sur le compte de stockage (exactement 3 × Storage Blob Data Contributor) | Exploitation | Écart entre le code et Azure, droit ajouté à la main | Périodique, issue si code 2 ou rôle inattendu | E5 seconde moitié. Les Container Apps sont exclues : l'identité de lecture ne peut pas lister leurs secrets. Leur image est couverte par C14 |
| C17 Alertes du journal d'activité (D4) : attribution de rôle, modification du compte de stockage ou de sa rétention | Exploitation | Changement sensible, manuel ou non | Alerte e-mail | Complète C16 : qui et quand, sans attendre la nuit |
| C18 Règle d'alerte D1, D2, D3, D5 sur Application Insights | Exploitation | Énumération de liens, accès refusé à un dossier, force brute, fichiers piégés | Alerte e-mail | E6 |
| C19 Test de détection : attaque simulée D1 et D3, puis vérification de l'événement **et** de l'alerte | Exploitation | Détection ou notification cassée | Périodique (hebdo), run rouge | E6 : une alerte jamais testée n'est qu'une hypothèse |
| C20 Journal de diagnostic Blob (lectures, écritures, suppressions) | Exploitation | Lecture de document qui ne passerait pas par l'API | Journal, consulté en investigation | Trace d'accès aux données personnelles |
| C21 Job `purge` chaque nuit, et règle de cycle de vie de 180 jours en filet | Exploitation | Document dont la décision date de plus de 30 jours | Périodique | Règle de rétention de l'énoncé (M10) |

### Budget de minutes

Budget communiqué en séance : **___ min**. Durées **mesurées** sur les runs du 10/12 (chaque job est arrondi à la minute supérieure) :

| Flux | Run de référence | Min. par run | Runs par mois | Total |
|---|---|---|---|---|
| PR (`pr.yml`, 7 jobs) | [pr #1](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/actions/runs/48433895251) | 8 | ~40 | ~320 |
| Livraison (`livraison.yml`) | [livraison #2](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/actions/runs/48441981204) | 5 à 6 | ~12 | ~70 |
| C14 toutes les 6 h | [surveillance #2](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/actions/runs/48442716765) | 1 | 90 | ~90 |
| C14 + C16 la nuit | [surveillance #2](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/actions/runs/48442716765) | 2 | 30 | ~60 |
| C19 hebdomadaire | [test-detection #1](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/actions/runs/48437527508) | 7 | 4 | ~28 |

Soit environ **570 minutes par mois**. Si le budget est dépassé, on réduit dans cet ordre :
1. C14 passe à 12 h (la marge sur E4 baisse de 6 h) ;
2. C07 et C08 sont regroupés avec C02 dans un même job ;
3. C09 ne tourne plus en PR, seulement sur `main`.

### Résultats

| Résultat | Contrôle | Corrigé ou accepté | Justification | Lien |
|---|---|---|---|---|
| Route `/dossiers/{dossier_id}/export` sans `verifier_proprietaire()` ([PR #2](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/pull/2), démonstration) | C04, C03 | Bloqué | La règle Semgrep maison et la matrice d'autorisation refusent la route ; la PR ne peut pas être fusionnée | [run](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/actions/runs/48434006463) |
| CVE-2026-144304 (CRITICAL, corrigeable) dans `certifi` 2026.6.17 de l'image `python:3.15.0-slim` proposée par Dependabot ([PR #4](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/pull/4)) | C09 | Bloqué | L'image de base proposée apporte une CVE critique ; notre `certifi` est déjà en 2026.11.20. La mise à jour attend une image corrigée | [run](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/actions/runs/48435995538) |
| CVE-2025-71176 (MODERATE, 6,8) dans pytest 8.3.4 | C15 | Accepté en attendant la [PR #7](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/pull/7) | Dépendance de test uniquement, vecteur local, absente de l'image de production : alerte sans blocage, conformément à la décision 1 | alerte Dependabot #1 |
| Montée de version majeure `azurerm` 4 → 5 proposée par Dependabot ([PR #5](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/pull/5)) | C15, C07-C08 | Reportée | Checks verts, mais version majeure : relecture du changelog avant fusion, jamais de fusion automatique | [PR #5](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/pull/5) |
| `listSecrets` refusé à l'identité de lecture : le premier contrôle de dérive après le déploiement échoue (403), comme tout plan de PR qui rafraîchit une Container App | C16, C08 | Corrigé | Plans de lecture sans refresh, le plan complet reste fait par `production` avant l'apply. Dérive ciblée hors Container Apps, plus un contrôle `az` des rôles. Constat fait en exploitation, invisible tant que les apps n'existaient pas | [surveillance #1](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/actions/runs/48437435876), [PR #9](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/pull/9), [surveillance #2](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/actions/runs/48442716765) |
| CKV2_AZURE_21 : lectures Blob non journalisées | C07 | Corrigé | Paramètre de diagnostic `StorageRead/Write/Delete` vers Log Analytics (C20). Checkov ne le reconnaît pas, d'où l'annotation qui renvoie au correctif | [commit](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/commit/df0151232b6770719b65548f7e16866249a9c915) |
| CKV2_AZURE_38 : soft delete désactivé | C07 | Accepté | Volontaire : le soft delete garderait les documents après J+30 (M10) | [commit](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/commit/df0151232b6770719b65548f7e16866249a9c915) |
| CKV_AZURE_59, CKV2_AZURE_33 : accès réseau public, pas d'endpoint privé | C07 | Accepté | L'environnement Container Apps partagé n'est pas dans notre réseau. Compensé par R4 (aucune clé) et l'accès par identité seule | [commit](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/commit/df0151232b6770719b65548f7e16866249a9c915) |
| CKV_AZURE_206 : stockage LRS | C07 | Accepté | Documents transitoires, le candidat peut redéposer. Budget commun | [commit](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/commit/df0151232b6770719b65548f7e16866249a9c915) |
| CKV2_AZURE_1 : pas de clé gérée par le client | C07 | Accepté | Une clé client imposerait la purge protection du Key Vault, qui bloquerait la suppression du projet | [commit](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/commit/df0151232b6770719b65548f7e16866249a9c915) |
| CKV_AZURE_33 : journalisation Queue | C07 | Accepté (faux positif) | Aucune file Queue n'est utilisée | [commit](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/commit/df0151232b6770719b65548f7e16866249a9c915) |
| AZU-0061 : pas de double chiffrement au repos (Trivy seul, Checkov ne le signale pas) | C07 | Corrigé | `infrastructure_encryption_enabled = true`, sans coût. Confirme la conclusion du TP 3 sur le croisement des scanners | [commit](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/commit/a2c02b11459f18788854ca19fe3e908ba765418d) |
| AZU-0012 (CRITICAL) : règles réseau absentes | C07 | Accepté | Même constat que CKV_AZURE_59, annoté `#trivy:ignore` avec renvoi à la justification | [commit](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/commit/a2c02b11459f18788854ca19fe3e908ba765418d) |
| AZU-0057 (MEDIUM) : journalisation du compte, AZU-0058 (LOW) : pas de GRS | C07 | Accepté (affiché, non bloquant) | AZU-0057 vise la journalisation classique des files. Les journaux Blob passent par le paramètre de diagnostic. AZU-0058 : voir CKV_AZURE_206 | [commit](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/commit/df0151232b6770719b65548f7e16866249a9c915) |
| zizmor : 0 résultat moyen ou plus, 14 résultats faibles masqués | C06 | Accepté | Sévérité faible, sous le seuil de blocage | [pr #1](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/actions/runs/48433895251) |
| Trivy dépendances : 0 CVE critique corrigeable | C05 | Rien à trier | | [pr #1](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/actions/runs/48433895251) |
