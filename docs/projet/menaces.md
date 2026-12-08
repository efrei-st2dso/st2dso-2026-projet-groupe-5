# Menaces

## Périmètre

**Méthode (TP 1).** STRIDE appliqué à chaque frontière de confiance, puis priorisation. **P1** = fuite de plusieurs dossiers ou code non contrôlé en production, **P2** = fuite d'un dossier, perte d'une preuve ou alerte manquée, **P3** = gêne limitée.

**Service.** Container App `projet-g5-coffre`, jobs `purge` et `admin`, compte de stockage (conteneurs `meta` et `documents`), Application Insights. Tout est dans `rg-st2dso-projet-groupe-5` (francecentral), sur l'environnement Container Apps **partagé** avec les autres groupes.

**Chaîne.** Dépôt GitHub **public**, GitHub Actions, registre GHCR, deux identités fédérées (plan et déploiement), état Terraform dans un stockage commun.

**Hors périmètre.** Postes des agents, messagerie qui transporte le lien de dépôt, Microsoft et GitHub eux-mêmes.

**Actifs.** Pièces justificatives (identité, revenus), décisions des agents, capacité à déployer, intégrité de l'image en production.

**Acteurs.** Candidat (sans compte, porteur d'un lien), agent, 3 développeurs internes, 1 développeur ESN (aucun accès production), attaquant externe, contributeur externe (le dépôt est public), autre locataire de l'environnement partagé.

## Menaces retenues

| Menace | Cible (service ou chaîne) | Exigence concernée | Priorité | Contrôle qui la couvre |
|---|---|---|---|---|
| M1. Un agent lit un dossier qui n'est pas le sien (IDOR) | Service : API | Règle « seul l'agent en charge », E6 | P1 | C03 matrice d'autorisation, C04 règle Semgrep maison, D2 |
| M2. Un développeur seul fait arriver du code en production (s'approuve, pousse après la revue) | Dépôt et pipeline | E1 | P1 | C01 règles de `main`, C11 environnement `production` |
| M3. Le développeur ESN modifie un workflow dans sa branche pour obtenir l'identité de déploiement | Pipeline | E1, E2 | P1 | Sujet fédéré `environment:production` seul accepté, C11, CODEOWNERS sur `.github/` |
| M4. Image publiée hors pipeline (jeton GHCR volé, scénario `image-non-signee` du TP 4) puis déployée | Registre et plateforme | E1, E3 | P1 | Déploiement par digest, C08 R5, C12 vérification de signature, C14 |
| M5. Action ou binaire d'outil compromis, workflow injectable par une PR externe | Pipeline | E1, E3 | P1 | Actions épinglées par SHA, binaires vérifiés par SHA-256, C06 zizmor |
| M6. Clé de compte de stockage ou secret dans le dépôt, un log ou un artefact | Dépôt et plateforme | E2 | P1 | Clés de stockage désactivées (C08 R4), C02 Gitleaks, plan non publié en artefact |
| M7. CVE critique publiée dans une dépendance déjà en production | Service | E4 | P1 | C14 toutes les 6 h, C15 Dependabot, astreinte |
| M8. Stockage rendu public ou rôle trop large donné à l'application | Plateforme | E5 | P1 | C08 R1 et R7, C07 Checkov, D4 |
| M9. Modification manuelle de l'infrastructure (droits élevés du formateur ou d'un compte compromis) | Plateforme | E5 | P2 | C16 dérive nocturne, C17 alerte D4 |
| M10. Documents conservés plus de 30 jours après la décision | Stockage | E5 | P2 | C21 purge nocturne, filet de 180 jours, soft delete désactivé, C08 R6 |
| M11. Jeton de dépôt énuméré ou intercepté dans l'e-mail | Service : dépôt | E6 | P2 | 256 bits d'aléa, empreinte seule stockée, lien en **écriture seule** et expirant, D1 |
| M12. Fichier piégé déposé (HTML, SVG) puis ouvert par l'agent | Service | E6 | P2 | Liste blanche par signature binaire, téléchargement forcé, `nosniff`, D5 |
| M13. Attaque non vue, ou alerte que personne ne reçoit | Exploitation | E6 | P2 | C18 alertes D1 à D5, C19 test de détection hebdomadaire |

**Lecture.** Les huit menaces P1 visent d'abord la **chaîne** et les identités, pas le code de l'application. C'est cohérent avec l'incident de Portelune, où la fuite est venue d'un accès humain compromis. Les contrôles les plus durs (bloquants, ou vérifiés au moment du déploiement) portent donc sur qui peut déployer, avec quelle identité et quelle image.
