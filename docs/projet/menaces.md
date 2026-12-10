# Menaces

## Périmètre

**Méthode (TP 1, corrigée par notre critique).**
1. STRIDE sur chaque frontière de confiance (lettre entre crochets), puis une passe LINDDUN sur les données personnelles. Notre critique du TP 1 (C14) relevait que STRIDE couvre mal le RGPD.
2. Recherche par **actif** et pas seulement par composant (critique C18).
3. Usine logicielle et dépendances modélisées comme des cibles à part entière (critique C11 et C12).
4. Exigences rattachées à l'ASVS 5.0, avec les numéros vérifiés au TP 1 (golden rules).

**Priorité.** Vraisemblance V (1 à 3) × impact I (1 à 3), au lieu de sévérités posées sans grille (critique C3). **P1** : score de 6 ou plus. **P2** : 3 ou 4. **P3** : 2 ou moins.

**Service.** Container App `projet-g5-coffre`, jobs `purge` et `admin`, compte de stockage (`meta`, `documents`), Application Insights. Tout est dans `rg-st2dso-projet-groupe-5`, sur l'environnement Container Apps **partagé** avec les autres groupes.

**Usine logicielle.** Dépôt GitHub **public**, GitHub Actions, GHCR, identités fédérées plan et déploiement, état Terraform commun, dépendances PyPI, image de base Docker.

**Hors périmètre.** Postes des agents, messagerie qui transporte le lien de dépôt, Microsoft et GitHub eux-mêmes.

**Actifs.** Pièces justificatives (identité, revenus), décisions, capacité à déployer, intégrité de l'image en production.

**Acteurs.** Candidat (sans compte), agent, 3 développeurs internes, 1 développeur ESN (aucun accès production), attaquant externe, contributeur externe (dépôt public), autre locataire de l'environnement partagé.

## Menaces retenues

| Menace | Cible (service ou chaîne) | Exigence concernée | Priorité | Contrôle qui la couvre |
|---|---|---|---|---|
| M1 [E] Un agent lit un dossier qui n'est pas le sien (IDOR) | Service : API | « Seul l'agent en charge », ASVS 8.2.1 et 8.2.2 | P1 (V2×I3) | C03 matrice d'autorisation, C04 règle Semgrep maison, D2 |
| M2 [E] Un développeur seul fait arriver du code en production (s'approuve, pousse après la revue) | Dépôt et pipeline | E1 | P1 (V2×I3) | C01 règles de `main`, C11 environnement `production` |
| M3 [E] Le développeur ESN modifie un workflow dans sa branche pour obtenir l'identité de déploiement | Pipeline | E1, E2 | P1 (V2×I3) | Sujet fédéré `environment:production` seul accepté, C11, CODEOWNERS sur `.github/` |
| M4 [T] Image publiée hors pipeline puis déployée (tag `latest` détourné au TP 4, digest `sha256:4478d3…`) | Registre et plateforme | E1, E3 | P1 (V3×I3) | Déploiement par digest, C08 R5, C12 vérification de signature, C14 |
| M5 [T] Action, binaire d'outil ou dépendance compromis (cas tj-actions vu au TP 4) | Usine logicielle | E3, E4, ASVS 15.2.1 | P1 (V2×I3) | Actions épinglées par SHA, empreintes SHA-256 **écrites dans le dépôt**, dépendances verrouillées par empreinte, C05, C06 |
| M6 [I] Clé de stockage ou secret commité (l'incident de la clé Azure Storage au TP 2) | Dépôt et plateforme | E2, ASVS 13.3.1 | P1 (V2×I3) | Clés de stockage désactivées (C08 R4), C02 Gitleaks, plan jamais publié en artefact |
| M7 [I] CVE critique publiée dans une dépendance déjà en production | Service | E4, ASVS 15.2.1 | P1 (V3×I2) | C14 toutes les 6 h, C15 Dependabot, astreinte |
| M8 [I] Stockage rendu public ou rôle trop large donné à l'application | Plateforme | E5 | P1 (V2×I3) | C08 R1 et R7, C07 Checkov et Trivy config, D4 |
| M9 [T] Modification manuelle de l'infrastructure (compte à droits élevés) | Plateforme | E5 | P2 (V1×I3) | C16 dérive nocturne, C17 alerte D4 |
| M10 [LINDDUN : non-conformité] Documents gardés au-delà de J+30, y compris dans une corbeille (soft delete) | Stockage | E5, ASVS 14.2.7 | P2 (V2×I2) | C21 purge nocturne, filet de 180 jours, soft delete désactivé, C08 R6 |
| M11 [LINDDUN : identifiabilité] E-mails ou références de candidats dans les journaux, lisibles par toute l'équipe | Exploitation | E2, ASVS 16.2.5 | P2 (V2×I2) | Pseudonymes dans `journal.py`, C04 règle Semgrep, rétention des journaux 30 jours |
| M12 [S] Jeton de dépôt énuméré ou intercepté dans l'e-mail | Service : dépôt | E6 | P2 (V2×I2) | 256 bits d'aléa, empreinte seule stockée, lien en **écriture seule** et expirant, D1 |
| M13 [T] Fichier piégé déposé (HTML renommé, SVG) puis ouvert par l'agent | Service | E6, ASVS 5.2.1 et 5.2.2 | P2 (V2×I2) | Liste blanche par signature binaire, SVG refusé, téléchargement forcé, `nosniff`, D5 |
| M14 [R] Attaque non vue, ou alerte que personne ne reçoit | Exploitation | E6, ASVS 16.3.1 | P2 (V2×I2) | C18 alertes D1 à D5, C19 test de détection hebdomadaire |

**Lecture.** 8 menaces P1 sur 14 visent l'**usine logicielle et les identités**, pas le code de l'application. Nous avons tiré la leçon de notre critique du TP 1, où le pipeline était absent du modèle (C11). C'est aussi cohérent avec l'incident de Portelune, où la fuite est venue d'un accès humain compromis. Nos contrôles les plus durs, bloquants ou vérifiés au moment du déploiement, portent donc sur qui peut déployer, avec quelle identité et quelle image.
