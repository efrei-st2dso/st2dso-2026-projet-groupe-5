# Décisions

Chaque décision se termine par **« Si l'hypothèse change »** : ce que nous modifierions dans la chaîne si une donnée du contexte évoluait.

## 1. Ce qui bloque la mise en production (E1, E4)

### Contexte

Quatre développeurs, dont un d'ESN sans accès production, livrent plusieurs fois par semaine. Un contrôle qui bloque sans raison finit désactivé. E1 interdit qu'une personne seule fasse arriver du code en production. E4 impose de corriger une CVE critique en moins de 72 h, week-end compris.

### Options étudiées

- **Quoi bloquer.** A : tout résultat de sévérité haute ou plus. B : rien, tout en alerte. C : ce qui est fiable, corrigeable par le développeur et lié à une exigence, avec exceptions datées et écrites dans le code.
- **Combien de personnes.** A : une revue de PR. B : une revue de PR **et** une approbation de l'environnement `production` par quelqu'un d'autre que celui qui a déclenché le run.
- **Tenir 72 h.** A : Dependabot seul. B : scan de l'image **en production** toutes les 6 h, et astreinte le week-end.

### Choix

C, B, B.
- **Ce qui bloque** :
  - secret ;
  - tests, dont la matrice d'autorisation ;
  - Semgrep `ERROR` ;
  - CVE critique corrigeable (dépendances et image) ;
  - résultat Checkov non trié, Trivy config HIGH ou plus ;
  - règle Rego ;
  - zizmor moyen ou plus ;
  - approbations manquantes ;
  - signature invalide.
- **Exceptions** : `.trivyignore.yaml` avec `expired_at` à 14 jours au plus, annotations `#checkov:skip` et `#trivy:ignore` justifiées, le tout sous CODEOWNERS. Une CVE n'est acceptée qu'après la grille de tri du TP 2 : exploitable dans le coffre tel qu'il est utilisé ? Corriger, accepter ou reporter, et pourquoi. Au TP 2, sur 12 CVE triées, 9 n'étaient pas exploitables mais toutes se corrigeaient par une simple mise à jour. Corriger reste le cas normal ; l'exception doit le rester.
- **Chronologie E4 visée** :
  - détection en 6 h au plus (C14) ;
  - PR Dependabot ou correctif en 24 h ;
  - revue et approbation en 12 h ;
  - il reste environ 30 h de marge.
- **Le week-end** : un développeur interne d'astreinte (rotation sur 3), et un second approbateur désigné, joignable pour la seule approbation.

### Options écartées et pourquoi

- **Tout bloquer** : au TP 3, Checkov sortait 14 échecs dont une bonne part de bruit dans l'environnement partagé (endpoint privé, clé client, GRS). Ici, 8 résultats sur 8 étaient soit impossibles à corriger dans notre contexte, soit déjà couverts autrement. Bloquer sans tri aurait figé la chaîne, et l'équipe aurait désactivé le contrôle.
- **Rien bloquer** : E1 et E4 dépendraient de la bonne volonté de chacun.
- **Une seule revue** : celui qui fusionne déclencherait aussi le déploiement.
- **Fusion automatique des PR Dependabot** : un robot seul ferait arriver du code en production. Nous lisons E1 strictement.

### Risque accepté

- Une CVE critique sans correctif ne bloque pas. Elle alerte, et on désactive la fonction touchée en attendant.
- Les CVE de sévérité haute passent en production.
- L'astreinte coûte environ un week-end sur trois par développeur interne. Si le second approbateur ne répond pas, 72 h peuvent être dépassées.
- Les administrateurs de l'organisation GitHub (le formateur) peuvent modifier les règles. C'est journalisé, mais pas empêché.

### Si l'hypothèse change

- **72 h deviennent 24 h** : C14 passe toutes les heures et l'astreinte devient « en poste ».
- **Le budget de minutes est divisé par deux** : C14 à 12 h et regroupement des jobs de PR. Rien de bloquant n'est retiré.
- **Le développeur ESN devient interne** : il rejoint CODEOWNERS et la rotation, sans autre changement.

### Trace (commit ou run)

- Ruleset `protection-main` (PR, 1 approbation, CODEOWNERS, approbation du dernier push, 7 checks de `pr.yml`) et environnement `production` (3 approbateurs, « Prevent self-review », sans contournement admin, branche `main` seule) : réglages du dépôt, montrés en démonstration
- Fusion de la [PR #1](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/pull/1) après approbation de Maxence02, l'auteur ne pouvant pas s'approuver
- [PR #2](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/pull/2), [run bloqué](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/actions/runs/48434006463) : C04 (règle Semgrep maison) et C03 (matrice d'autorisation) en échec, les 5 autres contrôles verts
- [PR #4](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/pull/4) Dependabot, [run bloqué](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/actions/runs/48435995538) : C09 refuse l'image `python:3.15.0-slim` (CVE-2026-144304, CRITICAL, corrigeable)
- [livraison #1](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/actions/runs/48435872901) : fusion par Maxence02, déploiement approuvé par Yetapi ; [livraison #2](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/actions/runs/48441981204) : même circuit pour le correctif #9

## 2. Accès du pipeline à la plateforme et secrets (E2)

### Contexte

Deux identités fédérées sont fournies :
- **plan** : lecture, acceptée sur `main` et en PR ;
- **déploiement** : Contributor, acceptée **uniquement** pour le sujet `environment:production`.

Il reste à décider comment nous les utilisons et quels secrets l'application elle-même doit avoir. Le dépôt est public, et le développeur ESN peut modifier un workflow dans sa branche.

Le TP 2 nous a montré le coût d'une fuite : une clé de compte de stockage commitée dans `settings.py`. Elle donnait un accès complet à tous les conteneurs en contournant l'API. La supprimer dans un commit suivant ne suffisait pas, parce que l'historique Git est immuable. Il a fallu la faire tourner et auditer les accès.

### Options étudiées

- **Pipeline.** A : secret client d'un principal de service dans les secrets GitHub. B : identité de déploiement utilisée partout. C : identité de lecture partout sauf dans le seul job `production`, protégé par C11.
- **Application.**
  - a : clés du compte de stockage en variable d'environnement ;
  - b : clés dans Key Vault ;
  - c : aucune clé. Identité managée, clés partagées désactivées, jetons aléatoires stockés en empreinte, mots de passe des agents hachés **sur le poste de l'agent** (`coffre.admin empreinte`).

### Choix

C et c.
- Un workflow modifié dans une branche, ou une PR, ne peut obtenir que l'identité de lecture. L'environnement `production` n'accepte que `main` et une approbation.
- Leçon du TP 2 : une clé qui n'existe pas ne peut pas fuir. Les clés du compte de stockage sont désactivées (`shared_access_key_enabled = false`), et la règle R4 bloque leur réactivation.
- Si un secret fuit malgré tout, on suit la procédure du TP 2 : révoquer, auditer les journaux d'accès depuis la date du commit, ajouter l'empreinte Gitleaks à `.gitleaksignore` sans réécrire l'historique.
- Il n'y a pas de clé de session : les sessions sont des jetons aléatoires dont seule l'empreinte est stockée.
- Le plan Terraform est recalculé dans le job de production au lieu d'être publié en artefact, parce qu'un plan sauvegardé contient l'état.

### Options écartées et pourquoi

- **A** : un secret de longue durée, connu de celui qui l'a créé, ce qui viole E2 à la lettre, et exfiltrable par un workflow modifié.
- **B** : un job de PR ou de surveillance aurait les droits de modifier la production.
- **a et b** : ils déplacent la clé sans la supprimer. Avec une clé de compte, n'importe quel détenteur lit tous les documents, sans trace par identité.

### Risque accepté

- La chaîne de connexion Application Insights est un secret mineur : elle permet d'envoyer de la télémétrie, pas de lire des données. Elle est dans l'état Terraform et dans un secret Container Apps.
- L'état Terraform est dans un stockage commun géré par le formateur. Nous ne le contrôlons pas.
- Nous faisons confiance à GitHub comme émetteur d'identité et aux administrateurs de l'organisation.

### Si l'hypothèse change

- **Plus de fédération d'identité** : secret client stocké uniquement dans l'environnement `production`, rotation mensuelle, et on accepte qu'une personne l'ait vu à la création.
- **Ajout d'un service tiers à clé (envoi d'e-mails)** : Key Vault, rôle Key Vault Secrets User pour l'application seule, valeur saisie par Portelune.

### Trace (commit ou run)

- `infra/main.tf` (`shared_access_key_enabled = false`) et `policy/coffre.rego` (R4) : [commit](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/commit/df0151232b6770719b65548f7e16866249a9c915)
- [pr #1](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/actions/runs/48433895251) : connexion OIDC avec l'identité de lecture, plan réel et Rego sur le plan ; [livraison #1](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/actions/runs/48435872901) : identité de déploiement obtenue uniquement dans le job `production`, après approbation

## 3. Preuve de ce qui tourne en production (E3)

### Contexte

Portelune doit pouvoir dire quel code, quelles dépendances et quel pipeline ont produit la version en production. L'environnement Container Apps partagé n'offre aucun contrôle de signature côté plateforme.

Au TP 4, `image-non-signee` a déplacé `latest` vers `sha256:4478d3…`, qui répondait `"version": "non-officielle"`, et le pipeline du TP 3 l'aurait déployée sans rien vérifier. Nous avions corrigé avec `cosign verify` puis un déploiement par digest. Le projet reprend ce montage et comble trois limites que nous avions relevées :
- le SBOM n'était qu'un artefact de run, qui expire au bout de 90 jours ;
- les empreintes des outils étaient vérifiées contre un fichier téléchargé **sur la même release**, qu'un attaquant capable de remplacer le binaire pouvait remplacer aussi ;
- rien ne vérifiait l'image **après** le déploiement.

### Options étudiées

- A : un tag Git et un tag d'image identiques.
- B : un digest et un label OCI portant le SHA.
- C : déploiement par digest, signature cosign sans clé, SBOM attestée, provenance SLSA, vérification **avant** le déploiement **et** toutes les 6 h sur l'image réellement servie.

### Choix

C. Pour répondre à la question de Portelune :
1. `az containerapp show` donne le digest servi ;
2. `gh attestation verify` donne le dépôt, le commit, le workflow et le run ;
3. `cosign verify-attestation --type cyclonedx` donne la liste des dépendances.

`/health` affiche le SHA, et C13 vérifie qu'il correspond. La règle R5 refuse tout plan dont l'image n'est pas `ghcr.io/…@sha256:…`.

Pour les trois limites du TP 4 :
- la SBOM est **attestée** sur le digest et reste consultable tant que l'image existe ;
- les empreintes SHA-256 des outils sont écrites dans `scripts/installer-outils.sh`, donc relues en PR ;
- C14 revérifie la signature de l'image servie toutes les 6 h.

### Options écartées et pourquoi

- **A** : un tag se déplace, c'est exactement le scénario `image-non-signee`.
- **B** : un label se falsifie avec un simple droit d'écriture sur le registre, et ne dit rien des dépendances.

### Risque accepté

- Sans contrôle côté plateforme, une identité Contributor (déploiement ou formateur) peut encore changer l'image directement dans Azure. Nous le **détectons** en 6 h au plus (C14), nous ne l'**empêchons** pas.
- La provenance prouve quel pipeline a produit l'image, pas que ce pipeline était sain : C01 et C06 couvrent ce cas.
- Comme vu au TP 4, la signature sans clé publie dans Rekor le dépôt, le workflow, la branche et le commit. C'est sans conséquence ici, puisque le dépôt est déjà public.
- L'épinglage par SHA protège d'un tag déplacé (cas tj-actions), pas d'une version piégée dès sa publication (cas xz). Une PR Dependabot est donc relue comme du code, jamais fusionnée automatiquement.

### Si l'hypothèse change

- **Un registre privé ACR devient possible** : la politique de confiance du registre s'ajoute, sans remplacer C12.
- **Portelune exige des builds reproductibles** : on épingle aussi les outils de build et on compare deux builds.

### Trace (commit ou run)

- [livraison #1](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/actions/runs/48435872901) et [#2](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/actions/runs/48441981204) : image publiée par digest, signée, SBOM et provenance attestées, signature revérifiée par C12 avant l'apply, `/health` = commit déployé (C13) ; [surveillance #2](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/actions/runs/48442716765) : signature de l'image servie revérifiée (C14)
- Refus d'une image non signée par C12 : démontrable en lançant `livraison` avec le digest d'une image publiée hors pipeline (mode retour arrière). Non encore exécuté

## 4. Plateforme et données (décision libre)

### Contexte

L'énoncé laisse la plateforme libre. Le cours fournit un resource group Azure, un environnement Container Apps partagé et des identités fédérées, avec un budget commun. Les données sont des pièces d'identité et des justificatifs de revenus, à supprimer 30 jours après la décision. L'identité de déploiement ne peut donner à l'application que des rôles Blob ou Key Vault.

### Options étudiées

- **Plateforme.** A : un autre cloud ou un VPS. B : l'Azure fourni.
- **Données.** a : Table Storage ou Cosmos DB. b : base SQL avec mot de passe. c : tout dans Blob Storage (métadonnées en JSON, documents à part), accès par identité seule.
- **Suppression à J+30.** i : cycle de vie Blob seul. ii : job applicatif nocturne, avec une règle de cycle de vie en filet.

### Choix

B, c, ii.
- Le job `purge` connaît la date de décision, que la règle de cycle de vie ignore (elle ne voit que la date de création).
- Le filet de 180 jours garantit qu'aucun document ne reste indéfiniment si le job s'arrête.
- Le soft delete et le versionnage sont désactivés, pour que « supprimé » veuille dire supprimé.

### Options écartées et pourquoi

- **A** : nous perdrions la fédération déjà en place et le budget pris en charge, pour un gain nul sur ce qui est évalué.
- **a** : Table Storage exige un rôle que l'identité de déploiement ne peut pas attribuer. Cosmos DB coûte plus cher pour le budget commun.
- **b** : introduit un mot de passe, donc un secret (E2).
- **i** : supprimerait les documents à J+30 après le **dépôt**, pas après la décision.

### Risque accepté

- Environnement partagé avec les autres groupes : pas de réseau privé (même constat qu'au TP 3, où l'endpoint privé était incompatible avec `cae-st2dso-partage`), et une erreur de configuration chez eux reste possible.
- Stockage LRS, comme au TP 3 : un incident de centre de données peut faire perdre des documents, que le candidat redéposera.
- Sans base de données, la liste des dossiers est parcourue entièrement. C'est acceptable à l'échelle d'une agence (quelques centaines de dossiers), pas au-delà.

### Si l'hypothèse change

- **Plusieurs milliers de dossiers** : un index par agent dans Blob, ou une base, avec le rôle adéquat demandé au formateur.
- **Portelune exige un hébergeur qualifié SecNumCloud** : l'application change peu. La fédération et les alertes sont à refaire.

### Trace (commit ou run)

- `app/coffre/purge.py` et `test_purge_30_jours_apres_decision` : [commit](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/commit/36e8c3bb1a7d6ab12595f2f3e37462b43f490c61) ; job `purge` et cycle de vie : [commit](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/commit/df0151232b6770719b65548f7e16866249a9c915) ; déployés par [livraison #1](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/actions/runs/48435872901)

## 5. Détecter les attaques et prouver qu'on les détecte (E5, E6, décision libre)

### Contexte

E6 : une attaque est détectée **et** une personne est prévenue. E5 : une modification manuelle est repérée. Une alerte jamais déclenchée n'est pas une preuve, et une équipe de quatre ne lira pas cinquante alertes par jour.

### Options étudiées

- A : lire les journaux en cas de problème.
- B : un SIEM complet (Sentinel, Wazuh).
- C : peu de détections à fort signal, envoyées par e-mail à l'astreinte, et un test hebdomadaire qui les déclenche réellement.

### Choix

C. Nous reprenons la golden rule GR11 du TP 1 (toute action sensible est journalisée, ASVS 16.3.1). Nous y ajoutons ce que la passe LINDDUN a fait ressortir (M11) : aucune donnée personnelle dans les journaux. Les e-mails sont remplacés par des pseudonymes, et une règle Semgrep le vérifie.

| Détection | Signal | Seuil | Menace |
|---|---|---|---|
| D1 | `depot_jeton_invalide` | 20 en 10 min, même IP | M12 |
| D2 | `acces_refuse_dossier` | **1** : l'interface ne le provoque jamais | M1 |
| D3 | `connexion_echouee` | 10 en 10 min, même IP | M14 |
| D4 | Attribution de rôle, modification du stockage ou de sa rétention (journal d'activité) | 1 | M8, M9 |
| D5 | `fichier_rejete` | 10 en 10 min, même IP | M13 |

- D1 à D5 sont une seule règle de requête découpée par dimension : une alerte par détection, pour le coût d'une seule règle.
- E5 est couvert deux fois : la dérive nocturne (C16) dit **quoi**, D4 dit **qui** et **quand**.
- **Preuve** : C19 rejoue D1 et D3 chaque semaine, puis vérifie l'événement **et** l'alerte.

### Options écartées et pourquoi

- **A** : personne n'est prévenu, donc E6 n'est pas tenu.
- **B** : coût incompatible avec le budget commun, et un outil de plus que personne ne surveillerait.

### Risque accepté

- Une attaque lente ou distribuée sous les seuils passe.
- D4 notifie aussi les changements faits par le pipeline. On rapproche chaque e-mail d'un run, et une notification sans run correspondant est une modification manuelle.
- C19 envoie de vraies alertes, identifiables par l'agent utilisateur `c19-test-detection`.
- L'adresse IP est journalisée : c'est une donnée personnelle, gardée 30 jours parce que D1, D3 et D5 en dépendent.
- Le pseudonyme est une empreinte non salée : il est retrouvable pour qui connaît déjà l'e-mail. Il empêche la lecture directe, pas la corrélation.

### Si l'hypothèse change

**Portelune dispose d'un SOC** : on exporte vers son SIEM. Nos détections deviennent ses règles, et C19 continue de les valider.

### Trace (commit ou run)

- `infra/surveillance.tf`, `app/coffre/journal.py` : [commit](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/commit/df0151232b6770719b65548f7e16866249a9c915), [commit](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/commit/36e8c3bb1a7d6ab12595f2f3e37462b43f490c61)
- [test-detection #1](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/actions/runs/48437527508) : attaque simulée, événements D1 et D3 reçus dans Application Insights **et** alerte déclenchée
- [surveillance #1](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/actions/runs/48437435876) : C16 en échec (403 `listSecrets`), issue [#8](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/issues/8) ouverte par l'astreinte ; corrigé par la [PR #9](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/pull/9) ; [surveillance #2](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/actions/runs/48442716765) vert. La détection d'une modification manuelle provoquée reste à démontrer
