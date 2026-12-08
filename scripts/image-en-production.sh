#!/usr/bin/env bash
# À sourcer après azure/login. Exporte l'image et la version actuellement en production, pour que
# « terraform plan » compare l'infra sans proposer de changer l'image (PR, détection de dérive).
# Au tout premier déploiement, l'application n'existe pas : un digest neutre est utilisé.
APP="projet-g5-coffre"
IMAGE_PROD=$(az containerapp show -n "$APP" -g "$RG" --query "properties.template.containers[0].image" -o tsv 2>/dev/null || true)
VERSION_PROD=$(az containerapp show -n "$APP" -g "$RG" --query "properties.template.containers[0].env[?name=='VERSION'].value | [0]" -o tsv 2>/dev/null || true)
export TF_VAR_image="${IMAGE_PROD:-ghcr.io/efrei-st2dso/st2dso-2026-projet-groupe-5@sha256:0000000000000000000000000000000000000000000000000000000000000000}"
export TF_VAR_version_code="${VERSION_PROD:-inconnue}"
echo "Image en production : $TF_VAR_image (version $TF_VAR_version_code)"
