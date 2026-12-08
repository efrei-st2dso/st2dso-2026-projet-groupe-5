#!/usr/bin/env bash
# E3 : quel code, quelles dépendances, quel pipeline ont produit la version en production ?
# Prérequis : az (connecté, lecture suffit), cosign, gh, jq.
set -euo pipefail
RG="${RG:-rg-st2dso-projet-groupe-5}"
SIGNATAIRE="https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-5/.github/workflows/livraison.yml@refs/heads/main"
EMETTEUR="https://token.actions.githubusercontent.com"

image=$(az containerapp show -n projet-g5-coffre -g "$RG" --query "properties.template.containers[0].image" -o tsv)
echo "1. Image servie : $image"

echo "2. Signature : produite par livraison.yml sur main ?"
cosign verify "$image" --certificate-identity "$SIGNATAIRE" --certificate-oidc-issuer "$EMETTEUR" > /dev/null && echo "   oui"

echo "3. Provenance (code, workflow, run) :"
gh attestation verify "oci://$image" --repo efrei-st2dso/st2dso-2026-projet-groupe-5 --format json \
  | jq -r '.[0].verificationResult.signature.certificate | "   commit   \(.sourceRepositoryDigest)\n   workflow \(.buildSignerURI)\n   run      \(.runInvocationURI)"'

echo "4. Dépendances (SBOM attestée) :"
cosign verify-attestation --type cyclonedx "$image" --certificate-identity "$SIGNATAIRE" --certificate-oidc-issuer "$EMETTEUR" 2>/dev/null \
  | head -1 | jq -r '.payload' | base64 -d | jq -r '.predicate.components[] | "   \(.name) \(.version)"' | sort -u
