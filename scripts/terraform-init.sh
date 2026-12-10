#!/usr/bin/env bash
# Initialise Terraform sur l'état distant du projet, par l'identité fédérée du job (aucune clé de stockage).
set -euo pipefail
terraform -chdir=infra init -input=false \
  -backend-config="resource_group_name=${TFSTATE_RG}" \
  -backend-config="storage_account_name=${TFSTATE_SA}" \
  -backend-config="container_name=${TFSTATE_CT}" \
  -backend-config="key=coffre.tfstate"
