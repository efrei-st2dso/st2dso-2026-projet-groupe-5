package main

import rego.v1

# Règles appliquées au plan Terraform (conftest test tfplan.json). Une violation bloque le déploiement (C08).
# R1 à R3 reprennent le TP 3. R4 à R7 sont propres au coffre Portelune.

depot := "ghcr.io/efrei-st2dso/st2dso-2026-projet-groupe-5"

roles_autorises := {"Storage Blob Data Contributor", "Storage Blob Data Reader"}

cree_ou_modifie(rc) if {
	some action in rc.change.actions
	action in {"create", "update"}
}

changements(type) := [rc |
	some rc in input.resource_changes
	rc.type == type
	cree_ou_modifie(rc)
]

# R1 : aucun accès anonyme aux documents (M2)
deny contains msg if {
	some rc in changements("azurerm_storage_account")
	rc.change.after.allow_nested_items_to_be_public != false
	msg := sprintf("R1 [%s] : allow_nested_items_to_be_public doit valoir false", [rc.address])
}

deny contains msg if {
	some rc in changements("azurerm_storage_container")
	rc.change.after.container_access_type != "private"
	msg := sprintf("R1 [%s] : le conteneur doit être privé", [rc.address])
}

# R2 : HTTPS et TLS 1.2 minimum sur le stockage
deny contains msg if {
	some rc in changements("azurerm_storage_account")
	rc.change.after.https_traffic_only_enabled != true
	msg := sprintf("R2 [%s] : https_traffic_only_enabled doit valoir true", [rc.address])
}

deny contains msg if {
	some rc in changements("azurerm_storage_account")
	not rc.change.after.min_tls_version in {"TLS1_2", "TLS1_3"}
	msg := sprintf("R2 [%s] : TLS 1.2 minimum", [rc.address])
}

# R3 : pas de HTTP en clair sur l'ingress
deny contains msg if {
	some rc in changements("azurerm_container_app")
	some ingress in rc.change.after.ingress
	ingress.allow_insecure_connections != false
	msg := sprintf("R3 [%s] : allow_insecure_connections doit valoir false", [rc.address])
}

# R4 (E2) : clés de compte de stockage désactivées, l'accès passe par une identité
deny contains msg if {
	some rc in changements("azurerm_storage_account")
	rc.change.after.shared_access_key_enabled != false
	msg := sprintf("R4 [%s] : shared_access_key_enabled doit valoir false (aucune clé de stockage)", [rc.address])
}

# R5 (E1, E3) : on ne déploie que notre image, désignée par son digest (M7)
images contains [rc.address, container.image] if {
	some type in {"azurerm_container_app", "azurerm_container_app_job"}
	some rc in changements(type)
	some template in rc.change.after.template
	some container in template.container
}

deny contains msg if {
	some [adresse, image] in images
	not regex.match(sprintf("^%s@sha256:[a-f0-9]{64}$", [depot]), image)
	msg := sprintf("R5 [%s] : image '%s' refusée, attendu %s@sha256:<digest>", [adresse, image, depot])
}

# R6 (E5, M10) : un compte de stockage n'existe pas sans politique de rétention
deny contains msg if {
	some rc in changements("azurerm_storage_account")
	count([p |
		some p in input.resource_changes
		p.type == "azurerm_storage_management_policy"
		not "delete" in p.change.actions
	]) == 0
	msg := sprintf("R6 [%s] : aucune azurerm_storage_management_policy dans le plan", [rc.address])
}

# R7 (E2, moindre privilège) : l'application ne reçoit que des rôles sur les données Blob
deny contains msg if {
	some rc in changements("azurerm_role_assignment")
	not rc.change.after.role_definition_name in roles_autorises
	msg := sprintf("R7 [%s] : rôle '%s' interdit pour l'application", [rc.address, rc.change.after.role_definition_name])
}
