package main

import rego.v1

image_ok := "ghcr.io/efrei-st2dso/st2dso-2026-projet-groupe-5@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

stockage_ok := {
	"address": "azurerm_storage_account.coffre",
	"type": "azurerm_storage_account",
	"change": {"actions": ["create"], "after": {
		"allow_nested_items_to_be_public": false,
		"https_traffic_only_enabled": true,
		"min_tls_version": "TLS1_2",
		"shared_access_key_enabled": false,
	}},
}

politique := {
	"address": "azurerm_storage_management_policy.retention",
	"type": "azurerm_storage_management_policy",
	"change": {"actions": ["create"], "after": {}},
}

app(image) := {
	"address": "azurerm_container_app.coffre",
	"type": "azurerm_container_app",
	"change": {"actions": ["update"], "after": {
		"ingress": [{"allow_insecure_connections": false}],
		"template": [{"container": [{"image": image}]}],
	}},
}

role(nom) := {
	"address": "azurerm_role_assignment.x",
	"type": "azurerm_role_assignment",
	"change": {"actions": ["create"], "after": {"role_definition_name": nom}},
}

test_plan_conforme if {
	count(deny) == 0 with input as {"resource_changes": [stockage_ok, politique, app(image_ok), role("Storage Blob Data Contributor")]}
}

test_r4_cle_de_stockage if {
	s := json.patch(stockage_ok, [{"op": "replace", "path": "/change/after/shared_access_key_enabled", "value": true}])
	some msg in deny with input as {"resource_changes": [s, politique]}
	startswith(msg, "R4")
}

test_r5_tag_latest_refuse if {
	some msg in deny with input as {"resource_changes": [app("ghcr.io/efrei-st2dso/st2dso-2026-projet-groupe-5:latest")]}
	startswith(msg, "R5")
}

test_r5_autre_registre_refuse if {
	img := "docker.io/attaquant/coffre@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	some msg in deny with input as {"resource_changes": [app(img)]}
	startswith(msg, "R5")
}

test_r6_sans_retention if {
	some msg in deny with input as {"resource_changes": [stockage_ok]}
	startswith(msg, "R6")
}

test_r7_role_owner_refuse if {
	some msg in deny with input as {"resource_changes": [role("Owner")]}
	startswith(msg, "R7")
}

test_r1_conteneur_public if {
	c := {"address": "c", "type": "azurerm_storage_container", "change": {"actions": ["create"], "after": {"container_access_type": "blob"}}}
	some msg in deny with input as {"resource_changes": [c]}
	startswith(msg, "R1")
}
