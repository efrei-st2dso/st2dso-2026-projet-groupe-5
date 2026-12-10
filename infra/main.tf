data "azurerm_resource_group" "rg" {
  name = var.resource_group_name
}

resource "random_string" "suffixe" {
  length  = 6
  upper   = false
  special = false
}

locals {
  prefixe = "projet-g5" # noms uniques dans l'environnement Container Apps partagé (AZURE.md)
  tags = {
    projet = "portelune-coffre"
    groupe = "5"
    gere   = "terraform"
  }
}

# --- Stockage : métadonnées (JSON) et documents ---------------------------------------------------

# Trivy config (TP 3 : deux scanners croisés) : AZU-0012 est le même constat que CKV_AZURE_59, accepté.
#trivy:ignore:AZU-0012
resource "azurerm_storage_account" "coffre" {
  # Résultats Checkov triés (docs/projet/chaine.md, tableau Résultats). Toute exception passe par CODEOWNERS.
  #checkov:skip=CKV_AZURE_59:Accès réseau public requis, l'environnement Container Apps partagé n'est pas dans notre VNet. Compensé par R4 (aucune clé) et l'accès par identité.
  #checkov:skip=CKV2_AZURE_33:Endpoint privé impossible sans VNet dans l'environnement partagé. Même compensation que CKV_AZURE_59.
  #checkov:skip=CKV_AZURE_206:LRS accepté. Documents transitoires (30 jours), le candidat peut redéposer. Budget commun.
  #checkov:skip=CKV_AZURE_33:Aucune file Queue n'est utilisée, le contrôle ne s'applique pas.
  #checkov:skip=CKV2_AZURE_38:Soft delete refusé volontairement, il conserverait les documents au-delà de J+30 (M10).
  #checkov:skip=CKV2_AZURE_1:Clés gérées par Microsoft acceptées. Une clé client imposerait la purge protection du Key Vault, incompatible avec la suppression du projet.
  name                     = "stcoffreg5${random_string.suffixe.result}"
  resource_group_name      = data.azurerm_resource_group.rg.name
  location                 = data.azurerm_resource_group.rg.location
  account_tier             = "Standard"
  account_replication_type = "LRS"
  min_tls_version          = "TLS1_2"

  https_traffic_only_enabled = true
  # Trouvé par Trivy (AZU-0061), pas par Checkov : double chiffrement au repos, sans coût.
  infrastructure_encryption_enabled = true
  allow_nested_items_to_be_public   = false
  # E2 : aucune clé de compte ni SAS de compte. Seules les identités Entra ID accèdent aux données.
  shared_access_key_enabled       = false
  default_to_oauth_authentication = true

  # Pas de soft delete ni de versionnage : un document supprimé à J+30 doit disparaître vraiment.
  blob_properties {
    versioning_enabled = false
  }

  tags = local.tags
}

resource "azurerm_storage_container" "meta" {
  #checkov:skip=CKV2_AZURE_21:Corrigé autrement, par le paramètre de diagnostic azurerm_monitor_diagnostic_setting.blobs (StorageRead), que Checkov ne détecte pas.
  name                  = "meta"
  storage_account_id    = azurerm_storage_account.coffre.id
  container_access_type = "private"
}

resource "azurerm_storage_container" "documents" {
  #checkov:skip=CKV2_AZURE_21:Corrigé autrement, par le paramètre de diagnostic azurerm_monitor_diagnostic_setting.blobs (StorageRead), que Checkov ne détecte pas.
  name                  = "documents"
  storage_account_id    = azurerm_storage_account.coffre.id
  container_access_type = "private"
}

# Filet de sécurité de la rétention : si le job de purge ne tournait plus, aucun document ne dépasse 180 jours.
resource "azurerm_storage_management_policy" "retention" {
  storage_account_id = azurerm_storage_account.coffre.id

  rule {
    name    = "filet-documents-180j"
    enabled = true
    filters {
      blob_types   = ["blockBlob"]
      prefix_match = ["documents/"]
    }
    actions {
      base_blob {
        delete_after_days_since_creation_greater_than = 180
      }
    }
  }
}

# --- Application et jobs ----------------------------------------------------------------------------

locals {
  env_communes = {
    STOCKAGE            = "azure"
    STORAGE_ACCOUNT_URL = azurerm_storage_account.coffre.primary_blob_endpoint
    VERSION             = var.version_code
  }
}

resource "azurerm_container_app" "coffre" {
  name                         = "${local.prefixe}-coffre"
  container_app_environment_id = var.container_app_environment_id
  resource_group_name          = data.azurerm_resource_group.rg.name
  revision_mode                = "Single"
  tags                         = local.tags

  identity {
    type = "SystemAssigned"
  }

  secret {
    name  = "appinsights"
    value = azurerm_application_insights.coffre.connection_string
  }

  template {
    min_replicas = 0
    max_replicas = 2

    container {
      name   = "api"
      image  = var.image
      cpu    = 0.25
      memory = "0.5Gi"

      dynamic "env" {
        for_each = local.env_communes
        content {
          name  = env.key
          value = env.value
        }
      }

      env {
        name        = "APPLICATIONINSIGHTS_CONNECTION_STRING"
        secret_name = "appinsights"
      }

      liveness_probe {
        transport = "HTTP"
        port      = 8000
        path      = "/health"
      }
    }
  }

  ingress {
    external_enabled           = true
    target_port                = 8000
    allow_insecure_connections = false

    traffic_weight {
      latest_revision = true
      percentage      = 100
    }
  }
}

# Purge nocturne des dossiers dont la décision date de plus de 30 jours.
resource "azurerm_container_app_job" "purge" {
  name                         = "${local.prefixe}-purge"
  location                     = data.azurerm_resource_group.rg.location
  resource_group_name          = data.azurerm_resource_group.rg.name
  container_app_environment_id = var.container_app_environment_id
  replica_timeout_in_seconds   = 600
  tags                         = local.tags

  identity {
    type = "SystemAssigned"
  }

  schedule_trigger_config {
    cron_expression = "17 2 * * *"
  }

  template {
    container {
      name    = "purge"
      image   = var.image
      cpu     = 0.25
      memory  = "0.5Gi"
      command = ["python", "-m", "coffre.purge"]

      dynamic "env" {
        for_each = local.env_communes
        content {
          name  = env.key
          value = env.value
        }
      }
    }
  }
}

# Création des comptes agents à partir d'une empreinte de mot de passe (coffre/admin.py).
resource "azurerm_container_app_job" "admin" {
  name                         = "${local.prefixe}-admin"
  location                     = data.azurerm_resource_group.rg.location
  resource_group_name          = data.azurerm_resource_group.rg.name
  container_app_environment_id = var.container_app_environment_id
  replica_timeout_in_seconds   = 300
  tags                         = local.tags

  identity {
    type = "SystemAssigned"
  }

  manual_trigger_config {
    parallelism              = 1
    replica_completion_count = 1
  }

  template {
    container {
      name    = "admin"
      image   = var.image
      cpu     = 0.25
      memory  = "0.5Gi"
      command = ["python", "-m", "coffre.admin"]

      dynamic "env" {
        for_each = local.env_communes
        content {
          name  = env.key
          value = env.value
        }
      }
    }
  }
}

# --- Accès aux données par identité managée -----------------------------------------------------------

resource "azurerm_role_assignment" "coffre" {
  for_each = {
    api   = azurerm_container_app.coffre.identity[0].principal_id
    purge = azurerm_container_app_job.purge.identity[0].principal_id
    admin = azurerm_container_app_job.admin.identity[0].principal_id
  }
  scope                = azurerm_storage_account.coffre.id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = each.value
  principal_type       = "ServicePrincipal"
}
