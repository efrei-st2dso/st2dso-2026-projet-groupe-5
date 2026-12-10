# E5 et E6 : journaux, détections D1 à D5, notification de l'astreinte.

resource "azurerm_log_analytics_workspace" "coffre" {
  name                = "log-${local.prefixe}"
  location            = data.azurerm_resource_group.rg.location
  resource_group_name = data.azurerm_resource_group.rg.name
  sku                 = "PerGB2018"
  retention_in_days   = 30
  daily_quota_gb      = 0.5 # budget commun : plafond d'ingestion
  tags                = local.tags
}

resource "azurerm_application_insights" "coffre" {
  name                = "appi-${local.prefixe}"
  location            = data.azurerm_resource_group.rg.location
  resource_group_name = data.azurerm_resource_group.rg.name
  workspace_id        = azurerm_log_analytics_workspace.coffre.id
  application_type    = "other"
  tags                = local.tags
}

resource "azurerm_monitor_action_group" "astreinte" {
  name                = "ag-${local.prefixe}-astreinte"
  resource_group_name = data.azurerm_resource_group.rg.name
  short_name          = "astreinteg5"
  tags                = local.tags

  email_receiver {
    name                    = "astreinte"
    email_address           = var.email_alertes
    use_common_alert_schema = true
  }
}

# Une seule règle (coût), une alerte par détection grâce à la dimension « detection ».
# Seuils : D2 dès la première occurrence (l'interface ne la provoque jamais), les autres en rafale.
resource "azurerm_monitor_scheduled_query_rules_alert_v2" "detections" {
  name                 = "alerte-${local.prefixe}-detections"
  location             = data.azurerm_resource_group.rg.location
  resource_group_name  = data.azurerm_resource_group.rg.name
  scopes               = [azurerm_application_insights.coffre.id]
  severity             = 1
  evaluation_frequency = "PT5M"
  window_duration      = "PT10M"
  description          = "D1 énumération de liens, D2 accès à un dossier d'un autre agent, D3 force brute, D5 fichiers piégés"
  tags                 = local.tags

  criteria {
    query                   = <<-KQL
      traces
      | extend evenement = tostring(customDimensions.evenement), ip = tostring(customDimensions.ip)
      | where evenement in ("depot_jeton_invalide", "acces_refuse_dossier", "connexion_echouee", "fichier_rejete")
      | summarize n = count() by evenement, ip
      | where (evenement == "acces_refuse_dossier")
          or (evenement == "depot_jeton_invalide" and n >= 20)
          or (evenement == "connexion_echouee" and n >= 10)
          or (evenement == "fichier_rejete" and n >= 10)
      | extend detection = case(evenement == "depot_jeton_invalide", "D1",
                                evenement == "acces_refuse_dossier", "D2",
                                evenement == "connexion_echouee", "D3", "D5")
    KQL
    time_aggregation_method = "Count"
    operator                = "GreaterThan"
    threshold               = 0

    dimension {
      name     = "detection"
      operator = "Include"
      values   = ["*"]
    }

    failing_periods {
      minimum_failing_periods_to_trigger_alert = 1
      number_of_evaluation_periods             = 1
    }
  }

  action {
    action_groups = [azurerm_monitor_action_group.astreinte.id]
  }
}

# D4 : changement de droits ou de stockage dans le resource group, quel qu'en soit l'auteur.
# Le pipeline en fait aussi : chaque notification se rapproche d'un run (sinon, c'est une modification manuelle).
resource "azurerm_monitor_activity_log_alert" "changements_sensibles" {
  for_each = {
    roles     = "Microsoft.Authorization/roleAssignments/write"
    stockage  = "Microsoft.Storage/storageAccounts/write"
    retention = "Microsoft.Storage/storageAccounts/managementPolicies/write"
  }
  name                = "alerte-${local.prefixe}-d4-${each.key}"
  location            = "global"
  resource_group_name = data.azurerm_resource_group.rg.name
  scopes              = [data.azurerm_resource_group.rg.id]
  description         = "D4 : ${each.value} dans le resource group du projet"
  tags                = local.tags

  criteria {
    category       = "Administrative"
    operation_name = each.value
  }

  action {
    action_group_id = azurerm_monitor_action_group.astreinte.id
  }
}

# Résultat Checkov CKV2_AZURE_21 corrigé : chaque lecture, écriture et suppression de blob est journalisée.
# Complète l'événement applicatif « document_lu » : une lecture qui ne passerait pas par l'API se verrait ici.
resource "azurerm_monitor_diagnostic_setting" "blobs" {
  name                       = "diag-${local.prefixe}-blobs"
  target_resource_id         = "${azurerm_storage_account.coffre.id}/blobServices/default"
  log_analytics_workspace_id = azurerm_log_analytics_workspace.coffre.id

  enabled_log {
    category = "StorageRead"
  }
  enabled_log {
    category = "StorageWrite"
  }
  enabled_log {
    category = "StorageDelete"
  }
}
