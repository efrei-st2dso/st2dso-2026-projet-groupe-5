terraform {
  required_version = ">= 1.6"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.80"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

provider "azurerm" {
  features {}
  # L'identité du pipeline n'a de droits que sur le resource group du projet (AZURE.md).
  resource_provider_registrations = "none"
  # Les clés du compte de stockage sont désactivées : le provider passe par Entra ID.
  storage_use_azuread = true
}
