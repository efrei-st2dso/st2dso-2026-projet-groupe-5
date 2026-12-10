# Configuration partielle : compte, conteneur et clé passés par le pipeline (-backend-config).
# Accès à l'état par l'identité fédérée du job, sans clé du compte de stockage.
terraform {
  backend "azurerm" {
    use_azuread_auth = true
    use_oidc         = true
  }
}
