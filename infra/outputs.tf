output "url" {
  value = "https://${azurerm_container_app.coffre.ingress[0].fqdn}"
}

output "app_name" {
  value = azurerm_container_app.coffre.name
}

output "image" {
  value = var.image
}
