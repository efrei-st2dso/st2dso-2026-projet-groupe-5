variable "resource_group_name" {
  description = "Resource group du projet (variable AZURE_RESOURCE_GROUP)"
  type        = string
}

variable "container_app_environment_id" {
  description = "Environnement Container Apps partagé (variable AZURE_CONTAINER_APP_ENVIRONMENT_ID)"
  type        = string
}

variable "image" {
  description = "Image à déployer, toujours par digest et depuis le registre du dépôt"
  type        = string

  validation {
    condition     = can(regex("^ghcr\\.io/efrei-st2dso/st2dso-2026-projet-groupe-5@sha256:[a-f0-9]{64}$", var.image))
    error_message = "L'image doit venir de ghcr.io/efrei-st2dso/st2dso-2026-projet-groupe-5 et être désignée par son digest."
  }
}

variable "version_code" {
  description = "SHA du commit déployé, affiché par /health"
  type        = string
  default     = "inconnue"
}

variable "email_alertes" {
  description = "Adresse de l'astreinte (variable ALERT_EMAIL)"
  type        = string
}
