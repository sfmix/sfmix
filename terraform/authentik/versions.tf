terraform {
  required_version = ">= 1.5"

  required_providers {
    authentik = {
      source = "goauthentik/authentik"
      # Keep on the server's minor version (ansible authentik_authentik.tag): a
      # newer provider rejects the older server's API responses.
      version = "~> 2026.8.0"
    }
  }
}

# Configured via environment variables:
#   AUTHENTIK_URL   = "https://login.sfmix.org/"
#   AUTHENTIK_TOKEN = "<api-token>"
provider "authentik" {}
