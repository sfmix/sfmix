# -------------------------------------------------------------------
# Instance-wide settings and the one stock object we changed. Both
# exist on every authentik install; they are imported, not created.
# -------------------------------------------------------------------

resource "authentik_system_settings" "settings" {
  base_url                     = "https://login.sfmix.org"
  avatars                      = "gravatar,initials"
  default_token_duration       = "minutes=30"
  default_token_length         = 60
  default_user_change_email    = false
  default_user_change_name     = true
  default_user_change_username = false
  event_retention              = "days=365"
  gdpr_compliance              = true
  impersonation                = true
  reputation_lower_limit       = -5
  reputation_upper_limit       = 5
  pagination_default_page_size = 20
  pagination_max_page_size     = 100

  # The terraform provider's own default turns core_default_app_access off, which
  # would refuse everyone on any application without a policy (portal, LG).
  flags = jsonencode({
    core_default_app_access                = true
    enterprise_audit_include_expanded_diff = false
    flows_continuous_login                 = false
    flows_refresh_others                   = false
  })
}

# Login stage of authentik's stock username/password flow. The login page does
# not offer that flow; akadmin uses it when the OAuth sources are unavailable.
resource "authentik_stage_user_login" "default_authentication" {
  name             = "default-authentication-login"
  session_duration = "hours=8"
}
