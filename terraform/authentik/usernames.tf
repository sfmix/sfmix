# -------------------------------------------------------------------
# Usernames for IX Administrators and IX Volunteers
#
# Participants are known by their email. People with a role pick a short,
# unique username the first time they sign in, and every app then receives it
# as preferred_username. The source mappings (property_mappings.tf) leave the
# username out when one is still needed; these flows then ask for it.
# They replace authentik's default source flows, and are all ours: nothing here
# reuses a blueprint-managed stage. Both write the user's email, name and
# attributes at every sign-in.
# -------------------------------------------------------------------

locals {
  source_flows = {
    authentication = {
      # Same requirement as authentik's default source flows
      require = "require_unauthenticated"
      create  = "never_create"
    }
    enrollment = {
      require = "none"
      create  = "always_create"
    }
  }
}

resource "authentik_stage_user_write" "source" {
  for_each = local.source_flows

  name                     = "SFMIX Source ${title(each.key)} Write"
  user_creation_mode       = each.value.create
  create_users_as_inactive = false
}

resource "authentik_stage_user_login" "source" {
  name             = "SFMIX Source Login"
  session_duration = "hours=8"
}

resource "authentik_flow" "source" {
  for_each = local.source_flows

  name               = "SFMIX Source ${title(each.key)}"
  title              = "Welcome to SFMIX"
  slug               = "sfmix-source-${each.key}"
  designation        = each.key
  authentication     = each.value.require
  policy_engine_mode = "any"
}

resource "authentik_policy_expression" "is_source_sign_in" {
  name       = "SFMIX: Is Source Sign-in"
  expression = "return ak_is_sso_flow"
}

resource "authentik_policy_binding" "source_flow_is_source_sign_in" {
  for_each = local.source_flows

  target = authentik_flow.source[each.key].uuid
  policy = authentik_policy_expression.is_source_sign_in.id
  order  = 0
}

# --- The username prompt ---

resource "authentik_policy_expression" "username_needed" {
  name       = "SFMIX: Username Needed"
  expression = "return \"username\" not in context.get(\"prompt_data\", {})"
}

resource "authentik_policy_expression" "username_valid" {
  name = "SFMIX: Username Valid"
  expression = chomp(<<-EOT
import re
from authentik.core.models import User

username = context["prompt_data"]["username"]
if not re.fullmatch(r"[a-z][a-z0-9_-]{1,30}", username):
    ak_message("Use 2 to 31 characters: lowercase letters, digits, - and _, starting with a letter.")
    return False
reserved = {"admin", "administrator", "root", "sfmix", "netbox", "grafana"}
if username in reserved or User.objects.filter(username__iexact=username).exists():
    ak_message("That username is already taken.")
    return False
return True
EOT
  )
}

resource "authentik_stage_prompt_field" "username" {
  name        = "sfmix-username"
  field_key   = "username"
  label       = "Username"
  type        = "username"
  required    = true
  placeholder = "for example jsmith"
  sub_text    = "Pick the short username you want on SFMIX systems, such as your usual Unix login. Only an administrator can change it later."
  order       = 0
}

resource "authentik_stage_prompt" "username" {
  name                = "SFMIX Choose Username"
  fields              = [authentik_stage_prompt_field.username.id]
  validation_policies = [authentik_policy_expression.username_valid.id]
}

resource "authentik_flow_stage_binding" "source_username" {
  for_each = local.source_flows

  target = authentik_flow.source[each.key].uuid
  stage  = authentik_stage_prompt.username.id
  order  = 0

  evaluate_on_plan     = false
  re_evaluate_policies = true
}

resource "authentik_policy_binding" "source_username_needed" {
  for_each = local.source_flows

  target = authentik_flow_stage_binding.source_username[each.key].id
  policy = authentik_policy_expression.username_needed.id
  order  = 0
}

resource "authentik_flow_stage_binding" "source_write" {
  for_each = local.source_flows

  target = authentik_flow.source[each.key].uuid
  stage  = authentik_stage_user_write.source[each.key].id
  order  = 10
}

resource "authentik_flow_stage_binding" "source_login" {
  for_each = local.source_flows

  target = authentik_flow.source[each.key].uuid
  stage  = authentik_stage_user_login.source.id
  order  = 20
}
