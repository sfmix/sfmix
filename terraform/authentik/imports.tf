# -------------------------------------------------------------------
# Import blocks — map existing Authentik resources to Terraform state
#
# These allow `terraform plan` to work without a pre-existing .tfstate.
# Each operator starts fresh: init → plan → apply.
# -------------------------------------------------------------------

# --- Groups ---

import {
  to = authentik_group.ix_administrators
  id = "251bfffb-5a05-466c-b1d9-5fd394154d38"
}

import {
  to = authentik_group.ix_volunteers
  id = "ff56d99f-1e4d-4090-b1b8-f4877c5d343b"
}

import {
  to = authentik_group.authentik_admins
  id = "bb9786e1-707e-4c2e-adc0-bea0f42af51b"
}

# --- Property mappings (source) ---

import {
  to = authentik_property_mapping_source_oauth.github_user
  id = "005bc14a-e7a0-4d67-9b9e-2b75b03222c3"
}

import {
  to = authentik_property_mapping_source_oauth.github_group
  id = "0fc222ce-ef66-41e6-b574-0c23359a0ac2"
}

import {
  to = authentik_property_mapping_source_oauth.peeringdb_user
  id = "aab52190-3feb-4752-9bc9-cadd9662c8dd"
}

import {
  to = authentik_property_mapping_source_oauth.peeringdb_group
  id = "6e4d2887-e84b-4938-9484-032c126bf649"
}

# --- Property mappings (provider scope) ---

import {
  to = authentik_property_mapping_provider_scope.groups
  id = "c174b1b6-91d2-4bb0-a6c9-7c8ed4d73ae1"
}

# --- Sources ---

import {
  to = authentik_source_oauth.github
  id = "github"
}

import {
  to = authentik_source_oauth.peeringdb
  id = "peeringdb"
}

# --- Providers ---

import {
  to = authentik_provider_oauth2.grafana
  id = "1"
}

import {
  to = authentik_provider_oauth2.portal
  id = "2"
}

import {
  to = authentik_provider_oauth2.looking_glass
  id = "3"
}

import {
  to = authentik_provider_oauth2.looking_glass_api
  id = "4"
}

import {
  to = authentik_provider_proxy.proxied["alertmanager"]
  id = "5"
}

import {
  to = authentik_provider_proxy.proxied["sflow-rt"]
  id = "6"
}

import {
  to = authentik_provider_proxy.proxied["prometheus"]
  id = "7"
}

import {
  to = authentik_provider_proxy.proxied["www-staging"]
  id = "8"
}

import {
  to = authentik_provider_oauth2.netbox
  id = "9"
}

# --- Applications ---

import {
  to = authentik_application.grafana
  id = "grafana"
}

import {
  to = authentik_application.portal
  id = "portal"
}

import {
  to = authentik_application.looking_glass
  id = "looking-glass"
}

import {
  to = authentik_application.looking_glass_api
  id = "looking-glass-api"
}

import {
  to = authentik_application.netbox
  id = "netbox"
}

import {
  to = authentik_application.proxied["alertmanager"]
  id = "alertmanager"
}

import {
  to = authentik_application.proxied["prometheus"]
  id = "prometheus"
}

import {
  to = authentik_application.proxied["sflow-rt"]
  id = "sflow-rt"
}

import {
  to = authentik_application.proxied["www-staging"]
  id = "www-staging"
}

# --- Policies ---

import {
  to = authentik_policy_expression.require_admin_group
  id = "59f6e34e-8e70-48b6-8a0e-5f816b53256e"
}

import {
  to = authentik_policy_expression.require_netbox_role
  id = "30dd0c6b-8e93-4454-8295-00f65e0a45c0"
}

import {
  to = authentik_policy_binding.grafana_require_admin_group
  id = "f34bca09-ba43-4dce-b0fd-416eaec7896d"
}

import {
  to = authentik_policy_binding.netbox_require_role
  id = "c05175aa-1ae4-4779-ad1e-da505aee4749"
}

import {
  to = authentik_policy_binding.proxied_require_admin_group["alertmanager"]
  id = "6920e176-51ab-4e75-aa69-22acfa8605a6"
}

import {
  to = authentik_policy_binding.proxied_require_admin_group["prometheus"]
  id = "177a2ef1-2807-4e51-9e15-d5fab099780a"
}

import {
  to = authentik_policy_binding.proxied_require_admin_group["sflow-rt"]
  id = "f0c5e5f6-31b0-48c8-bd7c-528d23c5cb4e"
}

import {
  to = authentik_policy_binding.proxied_require_admin_group["www-staging"]
  id = "a878d6f4-500d-4d27-8d3e-b8eaffc6ced2"
}

# --- Outposts ---

# The embedded outpost is created by authentik itself; import it so its
# provider list is managed here.
import {
  to = authentik_outpost.embedded
  id = "d19836d6-8ddf-4d9e-af5e-9b9d7d5dc9b9"
}

# --- Brand ---

import {
  to = authentik_brand.sfmix
  id = "e290f11e-2416-470e-9dd1-47807837fecf"
}

# --- Custom authentication flow ---

import {
  to = authentik_flow.sfmix_authentication
  id = "sfmix-authentication"
}

import {
  to = authentik_flow.device_code
  id = "default-device-code-flow"
}

import {
  to = authentik_stage_identification.sfmix_source_select
  id = "c2a63956-6547-4cb3-a9c7-fee9755fe002"
}

import {
  to = authentik_flow_stage_binding.sfmix_auth_source_select
  id = "9f984a3b-7f97-42d7-91d7-d7b51fa250a0"
}

# --- System settings and stock objects (system.tf) ---

import {
  to = authentik_system_settings.settings
  id = "settings"
}

import {
  to = authentik_stage_user_login.default_authentication
  id = "1dbf8590-0f17-49de-a7dd-4f2a2dfa25ca"
}

# --- Usernames for role holders (usernames.tf) ---

import {
  to = authentik_flow.source["authentication"]
  id = "sfmix-source-authentication"
}

import {
  to = authentik_flow.source["enrollment"]
  id = "sfmix-source-enrollment"
}

import {
  to = authentik_flow_stage_binding.source_login["authentication"]
  id = "0713f7e7-be43-4de3-a754-87ece6bbb432"
}

import {
  to = authentik_flow_stage_binding.source_login["enrollment"]
  id = "550f0da4-e0e9-4a2d-90ef-acbfece3416e"
}

import {
  to = authentik_flow_stage_binding.source_username["authentication"]
  id = "3cbc3800-0ee5-4cab-a82e-c851b92036c2"
}

import {
  to = authentik_flow_stage_binding.source_username["enrollment"]
  id = "5ba150fe-278b-4924-a53f-d356f8c5d2b8"
}

import {
  to = authentik_flow_stage_binding.source_write["authentication"]
  id = "ed3c57fb-df70-49ef-a9bc-784b9af2ae5d"
}

import {
  to = authentik_flow_stage_binding.source_write["enrollment"]
  id = "d392fd87-b1a7-4311-af51-1b6b9fddd7dd"
}

import {
  to = authentik_policy_binding.source_flow_is_source_sign_in["authentication"]
  id = "2a28446d-4ede-40a9-833d-cc40e8fbc45d"
}

import {
  to = authentik_policy_binding.source_flow_is_source_sign_in["enrollment"]
  id = "1a497f98-75c3-4cab-b0f6-ea9cb62044a3"
}

import {
  to = authentik_policy_binding.source_username_needed["authentication"]
  id = "94321ccd-c554-411c-b011-465d6bd3b527"
}

import {
  to = authentik_policy_binding.source_username_needed["enrollment"]
  id = "fbacec1d-8b1c-4f72-83f6-e1546056a8c6"
}

import {
  to = authentik_policy_expression.is_source_sign_in
  id = "45230a21-7659-4b4b-9772-9cc7696d8f6f"
}

import {
  to = authentik_policy_expression.username_needed
  id = "7aa91e3b-1eec-40f8-a45d-a0aa13090282"
}

import {
  to = authentik_policy_expression.username_valid
  id = "00c5d538-ba05-437c-9cf6-03eb6c797cb3"
}

import {
  to = authentik_stage_prompt.username
  id = "1b21b4f6-8a82-4bc1-af9a-8c8ee5c91ad5"
}

import {
  to = authentik_stage_prompt_field.username
  id = "26cc2db6-9f36-4fdf-a384-767d88ed601d"
}

import {
  to = authentik_stage_user_login.source
  id = "eb1f866f-7e49-49e3-8af1-bab76fbb26d8"
}

import {
  to = authentik_stage_user_write.source["authentication"]
  id = "cf0e1b27-2714-4a39-b64f-2564c9bf90c4"
}

import {
  to = authentik_stage_user_write.source["enrollment"]
  id = "28a6226b-e598-4ac8-816f-874fd994c9e0"
}

import {
  to = authentik_rbac_role.directory_reader
  id = "4985ec7b-0703-4051-9213-98a47c1942da"
}

# Its two authentik_rbac_permission_role grants cannot be imported (the provider
# looks them up by role, which an import does not have). A fresh-state plan shows
# them as "2 to add"; applying that grants them again.
import {
  to = authentik_user.portal_directory
  id = "40"
}

import {
  to = authentik_token.portal_directory
  id = "portal-directory"
}
