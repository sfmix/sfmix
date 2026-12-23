# -------------------------------------------------------------------
# Read-only directory access for the portal (design doc 022)
# -------------------------------------------------------------------
# The portal lists the IX Administrators and IX Volunteers so work items can
# name people. This account can view users and groups, and nothing else.

resource "authentik_rbac_role" "directory_reader" {
  name = "Directory reader"
}

resource "authentik_rbac_permission_role" "directory_reader" {
  for_each   = toset(["authentik_core.view_user", "authentik_core.view_group"])
  role       = authentik_rbac_role.directory_reader.id
  permission = each.value
}

resource "authentik_user" "portal_directory" {
  username = "portal-directory"
  name     = "Portal directory sync"
  type     = "service_account"
  path     = "service-accounts"
  roles    = [authentik_rbac_role.directory_reader.id]
}

# The key is not read into Terraform (retrieve_key stays off). To fetch it for
# the Ansible vault, see README.md, "The portal's directory token".
resource "authentik_token" "portal_directory" {
  identifier  = "portal-directory"
  user        = authentik_user.portal_directory.id
  description = "Portal: read the operator groups (design doc 022)"
  intent      = "api"
  expiring    = false
}
