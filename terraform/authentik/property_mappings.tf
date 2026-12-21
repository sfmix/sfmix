# -------------------------------------------------------------------
# Custom property mappings — source (OAuth) and provider (scope)
# -------------------------------------------------------------------

# --- GitHub source mappings ---

resource "authentik_property_mapping_source_oauth" "github_user" {
  name       = "GitHub Admin User Mapping"
  expression = <<-EOT
import requests

gh_login = info.get("login", "")
gh_email = info.get("email", "")
gh_name = info.get("name", "") or gh_login

headers = {
    "Authorization": f"Bearer {token['access_token']}",
    "Accept": "application/vnd.github+json",
}

# GitHub omits email from profile if the user has it set to private.
# Fetch from /user/emails API to get the primary verified address.
if not gh_email:
    try:
        emails_resp = requests.get("https://api.github.com/user/emails", headers=headers, timeout=10)
        emails_resp.raise_for_status()
        for entry in emails_resp.json():
            if entry.get("primary") and entry.get("verified"):
                gh_email = entry["email"]
                break
    except Exception:
        pass

# Fetch org teams using the OAuth token
teams_url = "https://api.github.com/user/teams"
try:
    resp = requests.get(teams_url, headers=headers, timeout=10)
    resp.raise_for_status()
    teams = resp.json()
except Exception:
    teams = []

# Roles come from sfmix GitHub teams
sfmix_teams = {
    t.get("slug") for t in teams
    if t.get("organization", {}).get("login", "").lower() == "sfmix"
}
is_ix_admin = "ix-administrators" in sfmix_teams

# The account signing in: by its link to this source, else by email
from authentik.core.models import User
from authentik.sources.oauth.models import UserOAuthSourceConnection
connection = UserOAuthSourceConnection.objects.filter(source__slug="github", identifier=str(info.get("id"))).first()
existing = connection.user if connection else User.objects.filter(email=gh_email, is_active=True).first()

# Preserve manually-assigned groups not managed by OAuth sources
groups = [g.name for g in existing.groups.all() if g.name in {"authentik Admins"}] if existing else []

# PeeringDB owns the email of an account linked to both
if existing and UserOAuthSourceConnection.objects.filter(source__slug="peeringdb", user=existing).exists():
    gh_email = existing.email

if is_ix_admin and "${var.admin_group_name}" not in groups:
    groups.append("${var.admin_group_name}")
if "ix-volunteers" in sfmix_teams:
    groups.append("${var.volunteer_group_name}")

# Keep a chosen username. Someone with a role who has none yet gets None, which
# makes the source flows ask for one (usernames.tf). Everyone else is their email.
if existing and "@" not in existing.username:
    username = existing.username
elif {"${var.admin_group_name}", "${var.volunteer_group_name}"} & set(groups):
    username = None
else:
    username = gh_email

return {
    "username": username,
    "email": gh_email,
    "name": gh_name,
    "groups": groups,
    "attributes": {
        "github_login": gh_login,
        "github_teams": [
            {"org": t["organization"]["login"], "slug": t["slug"]}
            for t in teams
        ],
        "sfmix_ix_admin": is_ix_admin,
    },
}
EOT
}

resource "authentik_property_mapping_source_oauth" "github_group" {
  name       = "GitHub Group Mapping"
  expression = "return {\"name\": group_id}"
}

# --- PeeringDB source mappings ---

resource "authentik_property_mapping_source_oauth" "peeringdb_user" {
  name       = "PeeringDB User Mapping"
  expression = <<-EOT
pdb_name = info.get("name", "")
pdb_email = info.get("email", "")
pdb_sub = info.get("sub", str(info.get("id", "")))
networks = info.get("networks", [])

# PeeringDB may nest networks under a "data" key depending on scope version
if isinstance(networks, dict):
    networks = networks.get("data", [])
if not isinstance(networks, list):
    networks = []

# Build ASN group list for GroupUpdateStage
asn_groups = []
for n in networks:
    if not isinstance(n, dict):
        continue
    asn = n.get("asn")
    if asn:
        asn_groups.append("as" + str(asn))

# SFMIX IX Administrator path via PeeringDB:
# Users who admin AS12276 (SFMIX) get the admin group
sfmix_asns = {12276}
is_ix_admin = any(
    isinstance(n, dict) and n.get("asn") in sfmix_asns
    for n in networks
)
# The account signing in: by its link to this source, else by email
from authentik.core.models import User
from authentik.sources.oauth.models import UserOAuthSourceConnection
connection = UserOAuthSourceConnection.objects.filter(source__slug="peeringdb", identifier=str(pdb_sub)).first()
existing = connection.user if connection else User.objects.filter(email=pdb_email, is_active=True).first()

# Preserve manually-assigned groups not managed by OAuth sources. The volunteer
# group is GitHub-managed; a PeeringDB sign-in must not drop it.
preserved = [g.name for g in existing.groups.all() if g.name in {"authentik Admins", "${var.volunteer_group_name}"}] if existing else []
asn_groups = preserved + asn_groups

if is_ix_admin and "${var.admin_group_name}" not in asn_groups:
    asn_groups.append("${var.admin_group_name}")

# Same rule as the GitHub mapping: keep a chosen username, ask role holders who
# have none (None triggers the prompt), and use the email for participants.
if existing and "@" not in existing.username:
    username = existing.username
elif {"${var.admin_group_name}", "${var.volunteer_group_name}"} & set(asn_groups):
    username = None
else:
    username = pdb_email

return {
    "username": username,
    "name": pdb_name,
    "email": pdb_email,
    "groups": asn_groups,
    "attributes": {
        "peeringdb_id": pdb_sub,
        "peeringdb_name": pdb_name,
        "peeringdb_networks": [
            {"asn": n.get("asn"), "name": n.get("name", "")}
            for n in networks if isinstance(n, dict) and n.get("asn")
        ],
    },
}
EOT
}

resource "authentik_property_mapping_source_oauth" "peeringdb_group" {
  name       = "PeeringDB ASN Group Mapping"
  expression = "return {\"name\": group_id}"
}

# --- Custom scope mapping for OIDC providers ---

resource "authentik_property_mapping_provider_scope" "groups" {
  name        = "SFMIX: OpenID 'groups'"
  scope_name  = "groups"
  description = "Include ASN groups, ${var.admin_group_name} and ${var.volunteer_group_name}"
  expression  = <<-EOT
import re
groups = [g.name for g in request.user.ak_groups.all()]
# Filter to asNNNN pattern or the role groups
roles = {"${var.admin_group_name}", "${var.volunteer_group_name}"}
return {"groups": [g for g in groups if re.match(r'^as\d+$', g, re.I) or g in roles]}
EOT
}
