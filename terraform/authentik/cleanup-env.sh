#!/usr/bin/env bash
# -------------------------------------------------------------------
# Cleanup ephemeral Terraform tokens from Authentik.
# Deletes tokens more than an hour old, and optionally the current session's.
# Age comes from the name (terraform-<epoch>, set by setup-env.sh): Authentik
# gives an expired API token a new key and expiry instead of deleting it.
#
# Usage:
#   ./cleanup-env.sh           # Delete tokens over an hour old
#   ./cleanup-env.sh --all     # Also delete current session token
# -------------------------------------------------------------------

set -euo pipefail

AUTHENTIK_HOST="login.sfmix.org"
AUTHENTIK_CONTAINER="authentik-server-1"
DELETE_ALL="${1:-}"

echo "==> Cleaning up old Terraform tokens on ${AUTHENTIK_HOST}..."

DELETED=$(ssh "${AUTHENTIK_HOST}" \
  "docker exec ${AUTHENTIK_CONTAINER} ak shell -c \"
import time
from authentik.core.models import Token, TokenIntents
tokens = Token.objects.filter(identifier__regex=r'^terraform-[0-9]+\$', intent=TokenIntents.INTENT_API)
old = [t.pk for t in tokens if int(t.identifier.split('-')[1]) < time.time() - 3600]
Token.objects.filter(pk__in=old).delete()
print(len(old))
\"" 2>/dev/null | tail -1)

echo "    Deleted ${DELETED} old token(s)."

if [[ "${DELETE_ALL}" == "--all" ]]; then
  echo "==> Deleting all Terraform tokens (including this session's)..."
  DELETED_ALL=$(ssh "${AUTHENTIK_HOST}" \
    "docker exec ${AUTHENTIK_CONTAINER} ak shell -c \"
from authentik.core.models import Token, TokenIntents
tokens = Token.objects.filter(
    identifier__startswith='terraform-',
    intent=TokenIntents.INTENT_API,
)
count = tokens.count()
tokens.delete()
print(count)
\"" 2>/dev/null | tail -1)
  echo "    Deleted ${DELETED_ALL} token(s) total."
fi

echo "==> Done."
