"""Who the operators are, from authentik (design doc 022, "The directory").

Reads the members of the two operator groups with a service account that can only
view users and groups. Names in work items point at Operator rows; access never
does (policy.py). The portal never writes to authentik.
"""
import logging

import httpx
from django.conf import settings
from django.db import transaction
from django.utils import timezone

from circuits.policy import groups

from .models import Operator, Place

log = logging.getLogger("work")

ADMINS, VOLUNTEERS = "IX Administrators", "IX Volunteers"
BUILT_IN = "akadmin"  # authentik's own first account, not a person


def _members(client, group):
    out, page = [], 1
    while page:
        r = client.get("/api/v3/core/users/", params={
            "groups_by_name": group, "is_active": "true", "include_groups": "false",
            "page": page, "page_size": 100})
        r.raise_for_status()
        body = r.json()
        out += body["results"]
        page = body["pagination"]["next"]
    return out


def _save(email, **fields):
    """Match on authentik's id, then email, so a changed address keeps its history."""
    aid = fields.get("authentik_id")
    op = (aid and Operator.objects.filter(authentik_id=aid).first()) or \
        Operator.objects.filter(email__iexact=email).first() or Operator()
    if not Operator.objects.filter(email__iexact=email).exclude(pk=op.pk).exists():
        op.email = email
    for k, v in fields.items():
        setattr(op, k, v)
    op.save()
    Place.objects.get_or_create(operator=op, defaults={"kind": Place.PERSON})
    return op


def sync():
    """Update Operator from authentik. Raises, changing nothing, if authentik is
    unreachable or reports no administrators, which can only be a mistake."""
    if not settings.AUTHENTIK_DIRECTORY_TOKEN:
        return {"skipped": "no AUTHENTIK_DIRECTORY_TOKEN"}
    with httpx.Client(base_url=settings.AUTHENTIK_URL, timeout=15,
                      headers={"Authorization": "Bearer " + settings.AUTHENTIK_DIRECTORY_TOKEN}) as client:
        found = {}
        for group, flag in ((ADMINS, "is_admin"), (VOLUNTEERS, "is_volunteer")):
            for u in _members(client, group):
                if u["username"] == BUILT_IN:
                    continue
                found.setdefault(u["pk"], {"user": u})[flag] = True
    if not any(f.get("is_admin") for f in found.values()):
        raise RuntimeError("authentik lists no IX Administrators; keeping the last directory")
    now, no_email = timezone.now(), 0
    with transaction.atomic():
        seen = []
        for pk, f in found.items():
            u = f["user"]
            if not u.get("email"):
                no_email += 1
                continue
            seen.append(_save(u["email"], authentik_id=pk, name=u.get("name") or u["username"],
                              is_admin=f.get("is_admin", False), is_volunteer=f.get("is_volunteer", False),
                              active=True, synced_at=now).pk)
        left = Operator.objects.filter(active=True).exclude(pk__in=seen).update(
            active=False, is_admin=False, is_volunteer=False)
    result = {"operators": len(seen), "left": left, "without_email": no_email}
    log.info("directory: %s", result)
    return result


def me(request):
    """The signed-in operator's row, made on first use so the tracker works
    before the first sync."""
    if not hasattr(request, "_work_operator"):
        u, g = request.user, groups(request)
        email = u.email or u.username
        op = Operator.objects.filter(email__iexact=email).first()
        if op is None or not op.active:
            op = _save(email, name=u.get_full_name() or email, active=True,
                       is_admin=ADMINS in g, is_volunteer=VOLUNTEERS in g)
        request._work_operator = op
    return request._work_operator
