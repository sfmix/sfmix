"""NetBox SSO pipeline steps, referenced from SOCIAL_AUTH_PIPELINE.

They map authentik groups (the OIDC `groups` claim) to NetBox access, afresh at
every sign-in, so a change in authentik applies the next time someone signs in.

NetBox star-imports this module at the end of settings.py; the empty __all__
keeps these helpers out of the settings namespace.
"""

__all__ = []

# Members are NetBox superusers.
SUPERUSER_ROLE = "IX Administrators"
# Members join the NetBox group of the same name, whose object permissions are
# defined in netbox_schema.playbook.yml.
GROUP_ROLES = ("IX Volunteers",)


def _claimed(response):
    return set(response.get("groups") or []) & {SUPERUSER_ROLE, *GROUP_ROLES}


def require_role(backend, response, *args, **kwargs):
    """Refuse anyone without a role, before a user is looked up or created."""
    if not _claimed(response):
        from social_core.exceptions import AuthForbidden

        raise AuthForbidden(backend)


def apply_role(user, response, *args, **kwargs):
    """Set superuser and role groups to exactly what authentik says."""
    from users.models import Group

    claimed = _claimed(response)
    is_superuser = SUPERUSER_ROLE in claimed
    if user.is_superuser != is_superuser:
        user.is_superuser = is_superuser
        user.save(update_fields=["is_superuser"])
    for name in GROUP_ROLES:
        group, _ = Group.objects.get_or_create(name=name)
        (user.groups.add if name in claimed else user.groups.remove)(group)
