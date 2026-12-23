from django.utils.functional import SimpleLazyObject

from . import policy


def context(request):
    """Whether base.html shows the Votes link: only when there is something behind it."""
    if getattr(request, "urlconf", None) or not hasattr(request, "user") or not request.user.is_authenticated:
        return {}
    return {"show_votes": SimpleLazyObject(lambda: policy.visible(request).exists())}
