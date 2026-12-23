"""Work items, their parts, and the equipment list (design doc 022, step 1).

Every view carries a policy decorator (policy.py); tests enforce it. Every change
to an item is recorded as an ItemEvent.
"""
import re
from urllib.parse import urlsplit

from django.conf import settings
from django.db import transaction
from django.db.models import Count, Q
from django.http import FileResponse, Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST

from . import equipment, files, policy, sites
from .directory import me
from .forms import ItemForm, PartForm
from .models import (Attachment, Comment, ItemEvent, ItemLink, ItemSite, Operator, Part, PartNeed, Place,
                     WorkItem)

NO_SITE = "none"
SPLIT_MAX = 100


def _flash(request, level, text):
    request.session["work_flash"] = request.session.get("work_flash", []) + [[level, text]]


def _render(request, template, ctx, status=200):
    ctx["flash"] = request.session.pop("work_flash", [])
    ctx["can_edit"] = policy.can_edit_work(request)
    return render(request, template, ctx, status=status)


def _log(item, request, what, old="", new=""):
    ItemEvent.objects.create(item=item, actor=me(request), what=what, old=str(old), new=str(new))
    item.save(update_fields=["updated_at"])


def _live():
    return (WorkItem.objects.filter(status__in=WorkItem.LIVE)
            .select_related("owner").prefetch_related("sites").annotate(need_count=Count("needs")))


def _operators():
    return Operator.objects.filter(active=True)


def _history(item):
    """Every change and comment, newest first. Comments stay whole on the page above."""
    rows = [{"at": e.at, "who": e.actor or "Import", "event": e} for e in item.events.select_related("actor")]
    rows += [{"at": c.at, "who": c.author or c.byline, "comment": c} for c in item.comments.select_related("author")]
    return sorted(rows, key=lambda r: r["at"], reverse=True)


# ── Lists ───────────────────────────────────────────────────────────────────

@policy.require_viewer
def items(request):
    g = request.GET
    q, status, owner = g.get("q", "").strip(), g.get("status", "live"), g.get("owner", "")
    chosen = g.getlist("site")
    rows = (WorkItem.objects.select_related("owner").prefetch_related("sites")
            .annotate(need_count=Count("needs", distinct=True)))
    if status == "live":
        rows = rows.filter(status__in=WorkItem.LIVE)
    elif status in dict(WorkItem.STATUSES):
        rows = rows.filter(status=status)
    if chosen:
        match = Q(pk__in=ItemSite.objects.filter(site__in=chosen).values("item"))
        if NO_SITE in chosen:
            match |= Q(sites__isnull=True)
        rows = rows.filter(match)
    if owner == "me":
        rows = rows.filter(owner=me(request))
    elif owner == "none":
        rows = rows.filter(owner=None)
    elif owner.isdigit():
        rows = rows.filter(owner_id=int(owner))
    if g.get("visit") in ("1", "0"):
        rows = rows.filter(needs_visit=g["visit"] == "1")
    if q:
        match = Q(title__icontains=q) | Q(description__icontains=q) | Q(jira_key__iexact=q)
        if q.lstrip("#").isdigit():
            match |= Q(pk=int(q.lstrip("#")))
        rows = rows.filter(match)
    if status in (WorkItem.DONE, WorkItem.DROPPED):
        rows = rows.order_by("-closed_at")
    return _render(request, "work/items.html", {
        "items": rows, "q": q, "status": status, "owner": owner, "visit": g.get("visit", ""), "chosen": chosen,
        "statuses": [("live", "Open and blocked"), *WorkItem.STATUSES, ("all", "All")],
        "operators": _operators(), "sites": sites.all_sites(), "today": timezone.localdate(),
        "filtered": bool(q or chosen or owner or g.get("visit") or status != "live")})


@policy.require_viewer
def by_site(request):
    live = list(_live())
    by_code = {}
    for i in live:
        for c in i.site_codes:
            by_code.setdefault(c, []).append(i)
    known = sites.all_sites()
    listed = {s["code"] for s in known}
    rows = known + [{"code": c, "name": ""} for c in sorted(by_code) if c not in listed]
    rows = [{"site": s, "visit": [i for i in by_code.get(s["code"], []) if i.needs_visit],
             "remote": [i for i in by_code.get(s["code"], []) if not i.needs_visit]} for s in rows]
    return _render(request, "work/by_site.html", {
        "rows": [r for r in rows if r["visit"] or r["remote"]],
        "quiet": [r["site"] for r in rows if not r["visit"] and not r["remote"]],
        "elsewhere": [i for i in live if not i.site_codes], "today": timezone.localdate()})


@policy.require_viewer
def equipment_list(request):
    """The needs of the open items at some sites, or of hand-picked items."""
    chosen = request.GET.getlist("site")
    picked = [int(i) for i in request.GET.getlist("item") if i.isdigit()]
    only_visit = request.GET.get("all") != "1"
    found = _live()
    if picked:
        found = found.filter(pk__in=picked)
    elif chosen:
        found = found.filter(pk__in=ItemSite.objects.filter(site__in=chosen).values("item"))
    else:
        found = found.none()
    if only_visit and not picked:
        found = found.filter(needs_visit=True)
    found = list(found)
    needs = (PartNeed.objects.filter(item__in=[i.pk for i in found])
             .select_related("part", "item", "place", "place__operator"))
    return _render(request, "work/equipment.html", {
        "rows": equipment.build(needs), "items": found, "chosen": chosen, "picked": picked,
        "only_visit": only_visit, "sites": sites.all_sites(),
        "without": [i for i in found if not i.need_count]})


# ── One item ────────────────────────────────────────────────────────────────

def _places():
    """Everywhere a part can be, as (value, label) groups. Site places have no row
    until one is used."""
    people = [("place:%d" % p.pk, str(p)) for p in
              Place.objects.filter(kind=Place.PERSON, operator__active=True).select_related("operator")]
    rooms = [("place:%d" % p.pk, p.name) for p in Place.objects.filter(kind=Place.STORAGE).order_by("name")]
    cabinets = [("site:" + c, "%s cabinet" % c) for c in sites.codes()]
    return [("Storage", rooms), ("People", sorted(people, key=lambda p: p[1].lower())), ("Sites", cabinets)]


def _place(value):
    kind, _, ref = (value or "").partition(":")
    if kind == "site" and ref in sites.codes():
        return Place.objects.get_or_create(site=ref, defaults={"kind": Place.SITE})[0]
    if kind == "place" and ref.isdigit():
        return Place.objects.filter(pk=int(ref)).first()
    return None


def _links(item):
    base = settings.IXP_NETBOX_URL.rstrip("/")
    if base.endswith("/api"):
        base = base[:-4]
    paths = {ItemLink.DEVICE: "/dcim/devices/%s/", ItemLink.CIRCUIT: "/circuits/circuits/%s/"}
    return [{"pk": l.pk, "url": base + paths[l.kind] % l.ref if l.kind in paths else l.ref,
             "label": l.label or ("%s %s" % (l.get_kind_display(), l.ref) if l.kind in paths else l.ref)}
            for l in item.links.order_by("id")]


@policy.require_viewer
def item(request, pk):
    it = get_object_or_404(WorkItem.objects.select_related("owner", "created_by"), pk=pk)
    needs = list(it.needs.select_related("part", "place", "place__operator"))
    for n in needs:
        n.place_value = ("site:" + n.place.site if n.place.kind == Place.SITE else "place:%d" % n.place_id) \
            if n.place else ""
    names = {s["code"]: s.get("name", "") for s in sites.all_sites()}
    attachments = list(it.attachments.select_related("by"))
    return _render(request, "work/item.html", {
        "item": it, "item_sites": [(c, names.get(c, "")) for c in it.site_codes], "needs": needs,
        "links": _links(it), "comments": it.comments.select_related("author"),
        "photos": [a for a in attachments if a.image_type], "files": [a for a in attachments if not a.image_type],
        "history": _history(it), "mine": it.owner_id == me(request).pk, "statuses": WorkItem.STATUSES,
        "states": PartNeed.STATES, "part_kinds": Part.KINDS, "places": _places(), "catalog": Part.objects.all(),
        "max_mb": files.MAX_BYTES // 1024 // 1024, "today": timezone.localdate(),
        "jira": "https://sfmix.atlassian.net/browse/" + it.jira_key if it.jira_key else ""})


SHOWN = {"title": "title", "priority": "priority", "needs_visit": "needs a visit", "owner": "owner",
         "due": "due date", "people_needed": "people needed", "hours": "hours"}


def _value(item, field):
    v = item.get_priority_display() if field == "priority" else getattr(item, field)
    if v is None:
        return "none"
    if isinstance(v, bool):
        return "yes" if v else "no"
    return "%g" % v if field == "hours" else str(v)


def _snapshot(item):
    return {f: _value(item, f) for f in SHOWN} | {"sites": ", ".join(item.site_codes) or "none"}


def _save_sites(item, codes):
    item.sites.exclude(site__in=codes).delete()
    have = set(item.sites.values_list("site", flat=True))
    ItemSite.objects.bulk_create(ItemSite(item=item, site=c) for c in codes if c not in have)
    item._prefetched_objects_cache = {}


def _item_form(request, form, title, item=None):
    codes = {s["code"]: s.get("name", "") for s in sites.all_sites()}
    return _render(request, "work/item_form.html", {
        "form": form, "me": me(request), "heading": title, "item": item,
        "sites": [(c, codes.get(c, "")) for c, _ in form.fields["sites"].choices],
        "chosen": form["sites"].value() or []}, status=400 if form.is_bound else 200)


@policy.require_editor
def item_new(request):
    if request.method != "POST":
        got = request.GET.getlist("site")
        return _item_form(request, ItemForm(initial={"sites": got, "needs_visit": bool(got)}), "New work item")
    form = ItemForm(request.POST)
    if not form.is_valid():
        return _item_form(request, form, "New work item")
    with transaction.atomic():
        it = form.save(commit=False)
        it.created_by = me(request)
        it.save()
        _save_sites(it, form.cleaned_data["sites"])
        _log(it, request, "created")
    return redirect("work:item", pk=it.pk)


@policy.require_editor
def item_edit(request, pk):
    it = get_object_or_404(WorkItem, pk=pk)
    before, text = _snapshot(it), it.description
    if request.method != "POST":
        return _item_form(request, ItemForm(instance=it), "Edit #%d" % pk, it)
    form = ItemForm(request.POST, instance=it)
    if not form.is_valid():
        return _item_form(request, form, "Edit #%d" % pk, it)
    with transaction.atomic():
        it = form.save()
        _save_sites(it, form.cleaned_data["sites"])
        after = _snapshot(it)
        for f, old in before.items():
            if after[f] != old:
                _log(it, request, SHOWN.get(f, f), old, after[f])
        if it.description != text:
            _log(it, request, "description", text, it.description)
    return redirect("work:item", pk=pk)


@require_POST
@policy.require_editor
def item_take(request, pk):
    """Assign to me."""
    with transaction.atomic():
        it = get_object_or_404(WorkItem.objects.select_for_update(), pk=pk)
        old, it.owner = _value(it, "owner"), me(request)
        if _value(it, "owner") != old:
            it.save()
            _log(it, request, "owner", old, it.owner)
    return redirect("work:item", pk=pk)


@require_POST
@policy.require_editor
def item_status(request, pk):
    it = get_object_or_404(WorkItem, pk=pk)
    new, reason = request.POST.get("status"), " ".join(request.POST.get("reason", "").split())[:300]
    if new not in dict(WorkItem.STATUSES):
        raise Http404
    if new == WorkItem.BLOCKED and not reason:
        _flash(request, "error", "Say what it is blocked on.")
        return redirect("work:item", pk=pk)
    old = it.get_status_display() + (": " + it.blocked_reason if it.blocked_reason else "")
    it.status, it.blocked_reason = new, reason if new == WorkItem.BLOCKED else ""
    shown = it.get_status_display() + (": " + it.blocked_reason if it.blocked_reason else "")
    with transaction.atomic():
        if shown != old:
            it.closed_at = None if it.is_live else it.closed_at or timezone.now()
            it.save()
            _log(it, request, "status", old, shown)
        if reason and new != WorkItem.BLOCKED:
            Comment.objects.create(item=it, author=me(request), at=timezone.now(), body=reason)
    return redirect("work:item", pk=pk)


@require_POST
@policy.require_editor
def comment_add(request, pk):
    it = get_object_or_404(WorkItem, pk=pk)
    body = request.POST.get("body", "").strip()
    if body:
        c = Comment.objects.create(item=it, author=me(request), at=timezone.now(), body=body)
        it.save(update_fields=["updated_at"])
        return redirect(reverse("work:item", args=[pk]) + "#comment-%d" % c.pk)
    return redirect("work:item", pk=pk)


# ── Parts ───────────────────────────────────────────────────────────────────

def _to_parts(pk):
    return redirect(reverse("work:item", args=[pk]) + "#parts")


def _quantity(request):
    raw = request.POST.get("quantity", "1")
    return min(max(int(raw), 1), 10000) if raw.isdigit() else 1


@require_POST
@policy.require_editor
def need_add(request, pk):
    """Typing a name the catalog lacks adds it, so the catalog fills through use."""
    it = get_object_or_404(WorkItem, pk=pk)
    name = " ".join(request.POST.get("part", "").split())[:160]
    if not name:
        return _to_parts(pk)
    kind = request.POST.get("kind")
    with transaction.atomic():
        part = Part.objects.filter(name__iexact=name).first() or Part.objects.create(
            name=name, kind=kind if kind in dict(Part.KINDS) else Part.CONSUMED)
        n = PartNeed.objects.create(item=it, part=part, quantity=_quantity(request),
                                    place=_place(request.POST.get("place")),
                                    note=request.POST.get("note", "").strip()[:300])
        _log(it, request, "part added", new="%d × %s" % (n.quantity, part))
    return _to_parts(pk)


@require_POST
@policy.require_editor
def need_edit(request, pk):
    n = get_object_or_404(PartNeed.objects.select_related("item", "part", "place"), pk=pk)
    old = "%d × %s" % (n.quantity, n.part)
    if "delete" in request.POST:
        with transaction.atomic():
            _log(n.item, request, "part removed", old=old)
            n.delete()
        return _back(request, n.item_id)

    def shown():
        return "%s, %s%s" % ("%d × %s" % (n.quantity, n.part), n.get_state_display().lower(),
                             ", %s" % n.place if n.place else "")
    before = shown()
    if request.POST.get("state") in dict(PartNeed.STATES):
        n.state = request.POST["state"]
    if "quantity" in request.POST:
        n.quantity = _quantity(request)
    if "place" in request.POST:
        n.place = _place(request.POST["place"])
    if shown() != before:
        with transaction.atomic():
            n.save()
            _log(n.item, request, "part", before, shown())
    return _back(request, n.item_id)


def _back(request, item_pk):
    to = request.POST.get("next", "")
    if to and url_has_allowed_host_and_scheme(to, {request.get_host()}, require_https=request.is_secure()):
        return redirect(to)
    return _to_parts(item_pk)


@policy.require_viewer
def parts(request):
    if request.method == "POST":
        return _room_add(request)
    rows = Part.objects.annotate(
        uses=Count("needs"), open_uses=Count("needs", filter=Q(needs__item__status__in=WorkItem.LIVE)))
    return _render(request, "work/parts.html", {
        "parts": rows, "rooms": Place.objects.filter(kind=Place.STORAGE).order_by("name")})


@policy.require_editor
def _room_add(request):
    name = " ".join(request.POST.get("room", "").split())[:120]
    if name and not Place.objects.filter(kind=Place.STORAGE, name__iexact=name).exists():
        Place.objects.create(kind=Place.STORAGE, name=name)
        _flash(request, "ok", "Added %s." % name)
    return redirect("work:parts")


@policy.require_editor
def part_edit(request, pk):
    part = get_object_or_404(Part, pk=pk)
    if request.method == "POST" and "delete" in request.POST:
        if part.needs.exists():
            _flash(request, "error", "Work items use it. To retire it, rename it to the part to use instead.")
            return redirect("work:part_edit", pk=pk)
        part.delete()
        _flash(request, "ok", "Deleted %s." % part)
        return redirect("work:parts")
    part_was = part.name
    form = PartForm(request.POST or None, instance=part)
    if request.method == "POST" and form.is_valid():
        twin = Part.objects.filter(name__iexact=form.cleaned_data["name"]).exclude(pk=pk).first()
        if twin:
            with transaction.atomic():
                for n in part.needs.select_related("item"):
                    _log(n.item, request, "part renamed", part_was, twin)
                part.needs.update(part=twin)
                part.delete()
            _flash(request, "ok", "Merged into %s." % twin)
        else:
            form.save()
            _flash(request, "ok", "Saved.")
        return redirect("work:parts")
    return _render(request, "work/part_edit.html", {
        "part": Part.objects.get(pk=pk), "form": form,
        "needs": part.needs.select_related("item").order_by("item_id")}, status=400 if form.is_bound else 200)


# ── Links and attachments ───────────────────────────────────────────────────

_NETBOX_PATHS = [(re.compile(r"^/dcim/devices/(\d+)/"), ItemLink.DEVICE),
                 (re.compile(r"^/circuits/circuits/(\d+)/"), ItemLink.CIRCUIT)]


@require_POST
@policy.require_editor
def link_add(request, pk):
    it = get_object_or_404(WorkItem, pk=pk)
    url, label = request.POST.get("url", "").strip(), request.POST.get("label", "").strip()[:200]
    try:
        u = urlsplit(url)
        ok = u.scheme in ("http", "https") and u.hostname and len(url) <= 1000
    except ValueError:
        ok = False
    if not ok:
        _flash(request, "error", "A link must start with http:// or https://.")
        return redirect("work:item", pk=pk)
    kind, ref = ItemLink.URL, url
    if u.hostname == urlsplit(settings.IXP_NETBOX_URL).hostname:
        for pattern, k in _NETBOX_PATHS:
            m = pattern.match(u.path)
            if m:
                kind, ref = k, m.group(1)
    ItemLink.objects.create(item=it, kind=kind, ref=ref, label=label)
    _log(it, request, "link added", new=label or url)
    return redirect("work:item", pk=pk)


@require_POST
@policy.require_editor
def link_delete(request, pk):
    link = get_object_or_404(ItemLink.objects.select_related("item"), pk=pk)
    _log(link.item, request, "link removed", old=link.label or link.ref)
    link.delete()
    return redirect("work:item", pk=link.item_id)


@require_POST
@policy.require_editor
def attach(request, pk):
    it = get_object_or_404(WorkItem, pk=pk)
    for up in request.FILES.getlist("file"):
        if up.size > files.MAX_BYTES:
            _flash(request, "error", "%s is over %d MB." % (up.name, files.MAX_BYTES // 1024 // 1024))
            continue
        head = up.read(16)
        up.seek(0)
        a = Attachment(item=it, name=up.name[:255], size=up.size, image_type=files.image_type(head), by=me(request))
        files.save(a, up)
        a.save()
        _log(it, request, "file added", new=a.name)
    return redirect(reverse("work:item", args=[pk]) + "#files")


@policy.require_viewer
def attachment(request, key):
    a = get_object_or_404(Attachment, key=key)
    try:
        f = open(files.path(a), "rb")
    except FileNotFoundError:
        raise Http404 from None
    resp = FileResponse(f, as_attachment=not a.image_type, filename=a.name,
                        content_type=a.image_type or "application/octet-stream")
    resp["X-Content-Type-Options"] = "nosniff"
    resp["Content-Security-Policy"] = "default-src 'none'; sandbox"
    return resp


@require_POST
@policy.require_editor
def attachment_delete(request, key):
    a = get_object_or_404(Attachment.objects.select_related("item"), key=key)
    _log(a.item, request, "file removed", old=a.name)
    a.delete()
    files.delete(a)
    return redirect(reverse("work:item", args=[a.item_id]) + "#files")


# ── Splitting a list ────────────────────────────────────────────────────────

_BULLET = re.compile(r"^\s*(?:(?:[-*•]|\d+[.)]|\[[ xX]?\])\s+)*")


def split_lines(text):
    """One title per line, without list markers. Blank lines are dropped."""
    out = (" ".join(_BULLET.sub("", line, count=1).split()) for line in text.splitlines())
    return [t for t in out if t]


@policy.require_editor
def split(request):
    """Turn a pasted list into one item per line, all on the same sites."""
    text, chosen = request.POST.get("lines", ""), request.POST.getlist("site")
    visit, titles, error = request.POST.get("needs_visit") == "1", split_lines(text), ""
    owner = me(request) if request.POST.get("mine") == "1" else None
    if request.method == "POST":
        long = [t for t in titles if len(t) > 200]
        if not titles:
            error = "Paste at least one line."
        elif len(titles) > SPLIT_MAX:
            error = "That is %d lines; at most %d at once." % (len(titles), SPLIT_MAX)
        elif long:
            error = "Shorten this line to 200 characters: %s…" % long[0][:60]
        elif "create" in request.POST:
            codes = [c for c in sites.codes() if c in chosen]
            with transaction.atomic():
                for t in titles:
                    it = WorkItem.objects.create(title=t, needs_visit=visit, owner=owner, created_by=me(request))
                    _save_sites(it, codes)
                    _log(it, request, "created", new="from a list")
            _flash(request, "ok", "Added %d items." % len(titles))
            return redirect(reverse("work:items") + ("?site=" + "&site=".join(codes) if codes else ""))
    return _render(request, "work/split.html", {
        "lines": text, "titles": [] if error else titles, "chosen": chosen, "needs_visit": visit, "mine": bool(owner), "error": error,
        "sites": sites.all_sites()}, status=400 if error else 200)
