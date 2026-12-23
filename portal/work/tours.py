"""Site tours: propose, poll for a date, schedule, go, close (design doc 022, "Tours").

Every view carries a policy decorator, and every change is a TourEvent.
"""
import datetime
import json
import re
from urllib.parse import urlencode

from django.conf import settings
from django.db import transaction
from django.db.models import Max
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_POST

from . import equipment, policy, sites, slack, stock, summary, visitlog
from .directory import me
from .models import (ItemSite, Operator, PartNeed, Tour, TourAnswer, TourEvent, TourFile, TourPerson, TourStop,
                     WorkItem)
from .views import _flash, _live, _location, _log, _next, _render, send_file

MAX_DAYS = 62
STARTS = {"am": "09:00", "pm": "13:00", "eve": "18:00"}
WINDOWS = {"am": (8, 12), "pm": (12, 17), "eve": (17, 21)}  # Pacific hours a calendar is checked against


def _say(tour, request, what, old="", new=""):
    TourEvent.objects.create(tour=tour, actor=me(request), what=what, old=str(old), new=str(new))


def _open(pk):
    """A tour that can still change."""
    return get_object_or_404(Tour, pk=pk, status__in=Tour.LIVE)


def _to(tour, anchor=""):
    return redirect(reverse("work:tour", args=[tour.pk]) + anchor)


def _site_names():
    return {s["code"]: s for s in sites.all_sites()}


def _address(site):
    return ", ".join(x for x in (site.get("name"), site.get("street"), site.get("city")) if x)


def _days(raw):
    """The offered days, sorted. Raises ValueError with a message for the person."""
    try:
        days = sorted({datetime.date.fromisoformat(d) for d in raw})
    except ValueError:
        raise ValueError("One of the days is not a date.") from None
    if not days:
        raise ValueError("Offer at least one day.")
    if len(days) > MAX_DAYS:
        raise ValueError("Offer at most %d days." % MAX_DAYS)
    return [d.isoformat() for d in days]


def _hours(raw, default="4"):
    try:
        hours = float(raw or default)
    except ValueError:
        hours = 0
    if not 0.5 <= hours <= 72:  # also refuses NaN
        raise ValueError("Give the length in hours, from 0.5 to 72.")
    return round(hours, 1)


def _set_tour(item, tour, request, why=""):
    old, item.tour = item.tour, tour
    item.save()
    _log(item, request, "tour", old or "none", "%s%s" % (tour or "none", why))


# ── Lists and the tour page ─────────────────────────────────────────────────

@policy.require_viewer
def tours(request):
    rows = Tour.objects.select_related("organizer").prefetch_related("stops", "people__operator", "items")
    return _render(request, "work/tours.html", {
        "live": [t for t in rows if t.is_live],
        "past": sorted((t for t in rows if not t.is_live), key=lambda t: t.closed_at, reverse=True)})


def _form(request, tour, values, error=""):
    names = _site_names()
    return _render(request, "work/tour_form.html", {
        "tour": tour, "v": values, "error": error, "sites": sites.all_sites(), "chosen": values.get("sites", []),
        "picked": WorkItem.objects.filter(pk__in=values.get("items", [])), "names": names, "max_days": MAX_DAYS},
        status=400 if error else 200)


def _posted(request):
    p = request.POST
    return {"name": " ".join(p.get("name", "").split())[:80], "note": p.get("note", "").strip(),
            "hours": p.get("hours", "4"), "days": p.getlist("day"), "sites": p.getlist("site"),
            "items": [int(i) for i in p.getlist("item") if i.isdecimal()]}


def _apply(tour, v):
    if not v["name"]:
        raise ValueError("Name the tour.")
    tour.name, tour.note, tour.days, tour.hours = v["name"], v["note"], _days(v["days"]), _hours(v["hours"])


@policy.require_tour_editor
def tour_new(request):
    if request.method != "POST":
        items = [int(i) for i in request.GET.getlist("item") if i.isdecimal()]
        chosen = request.GET.getlist("site") or sorted(set(
            ItemSite.objects.filter(item__in=items).values_list("site", flat=True)))
        return _form(request, None, {"hours": "4", "days": [], "sites": chosen, "items": items})
    v, t = _posted(request), Tour(organizer=me(request))
    try:
        _apply(t, v)
    except ValueError as e:
        return _form(request, None, v, str(e))
    with transaction.atomic():
        t.save()
        known = _site_names()
        for n, code in enumerate(c for c in dict.fromkeys(v["sites"]) if c in known):
            TourStop.objects.create(tour=t, site=code, position=n)
        TourPerson.objects.create(tour=t, operator=me(request))
        for i in WorkItem.objects.filter(pk__in=v["items"], status__in=WorkItem.LIVE, tour=None):
            _set_tour(i, t, request)
        _say(t, request, "proposed")
        slack.tell(t, "proposed", request)
    return _to(t)


@policy.require_tour_editor
def tour_edit(request, pk):
    t = _open(pk)
    if request.method != "POST":
        return _form(request, t, {"name": t.name, "note": t.note, "hours": "%g" % t.hours, "days": t.days})
    before = {"name": t.name, "note": t.note, "days": ", ".join(t.days), "hours": "%g" % t.hours}
    v = _posted(request)
    try:
        _apply(t, v)
    except ValueError as e:
        return _form(request, t, v, str(e))
    after = {"name": t.name, "note": t.note, "days": ", ".join(t.days), "hours": "%g" % t.hours}
    with transaction.atomic():
        t.save()
        for k, old in before.items():
            if after[k] != old:
                _say(t, request, k, old, after[k])
    return _to(t)


def _stops(tour, items):
    """Each stop with its site, items and address, and the items no stop covers."""
    names, stops, seen = _site_names(), list(tour.stops.all()), set()
    for s in stops:
        s.info = names.get(s.site, {})
        s.address = _address(s.info)
        s.items = [i for i in items if s.site and s.site in i.site_codes]
        seen |= {i.pk for i in s.items}
    return stops, [i for i in items if i.pk not in seen]


def _warnings(tour, items, people):
    here = sum(p.role == TourPerson.ON_SITE for p in people)
    out = ["#%d needs %d people, and %d %s coming." % (i.pk, i.people_needed, here, "is" if here == 1 else "are")
           for i in items if i.is_live and (i.people_needed or 0) > here]
    work = sum(i.hours or 0 for i in items if i.is_live)
    if work > tour.hours:
        out.append("The items add up to %g hours, and the tour is %g." % (work, tour.hours))
    return out


def _items(tour):
    return list(tour.items.select_related("owner").prefetch_related("sites"))


@policy.require_viewer
def tour(request, pk):
    t = get_object_or_404(Tour.objects.select_related("organizer"), pk=pk)
    items, people = _items(t), list(t.people.select_related("operator"))
    stops, loose = _stops(t, items)
    have = stock.load()
    codes = [s.site for s in stops if s.site]
    offered = [i for i in _live().filter(tour=None, needs_visit=True) if set(i.site_codes) & set(codes)] if t.is_live else []
    on = {p.operator_id for p in people}
    ranked, waiting, _ = _tally(t)
    return _render(request, "work/tour.html", {
        "tour": t, "stops": stops, "loose": loose, "items": items, "offered": offered, "people": people,
        "mine": next((p for p in people if p.operator_id == me(request).pk), None),
        "others": [o for o in Operator.objects.filter(active=True) if o.pk not in on], "roles": TourPerson.ROLES,
        "rows": equipment.build(PartNeed.objects.filter(item__in=[i.pk for i in items]).select_related("item"), have),
        "down": have["down"], "places": stock.locations(have), "warnings": _warnings(t, items, people) if t.is_live else [],
        "free_sites": [s for s in sites.all_sites() if s["code"] not in codes],
        "ranked": ranked[:5], "waiting": waiting, "history": t.events.select_related("actor"),
        "pick": {"date": request.GET.get("date", ""), "time": request.GET.get("time", "")},
        "slack_on": bool(settings.SLACK_BOT_TOKEN), "no_slack": [p.operator for p in people if not p.operator.slack_id],
        "google": _google(request, t, stops) if t.starts_at else ""})


# ── Changing a tour ─────────────────────────────────────────────────────────

@require_POST
@policy.require_tour_editor
def tour_items(request, pk):
    """Add the ticked items, or take one off."""
    t = _open(pk)
    with transaction.atomic():
        if request.POST.get("remove", "").isdecimal():
            _set_tour(get_object_or_404(t.items, pk=int(request.POST["remove"])), None, request)
        for i in WorkItem.objects.filter(pk__in=[i for i in request.POST.getlist("item") if i.isdecimal()],
                                         tour=None, status__in=WorkItem.LIVE):
            _set_tour(i, t, request)
    return _to(t, "#items")


@require_POST
@policy.require_tour_editor
def stop_add(request, pk):
    t = _open(pk)
    code, stop = request.POST.get("site", ""), TourStop(tour=t)
    if code:
        if code not in _site_names() or t.stops.filter(site=code).exists():
            return _to(t, "#stops")
        stop.site = code
    else:
        stop.location_id, stop.location_name = _location(request.POST.get("place"), stock.load())
        if not stop.location_id:
            _flash(request, "error", "Choose a stop.")
            return _to(t)
    stop.position = (t.stops.aggregate(m=Max("position"))["m"] or 0) + 1
    with transaction.atomic():
        stop.save()
        _say(t, request, "stop added", new=stop)
    return _to(t, "#stops")


@require_POST
@policy.require_tour_editor
def stop_edit(request, pk):
    """Move, remove, or record facility access."""
    s = get_object_or_404(TourStop.objects.select_related("tour"), pk=pk, tour__status__in=Tour.LIVE)
    t, do = s.tour, request.POST.get("do")
    with transaction.atomic():
        if do == "remove":
            _say(t, request, "stop removed", old=s)
            s.delete()
        elif do in ("up", "down"):
            order = list(t.stops.all())
            at = order.index(s)
            to = at + (1 if do == "down" else -1)
            if 0 <= to < len(order):
                old = ", ".join(map(str, order))
                order[at], order[to] = order[to], order[at]
                for n, x in enumerate(order):
                    TourStop.objects.filter(pk=x.pk).update(position=n)
                _say(t, request, "stop order", old, ", ".join(map(str, order)))
        elif do == "access":
            def shown():
                return "%s: %s%s" % (s, "arranged" if s.access_ready else "not arranged",
                                     ", " + s.access_note if s.access_note else "")
            old = shown()
            s.access_ready = "ready" in request.POST
            s.access_note = " ".join(request.POST.get("note", "").split())[:200]
            if shown() != old:
                s.save()
                _say(t, request, "access", old, shown())
    return _to(t, "#stops")


@require_POST
@policy.require_tour_editor
def tour_people(request, pk):
    """Add someone, change their role, or take them off (an empty role)."""
    t, role, who = _open(pk), request.POST.get("role", ""), request.POST.get("operator", "")
    op = get_object_or_404(Operator, pk=int(who)) if who.isdecimal() else me(request)
    was = t.people.filter(operator=op).first()
    if role and role not in dict(TourPerson.ROLES):
        raise Http404
    if (was.role if was else "") != role:
        with transaction.atomic():
            if role:
                TourPerson.objects.update_or_create(tour=t, operator=op, defaults={"role": role})
            else:
                was.delete()
            names = dict(TourPerson.ROLES) | {"": "not coming"}
            _say(t, request, str(op)[:40], names[was.role if was else ""].lower(), names[role].lower())
            slack.tell(t, "people", request)
    return _to(t, "#people")


# ── The poll ────────────────────────────────────────────────────────────────

def _tally(tour):
    """(slots best first, operators who have not answered, {(day, part): slot})."""
    slots = {(d, p): {"day": datetime.date.fromisoformat(d), "part": p, "label": label, "time": STARTS[p],
                      "yes": [], "maybe": [], "no": []} for d in tour.days for p, label in TourAnswer.PARTS}
    answered = set()
    for a in tour.answers.select_related("operator").order_by("operator__name"):
        slot = slots.get((a.day.isoformat(), a.part))
        if slot:
            slot[a.answer].append(a.operator)
            answered.add(a.operator_id)
    ranked = sorted((s for s in slots.values() if s["yes"] or s["maybe"]),
                    key=lambda s: (-len(s["yes"]), -len(s["maybe"]), len(s["no"]), s["day"], STARTS[s["part"]]))
    return ranked, [o for o in Operator.objects.filter(active=True) if o.pk not in answered], slots


def _window(day, part):
    """The start and end of a part of a day, in JavaScript's milliseconds."""
    return [int(datetime.datetime.combine(day, datetime.time(h), policy.PACIFIC).timestamp() * 1000) for h in WINDOWS[part]]


@policy.require_tour_editor
def poll(request, pk):
    t = get_object_or_404(Tour, pk=pk)
    if t.status != Tour.PROPOSED:  # the link in Slack outlives the poll
        return _to(t)
    if request.method == "POST":
        try:
            got = json.loads(request.POST.get("answers", ""))
            rows = [TourAnswer(tour=t, operator=me(request), day=datetime.date.fromisoformat(d), part=p, answer=a)
                    for (d, p), a in ((k.split("/"), a) for k, a in got.items())
                    if d in t.days and p in STARTS and a in dict(TourAnswer.ANSWERS)]
        except (ValueError, AttributeError, TypeError):
            return HttpResponse("Bad answers.", status=400)
        with transaction.atomic():
            t.answers.filter(operator=me(request)).delete()
            TourAnswer.objects.bulk_create(rows)
        _flash(request, "ok", "Saved your answers.")
        return redirect("work:poll", pk=pk)
    ranked, waiting, slots = _tally(t)
    mine = {"%s/%s" % (a.day.isoformat(), a.part): a.answer for a in t.answers.filter(operator=me(request))}
    for s in slots.values():
        s["from"], s["to"] = _window(s["day"], s["part"])
    page = _render(request, "work/poll.html", {
        "google_client": settings.GOOGLE_OAUTH_CLIENT_ID, "tour": t, "parts": TourAnswer.PARTS, "answers": TourAnswer.ANSWERS, "mine": mine, "ranked": ranked[:8],
        "waiting": waiting, "days": [{"day": datetime.date.fromisoformat(d), "slots": [
            slots[d, p] | {"key": "%s/%s" % (d, p)} for p, _ in TourAnswer.PARTS]} for d in t.days]})
    if settings.GOOGLE_OAUTH_CLIENT_ID:
        page["Cross-Origin-Opener-Policy"] = "same-origin-allow-popups"  # so Google's window can answer
    return page


# ── Scheduling and the calendar ─────────────────────────────────────────────

@require_POST
@policy.require_tour_runner
def schedule(request, pk):
    """Set or change the date. People who said yes to that part of the day join as on site."""
    t = _open(pk)
    try:
        at = datetime.datetime.fromisoformat("%s %s" % (request.POST.get("date"), request.POST.get("time")))
        if at.tzinfo:
            raise ValueError
    except ValueError:
        _flash(request, "error", "Give a date and a start time.")
        return _to(t, "#schedule")
    try:
        t.hours = _hours(request.POST.get("hours"), str(t.hours))
    except ValueError as e:
        _flash(request, "error", str(e))
        return _to(t, "#schedule")
    old = t.starts_at and timezone.localtime(t.starts_at).strftime("%Y-%m-%d %H:%M")
    first, t.starts_at, t.status = t.status == Tour.PROPOSED, timezone.make_aware(at), Tour.SCHEDULED
    part = "am" if at.hour < 12 else "pm" if at.hour < 17 else "eve"
    with transaction.atomic():
        t.save()
        if first:
            for a in t.answers.filter(day=at.date(), part=part, answer=TourAnswer.YES):
                TourPerson.objects.get_or_create(tour=t, operator_id=a.operator_id)
        _say(t, request, "scheduled", old or "", "%s, %g hours" % (at.strftime("%Y-%m-%d %H:%M"), t.hours))
        slack.tell(t, "scheduled", request)
    return _to(t)


def _details(request, tour, stops):
    lines = ["%d. %s%s" % (n, s, " – " + s.address if s.address else "") for n, s in enumerate(stops, 1)]
    return "\n".join(lines + ["", request.build_absolute_uri(reverse("work:tour", args=[tour.pk]))])


def _utc(t):
    return t.astimezone(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _google(request, tour, stops):
    return "https://calendar.google.com/calendar/render?" + urlencode({
        "action": "TEMPLATE", "text": "SFMIX tour: " + tour.name, "details": _details(request, tour, stops),
        "dates": "%s/%s" % (_utc(tour.starts_at), _utc(tour.ends_at)), "location": stops[0].address if stops else ""})


def _fold(line):
    """RFC 5545: at most 75 bytes a line, never splitting a character."""
    out, now = [], b""
    for ch in line:
        c = ch.encode()
        if len(now) + len(c) > 73:
            out.append(now)
            now = b""
        now += c
    return b"\r\n ".join(out + [now])


@policy.require_viewer
def ics(request, pk):
    t = get_object_or_404(Tour, pk=pk, starts_at__isnull=False)
    stops, _ = _stops(t, [])

    def text(s):
        return s.replace("\\", "\\\\").replace(";", "\\;").replace(",", "\\,").replace("\r", "").replace("\n", "\\n")
    lines = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//SFMIX//Portal//EN", "BEGIN:VEVENT",
             "UID:tour-%d@portal.sfmix.org" % t.pk, "DTSTAMP:" + _utc(timezone.now()),
             "SEQUENCE:%d" % t.events.filter(what__in=("scheduled", "cancelled")).count(),
             "DTSTART:" + _utc(t.starts_at), "DTEND:" + _utc(t.ends_at), "SUMMARY:" + text("SFMIX tour: " + t.name),
             "LOCATION:" + text(stops[0].address if stops else ""), "DESCRIPTION:" + text(_details(request, t, stops)),
             "STATUS:" + ("CANCELLED" if t.status == Tour.CANCELLED else "CONFIRMED"), "END:VEVENT", "END:VCALENDAR", ""]
    r = HttpResponse(b"\r\n".join(_fold(x) for x in lines), content_type="text/calendar; charset=utf-8")
    r["Content-Disposition"] = 'attachment; filename="sfmix-tour-%d.ics"' % t.pk
    return r


# ── The day, and the end ────────────────────────────────────────────────────

@policy.require_viewer
def day(request, pk):
    t = get_object_or_404(Tour, pk=pk)
    items = _items(t)
    stops, loose = _stops(t, items)
    have = stock.load()
    return _render(request, "work/tour_day.html", {
        "tour": t, "stops": stops, "loose": loose, "people": t.people.select_related("operator"),
        "rows": equipment.build(PartNeed.objects.filter(item__in=[i.pk for i in items]).select_related("item"), have)})


@require_POST
@policy.require_editor
def pack(request, pk):
    """Mark every need of one part on this tour packed, or not."""
    t = _open(pk)
    to, frm = (PartNeed.ON_HAND, PartNeed.PACKED) if "undo" in request.POST else (PartNeed.PACKED, None)
    with transaction.atomic():
        for n in PartNeed.objects.filter(item__tour=t, part_key=request.POST.get("key") or "-").select_related("item"):
            if n.state != to and frm in (None, n.state):
                old, n.state = n.get_state_display(), to
                n.save()
                _log(n.item, request, "part", "%s, %s" % (n.part_name, old.lower()),
                     "%s, %s" % (n.part_name, n.get_state_display().lower()))
    return _next(request) or redirect("work:tour_day", pk=pk)


def _release(tour, request, why):
    for i in tour.items.filter(status__in=WorkItem.LIVE):
        _set_tour(i, None, request, why)


@require_POST
@policy.require_tour_runner
def cancel(request, pk):
    t = _open(pk)
    with transaction.atomic():
        old = t.get_status_display()
        t.status, t.closed_at = Tour.CANCELLED, timezone.now()
        t.save()
        _release(t, request, ", tour cancelled")
        _say(t, request, "cancelled", old)
        slack.tell(t, "cancelled", request)
    return _to(t)


@policy.require_tour_runner
def close(request, pk):
    """Each open item is marked done, or goes back to the open list."""
    t = get_object_or_404(Tour, pk=pk, status=Tour.SCHEDULED)
    everything = _items(t)
    items = [i for i in everything if i.is_live]
    if request.method != "POST":
        return _render(request, "work/tour_close.html", {"tour": t, "items": items})
    done = set(request.POST.getlist("done"))
    with transaction.atomic():
        for i in items:
            if str(i.pk) in done:
                old, i.status, i.blocked_reason, i.closed_at = i.get_status_display(), WorkItem.DONE, "", timezone.now()
                i.save()
                _log(i, request, "status", old, "Done")
        t.log = visitlog.draft(t, _stops(t, everything)[0], everything)
        _release(t, request, ", left undone")
        t.status, t.closed_at = Tour.DONE, timezone.now()
        t.save()
        _say(t, request, "closed", new="%d done, %d left" % (len([i for i in items if str(i.pk) in done]),
                                                           len([i for i in items if str(i.pk) not in done])))
        slack.tell(t, "closed", request)
    return redirect("work:tour_log", pk=pk)


# ── The visit log, and Slack ────────────────────────────────────────────────

@policy.require_viewer
def visit_log(request, pk):
    """The log, and the saved channel to check it against."""
    t = get_object_or_404(Tour, pk=pk, status=Tour.DONE)
    return _render(request, "work/tour_log.html", {
        "tour": t, "stops": [s for s in t.stops.all() if s.site],
        "messages": t.messages.prefetch_related("files"), "edit": "edit" in request.GET or not t.log_published_at,
        "posts": settings.SLACK_BOT_TOKEN and settings.WORK_SLACK_CHANNEL,
        "summary_on": summary.on() and t.messages.exists(), "writing": request.session.pop("work_summary", None) == t.pk})


@require_POST
@policy.require_tour_runner
def visit_log_save(request, pk):
    t = get_object_or_404(Tour, pk=pk, status=Tour.DONE)
    old, t.log = t.log, request.POST.get("log", "").replace("\r\n", "\n").strip()
    if not t.log:
        _flash(request, "error", "The log is empty.")
        return redirect("work:tour_log", pk=pk)
    first = "publish" in request.POST and not t.log_published_at
    if first:
        t.log_published_at = timezone.now()
    with transaction.atomic():
        t.save()
        if t.log != old:
            _say(t, request, "log", old, t.log)
        if first:
            _say(t, request, "log published")
            slack.tell(t, "published", request)
    _flash(request, "ok", "Published." if first else "Saved.")
    return redirect("work:tour_log", pk=pk)


@require_POST
@policy.require_tour_runner
def summarize(request, pk):
    """Ask for a summary, or a new one."""
    t = get_object_or_404(Tour, pk=pk, status=Tour.DONE)
    summary.queue(t.pk)
    request.session["work_summary"] = t.pk
    return redirect(reverse("work:tour_log", args=[pk]) + "?edit=1")


@policy.require_viewer
def tour_file(request, key):
    return send_file(get_object_or_404(TourFile, key=key))


@require_POST
@policy.require_tour_editor
def slack_retry(request, pk):
    """Try again: make the channel if there is none, invite people, and save the messages."""
    t = get_object_or_404(Tour, pk=pk, slack_archived=False)
    slack.tell(t, "retry", request)
    _flash(request, "ok", "Asked Slack again. Reload in a minute.")
    return _next(request) or _to(t)


@require_POST
@policy.require_tour_editor
def slack_id(request, pk):
    """For someone whose Slack account has another email address."""
    op, value = get_object_or_404(Operator, pk=pk), request.POST.get("slack_id", "").strip().upper()
    if re.fullmatch(r"[UW][A-Z0-9]{6,20}", value):
        op.slack_id = value
        op.save(update_fields=["slack_id"])
        t = Tour.objects.filter(pk=request.POST.get("tour") if request.POST.get("tour", "").isdecimal() else None).first()
        if t:
            slack.tell(t, "people", request)
    else:
        _flash(request, "error", "A Slack member ID looks like U012ABCDEF: open the profile in Slack, then “Copy member ID”.")
    return _next(request) or redirect("work:tours")
