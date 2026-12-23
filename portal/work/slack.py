"""Tours in Slack: a private channel for each, and a saved copy of it (design doc 022).

Views only call tell(), which queues a background job, so a page never waits for
Slack. There is one worker, so jobs for a tour never overlap. With no token,
nothing is sent. Every job can be repeated: it does only what is missing.
"""
import datetime
import logging
import re
import time
from urllib.parse import urlsplit

import httpx
from django.conf import settings
from django.db import transaction
from django.db.models import Q
from django.urls import reverse
from django.utils import timezone
from django.utils.text import slugify

from . import files, policy, summary
from .models import Operator, Tour, TourFile, TourMessage

log = logging.getLogger("work")

ARCHIVE_AFTER = datetime.timedelta(days=7)
ANNOUNCE = {"proposed": "New tour proposed", "scheduled": "Tour scheduled", "cancelled": "Tour cancelled",
            "published": "Visit log"}
LOG_CHARS = 3000  # of the visit log; the rest is behind the link
# Slack's own notices about the channel, not conversation.
NOISE = {"channel_join", "channel_leave", "channel_topic", "channel_purpose", "channel_name", "channel_archive",
         "channel_unarchive", "pinned_item", "unpinned_item"}

LLM_NOTICE = ("When the tour closes, the text of the messages, with names but never photos or files, goes to an outside language "
              "model that keeps no data, to draft a summary. ")


class SlackError(Exception):
    pass


def tell(tour, what, request):
    """Queue the Slack side of a change, once the change is saved."""
    if not settings.SLACK_BOT_TOKEN:
        return
    from django_q.tasks import async_task
    link = request.build_absolute_uri(reverse("work:tour", args=[tour.pk]))
    transaction.on_commit(lambda: async_task("work.slack.update", tour.pk, what, link, group="work-slack"))


def _client():
    return httpx.Client(timeout=30, headers={"Authorization": "Bearer " + settings.SLACK_BOT_TOKEN})


def _call(client, method, **args):
    for _ in range(4):
        r = client.post("https://slack.com/api/" + method, data=args)
        if r.status_code != 429:
            break
        time.sleep(min(int(r.headers.get("Retry-After", "5")), 60))
    r.raise_for_status()
    body = r.json()
    if not body.get("ok"):
        raise SlackError(body.get("error", "unknown error"))
    return body


def _all(client, method, key, **args):
    out, cursor = [], ""
    while True:
        body = _call(client, method, limit=200, **args, **({"cursor": cursor} if cursor else {}))
        out += body[key]
        cursor = (body.get("response_metadata") or {}).get("next_cursor")
        if not cursor:
            return out


def _escape(text):
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


# ── Telling ─────────────────────────────────────────────────────────────────

def update(pk, what, link):
    """What a change to a tour means in Slack. The first failure is kept on the tour, for its page."""
    t, errors = Tour.objects.select_related("organizer").get(pk=pk), []

    def attempt(label, step):
        try:
            step()
        except (SlackError, httpx.HTTPError) as e:
            log.warning("slack, tour %d, %s: %s", pk, label, e)
            errors.append("%s: %s" % (label, e if isinstance(e, SlackError) else "Slack did not answer"))
    with _client() as c:
        if t.is_live and not t.slack_channel:  # first, so the announcement can link to it
            attempt("Making the channel", lambda: _make_channel(c, t, link))
        if what in ANNOUNCE and settings.WORK_SLACK_CHANNEL:
            attempt("Announcing it", lambda: _call(c, "chat.postMessage", channel=settings.WORK_SLACK_CHANNEL,
                                                   text=_announcement(t, what, link) + _channel_link(t)))
        if t.slack_channel and not t.slack_archived:
            if t.is_live:
                attempt("Inviting people", lambda: _invite(c, t))
            if what in ("scheduled", "cancelled"):
                attempt("Posting in the channel", lambda: _call(c, "chat.postMessage", channel=t.slack_channel,
                                                                text=_announcement(t, what, link)))
            if what in ("closed", "retry"):
                attempt("Saving the messages", lambda: copy(c, t))
    Tour.objects.filter(pk=pk).update(slack_error=errors[0][:200] if errors else "")
    if what == "closed":
        summary.queue(pk)
    return errors or "ok"


def _announcement(tour, what, link):
    stops = ", ".join(str(s) for s in tour.stops.all())
    if what == "published":
        text = tour.log if len(tour.log) <= LOG_CHARS else tour.log[:LOG_CHARS].rsplit("\n", 1)[0] + "\n… (the rest is in the portal)"
        return "%s: <%slog/|%s>%s\n\n%s" % (ANNOUNCE[what], link, _escape(tour.name),
                                            " (%s)" % _escape(stops) if stops else "", _escape(text))
    when = " on " + tour.starts_at.astimezone(policy.PACIFIC).strftime("%A %Y-%m-%d at %H:%M") if what == "scheduled" else ""
    end = " When can you come? <%spoll/|Answer the poll>" % link if what == "proposed" else ""
    return "%s%s: <%s|%s>%s.%s" % (ANNOUNCE[what], when, link, _escape(tour.name),
                                   " (%s)" % _escape(stops) if stops else "", end)


def _channel_link(tour):
    return " Channel: <#%s>" % tour.slack_channel if tour.is_live and tour.slack_channel else ""


def _make_channel(client, tour, link):
    day = tour.starts_at.astimezone(policy.PACIFIC).strftime("%Y-%m") if tour.starts_at else tour.days[0][:7]
    name = ("%s%s-%s" % (settings.WORK_SLACK_TOUR_PREFIX, day, slugify(tour.name)))[:74].strip("-")
    for n in range(1, 10):
        try:
            got = _call(client, "conversations.create", name=name if n == 1 else "%s-%d" % (name, n), is_private="true")
            break
        except SlackError as e:
            if str(e) != "name_taken" or n == 9:
                raise
    tour.slack_channel = got["channel"]["id"]
    tour.save(update_fields=["slack_channel"])
    said = _call(client, "chat.postMessage", channel=tour.slack_channel, text=(
        "This channel is for the tour <%s|%s>. Its messages and photos are saved in the portal every day, and stay with "
        "the visit log. %sNever post access codes or ID details here." % (link, _escape(tour.name), LLM_NOTICE if summary.on() else "")))
    _call(client, "pins.add", channel=tour.slack_channel, timestamp=said["ts"])


def invitees(tour):
    """Everyone on the tour, and every administrator and volunteer."""
    return Operator.objects.filter(Q(pk__in=tour.people.values("operator")) | Q(active=True, is_admin=True)
                                   | Q(active=True, is_volunteer=True))


def _invite(client, tour):
    """People on the tour are kept in its channel. The others are invited once, and may leave."""
    here = set(_all(client, "conversations.members", "members", channel=tour.slack_channel))
    coming, failed = set(tour.people.values_list("operator", flat=True)), []
    for op in invitees(tour):
        if op.pk in tour.slack_invited and op.pk not in coming:
            continue
        if not op.slack_id:
            try:
                op.slack_id = _call(client, "users.lookupByEmail", email=op.email)["user"]["id"]
                op.save(update_fields=["slack_id"])
            except SlackError as e:
                if str(e) != "users_not_found":
                    raise
                continue  # the tour page asks for their member ID
        if op.slack_id not in here:
            try:
                _call(client, "conversations.invite", channel=tour.slack_channel, users=op.slack_id)
            except SlackError as e:
                if str(e) != "already_in_channel":
                    failed.append("%s (%s)" % (op, e))
                    continue
        if op.pk not in tour.slack_invited:
            tour.slack_invited.append(op.pk)
    tour.save(update_fields=["slack_invited"])
    if failed:
        raise SlackError(", ".join(failed))


# ── Saving ──────────────────────────────────────────────────────────────────

def copy(client, tour):
    """Save every message, reply and file that Slack still has. What was saved before stays."""
    names = dict(Operator.objects.exclude(slack_id="").values_list("slack_id", "name"))

    def who(uid):
        if uid not in names:
            u = _call(client, "users.info", user=uid)["user"]
            names[uid] = u.get("real_name") or u.get("name") or uid
        return names[uid]
    seen = {}
    for m in _all(client, "conversations.history", "messages", channel=tour.slack_channel):
        seen[m["ts"]] = m
        if m.get("reply_count"):
            for x in _all(client, "conversations.replies", "messages", channel=tour.slack_channel, ts=m["ts"]):
                seen[x["ts"]] = x
    for ts, m in seen.items():
        if m.get("subtype") in NOISE:
            continue
        saved, _ = TourMessage.objects.update_or_create(tour=tour, ts=ts, defaults={
            "thread": m.get("thread_ts") or ts, "text": _plain(m.get("text", ""), who),
            "author": (who(m["user"]) if m.get("user") else m.get("username") or "A bot")[:200],
            "by_bot": bool(m.get("bot_id")),
            "at": datetime.datetime.fromtimestamp(float(ts), datetime.timezone.utc)})
        for f in m.get("files", []):
            _save_file(client, saved, f)
    tour.copied_at = timezone.now()
    tour.save(update_fields=["copied_at"])


def _plain(text, who):
    """Slack's markup as plain text, with names for member ids and addresses for links."""
    def one(m):
        ref, _, label = m[1].partition("|")
        if ref[:1] == "@":
            return "@" + (label or who(ref[1:]))
        if ref[:1] in "#!":
            return (ref[0] if ref[0] == "#" else "@") + (label or ref[1:])
        return "%s (%s)" % (label, ref) if label and label != ref else ref
    text = re.sub(r"<([^<>]+)>", one, text)
    return text.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")


def _save_file(client, message, f):
    url = f.get("url_private_download") or f.get("url_private") or ""
    if urlsplit(url).scheme != "https" or urlsplit(url).hostname != "files.slack.com":
        return  # deleted, or a link to another service: the token goes to Slack only
    if message.files.filter(slack_id=f["id"]).exists():
        return
    if f.get("size", 0) > files.MAX_BYTES:
        log.warning("slack file %s is too big to save", f["id"])
        return
    r = client.get(url)
    r.raise_for_status()
    if "text/html" in r.headers.get("Content-Type", "") and "html" not in f.get("mimetype", ""):
        raise SlackError("a file could not be read")  # a sign-in page instead of the file
    row = TourFile(message=message, slack_id=f["id"], name=(f.get("name") or f["id"])[:255], size=len(r.content),
                   image_type=files.image_type(r.content[:16]))
    files.save(row, [r.content])
    row.save()


def copy_all():
    """Daily: save every open channel, invite operators who are new since, and archive
    the channels of tours closed a week ago."""
    if not settings.SLACK_BOT_TOKEN:
        return {"skipped": "no SLACK_BOT_TOKEN"}
    done, failed = 0, 0
    with _client() as c:
        for t in Tour.objects.exclude(slack_channel="").filter(slack_archived=False):
            step = "Saving the messages"
            try:
                copy(c, t)
                if t.is_live:
                    step = "Inviting people"
                    _invite(c, t)
                if t.closed_at and t.closed_at < timezone.now() - ARCHIVE_AFTER:
                    _call(c, "conversations.archive", channel=t.slack_channel)
                    t.slack_archived = True
                    t.save(update_fields=["slack_archived"])
                done += 1
            except (SlackError, httpx.HTTPError) as e:
                failed += 1
                log.error("slack, tour %d, %s: %s", t.pk, step, e)
                Tour.objects.filter(pk=t.pk).update(slack_error=("%s: %s" % (
                    step, e if isinstance(e, SlackError) else "Slack did not answer"))[:200])
            else:
                Tour.objects.filter(pk=t.pk).update(slack_error="")
    return {"saved": done, "failed": failed}
