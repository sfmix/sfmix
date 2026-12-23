"""Work tracker tests (design doc 022, step 1). All people and items are synthetic."""
import datetime
import shutil
import tempfile
import time
from unittest import mock

import httpx
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import SimpleTestCase, TestCase, override_settings
from django.urls import get_resolver, reverse

from . import directory, files, sites
from .models import (Attachment, ItemLink, ItemSite, Operator, Part, PartNeed, Place, WorkItem)
from .views import split_lines

ADMIN, VOLUNTEER, PARTICIPANT = ["IX Administrators"], ["IX Volunteers"], ["as64496"]
PNG = b"\x89PNG\r\n\x1a\n" + b"\0" * 32
SITES = [{"code": "sfo02", "name": "200 Paul", "city": "San Francisco"}, {"code": "scl02", "name": "CoreSite SV4"},
         {"code": "fmt01", "name": "Hurricane Electric FMT2"}]


def _views():
    for r in get_resolver().url_patterns:
        for p in getattr(r, "url_patterns", []):
            if p.callback.__module__ == "work.views":
                yield p


class Base(TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        o = override_settings(
            WORK_FILES_DIR=tmp, LG_USE_FIXTURES=False,
            STORAGES={"staticfiles": {"BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage"}})
        o.enable()
        self.addCleanup(o.disable)
        p = mock.patch("work.sites.all_sites", return_value=SITES)
        p.start()
        self.addCleanup(p.stop)
        self.user = get_user_model().objects.create_user("ada@example.org", "ada@example.org", first_name="Ada",
                                                         last_name="Example")

    def login(self, groups=VOLUNTEER):
        self.client.force_login(self.user)
        s = self.client.session
        s["oidc_groups"] = groups
        s["oidc_id_token_expiration"] = time.time() + 3600
        s.save()

    def item(self, title="Swap an optic", codes=(), **kw):
        i = WorkItem.objects.create(title=title, **kw)
        for c in codes:
            ItemSite.objects.create(item=i, site=c)
        return i

    def post(self, view, pk=None, /, **data):
        return self.client.post(reverse("work:" + view, args=[pk] if pk else []), data)


class PolicyTests(Base):
    """The access table in doc 022."""

    def test_every_view_has_a_policy(self):
        found = list(_views())
        self.assertGreater(len(found), 15)
        for p in found:
            self.assertTrue(getattr(p.callback, "work_policy", None), p.name)

    def test_operators_only(self):
        i = self.item()
        a = Attachment.objects.create(item=i, name="x.txt", size=1)
        part = Part.objects.create(name="LC-LC 3 m")
        n = PartNeed.objects.create(item=i, part=part)
        link = ItemLink.objects.create(item=i, kind="url", ref="https://example.org/")
        pks = {"part_edit": part.pk, "need_edit": n.pk, "link_delete": link.pk, "attachment": a.key,
               "attachment_delete": a.key}
        urls = [reverse("work:" + p.name, args=[pks.get(p.name, i.pk)] if "<" in str(p.pattern) else [])
                for p in _views()]
        for url in urls:
            r = self.client.post(url)
            if r.status_code != 405:
                self.assertEqual(r.status_code, 302, url)
                self.assertIn("/login/", r["Location"], url)
        self.login(PARTICIPANT)
        for url in urls:
            for r in (self.client.get(url), self.client.post(url)):
                self.assertIn(r.status_code, (403, 405), url)
                self.assertNotIn(b"Swap an optic", r.content)
        i.refresh_from_db()
        self.assertEqual(i.events.count(), 0)

    def test_volunteers_and_admins_can_edit(self):
        for groups in (ADMIN, VOLUNTEER):
            self.login(groups)
            r = self.post("item_new", title="Label it", priority=2)
            self.assertEqual(r.status_code, 302)
        self.assertEqual(WorkItem.objects.count(), 2)

    def test_pages_render_and_are_not_stored(self):
        self.login()
        i = self.item(codes=["scl02"], needs_visit=True, due="2020-01-01", status="blocked", blocked_reason="parts")
        part = Part.objects.create(name="LC-LC 3 m")
        PartNeed.objects.create(item=i, part=part, quantity=2, place=Place.objects.first())
        for url in ("/admin/work/", "/admin/work/sites/", "/admin/work/equipment/?site=scl02", "/admin/work/parts/",
                    "/admin/work/parts/%d/" % part.pk, "/admin/work/new/?site=scl02", "/admin/work/split/",
                    "/admin/work/items/%d/" % i.pk, "/admin/work/items/%d/edit/" % i.pk):
            r = self.client.get(url)
            self.assertEqual(r.status_code, 200, url)
            self.assertEqual(r["Cache-Control"], "no-store", url)


class ItemTests(Base):
    def setUp(self):
        super().setUp()
        self.login()

    def test_create_records_who_and_sites(self):
        self.post("item_new", title="  Move  a cord ", priority=3, needs_visit="on", sites=["scl02", "sfo02"], hours="1.5")
        i = WorkItem.objects.get()
        self.assertEqual((i.title, i.site_codes, i.priority, i.needs_visit), ("Move a cord", ["scl02", "sfo02"], 3, True))
        self.assertEqual(str(i.created_by), "Ada Example")
        self.assertEqual(i.events.get().what, "created")

    def test_unknown_site_is_refused_but_a_retired_one_is_kept(self):
        self.assertEqual(self.post("item_new", title="x", priority=2, sites=["zzz99"]).status_code, 400)
        i = self.item(codes=["old01"])
        self.assertEqual(self.post("item_edit", i.pk, title="x", priority=2, sites=["old01"]).status_code, 302)
        self.assertEqual(WorkItem.objects.get().site_codes, ["old01"])

    def test_edit_logs_only_what_changed(self):
        i = self.item(codes=["scl02"], hours="2.0")
        self.post("item_edit", i.pk, title="Swap an optic", priority=3, sites=["fmt01"], hours="2")
        self.assertEqual({(e.what, e.old, e.new) for e in i.events.all()},
                         {("priority", "Normal", "High"), ("sites", "scl02", "fmt01")})

    def test_assign_to_me(self):
        r = self.client.get(reverse("work:item_new"))
        ada = Operator.objects.get()  # listed on the very first page they open
        self.assertContains(r, '<option value="%d"' % ada.pk)
        self.assertContains(r, "Assign to me")
        i = self.item()
        url = reverse("work:item", args=[i.pk])
        self.assertContains(self.client.get(url), "Assign to me")
        self.post("item_take", i.pk)
        self.post("item_take", i.pk)
        i.refresh_from_db()
        self.assertEqual(i.owner, ada)
        self.assertEqual([(e.what, e.old, e.new) for e in i.events.all()], [("owner", "none", "Ada Example")])
        self.assertNotContains(self.client.get(url), "Assign to me")
        self.post("split", lines="one", mine="1", create="1")
        self.assertEqual(WorkItem.objects.get(title="one").owner, ada)

    def test_history_has_every_change_in_full(self):
        text = "first line\n" + "x" * 500
        i = self.item(description=text)
        self.post("item_edit", i.pk, title=i.title, priority=2, description="shorter")
        self.post("comment_add", i.pk, body="looked at it")
        self.post("item_status", i.pk, status="done")
        i.comments.create(at=datetime.datetime(2020, 1, 1, tzinfo=datetime.timezone.utc), byline="Old Hand", body="old")
        e = i.events.get(what="description")
        self.assertEqual((e.old, e.new, e.is_long), (text, "shorter", True))
        r = self.client.get(reverse("work:item", args=[i.pk]))
        self.assertEqual([h["event"].what if "event" in h else "comment" for h in r.context["history"]],
                         ["status", "comment", "description", "comment"])
        self.assertContains(r, "x" * 500)
        self.assertContains(r, "Old Hand")

    def test_blocked_needs_a_reason(self):
        i = self.item()
        self.post("item_status", i.pk, status="blocked")
        i.refresh_from_db()
        self.assertEqual(i.status, "open")
        self.post("item_status", i.pk, status="blocked", reason="waiting for optics")
        i.refresh_from_db()
        self.assertEqual((i.status, i.blocked_reason), ("blocked", "waiting for optics"))

    def test_close_and_reopen(self):
        i = self.item()
        self.post("item_status", i.pk, status="done", reason="swapped, light is good")
        i.refresh_from_db()
        self.assertIsNotNone(i.closed_at)
        self.assertEqual(i.comments.get().body, "swapped, light is good")
        self.post("item_status", i.pk, status="open")
        i.refresh_from_db()
        self.assertIsNone(i.closed_at)
        self.post("item_status", i.pk, status="open", reason="still at it")  # no change, but never lose the words
        self.assertEqual((i.comments.count(), i.events.count()), (2, 2))
        self.assertEqual(self.post("item_status", i.pk, status="nonsense").status_code, 404)

    def test_filters(self):
        me = directory._save("ada@example.org")
        a = self.item("at a site", ["scl02"], needs_visit=True)
        b = self.item("two sites", ["scl02", "sfo02"], owner=me)
        c = self.item("paperwork")
        d = self.item("finished", status="done")

        def ids(qs):
            return {i.pk for i in self.client.get("/admin/work/?" + qs).context["items"]}
        self.assertEqual(ids(""), {a.pk, b.pk, c.pk})
        self.assertEqual(ids("site=scl02&site=sfo02"), {a.pk, b.pk})
        self.assertEqual(ids("site=none"), {c.pk})
        self.assertEqual(ids("site=none&site=sfo02"), {b.pk, c.pk})
        self.assertEqual(ids("owner=me"), {b.pk})
        self.assertEqual(ids("visit=1"), {a.pk})
        self.assertEqual(ids("status=done"), {d.pk})
        self.assertEqual(ids("status=all&q=%%23%d" % d.pk), {d.pk})

    def test_times_are_pacific(self):
        i = self.item()
        i.comments.create(at=datetime.datetime(2027, 1, 5, 3, 0, tzinfo=datetime.timezone.utc), body="hi")
        self.assertContains(self.client.get(reverse("work:item", args=[i.pk])), "2027-01-04 19:00 PST")

    def test_text_is_escaped(self):
        i = self.item("<script>x</script>", description="<img src=x onerror=1> https://example.org/")
        self.post("comment_add", i.pk, body="<b>hi</b>")
        r = self.client.get(reverse("work:item", args=[i.pk]))
        for raw in ("<script>x", "<img src=x", "<b>hi"):
            self.assertNotContains(r, raw)

    def test_split(self):
        self.assertEqual(split_lines("- one\n\n2) two\n * [x] three  x\n4. 48V feed\n10G port"),
                         ["one", "two", "three x", "48V feed", "10G port"])
        r = self.post("split", lines="- one\n- two", site=["scl02"], needs_visit="1")
        self.assertEqual((WorkItem.objects.count(), r.context["titles"]), (0, ["one", "two"]))
        self.post("split", lines="- one\n- two", site=["scl02"], needs_visit="1", create="1")
        self.assertEqual([(i.title, i.site_codes, i.needs_visit) for i in WorkItem.objects.order_by("id")],
                         [("one", ["scl02"], True), ("two", ["scl02"], True)])

    @override_settings(IXP_NETBOX_URL="https://netbox.example.org/api")
    def test_links(self):
        i = self.item()
        for url in ("javascript:alert(1)", "ftp://example.org/", "https://", "http://[bad"):
            self.post("link_add", i.pk, url=url)
        self.assertEqual(i.links.count(), 0)
        self.post("link_add", i.pk, url="https://netbox.example.org/dcim/devices/12/interfaces/", label="switch")
        self.assertEqual((i.links.get().kind, i.links.get().ref), ("device", "12"))
        self.assertContains(self.client.get(reverse("work:item", args=[i.pk])),
                            'href="https://netbox.example.org/dcim/devices/12/"')


class PartTests(Base):
    def setUp(self):
        super().setUp()
        self.login()

    def test_typing_a_name_reuses_or_adds(self):
        i = self.item()
        self.post("need_add", i.pk, part="LC-LC 3 m", quantity=2)
        self.post("need_add", i.pk, part=" lc-lc  3 M", quantity=1)
        self.post("need_add", i.pk, part="Fiber scope", kind="tool")
        self.assertEqual([(p.name, p.kind) for p in Part.objects.all()],
                         [("Fiber scope", "tool"), ("LC-LC 3 m", "consumed")])
        self.assertEqual(i.needs.count(), 3)

    def test_need_state_and_place(self):
        i = self.item()
        n = PartNeed.objects.create(item=i, part=Part.objects.create(name="optic"))
        self.post("need_edit", n.pk, quantity=2, state="on-hand", place="site:scl02")
        n.refresh_from_db()
        self.assertEqual((n.quantity, n.state, str(n.place)), (2, "on-hand", "scl02 cabinet"))
        self.assertEqual(i.events.get().new, "2 × optic, on hand, scl02 cabinet")
        r = self.client.post(reverse("work:need_edit", args=[n.pk]), {"delete": "1", "next": "https://evil.example/"})
        self.assertTrue(r["Location"].startswith("/admin/work/"))
        self.assertEqual(i.needs.count(), 0)

    def test_equipment_sums_consumed_and_takes_the_largest_tool(self):
        cord, scope = Part.objects.create(name="cord"), Part.objects.create(name="scope", kind="tool")
        for k, (qty, state) in enumerate([(2, "needed"), (2, "on-hand"), (2, "ordered")]):
            i = self.item("job %d" % k, ["scl02"], needs_visit=True)
            PartNeed.objects.create(item=i, part=cord, quantity=qty, state=state)
            PartNeed.objects.create(item=i, part=scope, quantity=1, state="packed" if k else "needed")
        remote = self.item("remote", ["scl02"])
        PartNeed.objects.create(item=remote, part=cord, quantity=50)
        done = self.item("done", ["scl02"], needs_visit=True, status="done")
        PartNeed.objects.create(item=done, part=cord, quantity=50)

        def rows(qs):
            return [(r["part"].name, r["total"], r["to_get"])
                    for r in self.client.get("/admin/work/equipment/?" + qs).context["rows"]]
        self.assertEqual(rows("site=scl02"), [("cord", 6, 2), ("scope", 1, 0)])
        self.assertEqual(rows("site=scl02&all=1"), [("cord", 56, 52), ("scope", 1, 0)])
        self.assertEqual(rows("item=%d" % remote.pk), [("cord", 50, 50)])
        self.assertEqual(rows(""), [])

    def test_an_item_at_two_chosen_sites_counts_once(self):
        i = self.item(codes=["scl02", "sfo02"], needs_visit=True)
        PartNeed.objects.create(item=i, part=Part.objects.create(name="optic"), quantity=2)
        r = self.client.get("/admin/work/equipment/?site=scl02&site=sfo02")
        self.assertEqual(r.context["rows"][0]["total"], 2)

    def test_rename_merges(self):
        keep, dup = Part.objects.create(name="LC-LC 3 m"), Part.objects.create(name="3m LC patch")
        PartNeed.objects.create(item=self.item(), part=dup, quantity=4)
        self.post("part_edit", dup.pk, name="lc-lc 3 m", kind="consumed")
        self.assertEqual(Part.objects.get(), keep)
        self.assertEqual(keep.needs.get().quantity, 4)
        self.post("part_edit", keep.pk, delete="1")
        self.assertEqual(Part.objects.count(), 1)


class FileTests(Base):
    def setUp(self):
        super().setUp()
        self.login()

    def test_only_real_images_show_inline(self):
        i = self.item()
        self.client.post(reverse("work:attach", args=[i.pk]), {"file": [
            SimpleUploadedFile("rack.png", PNG, "image/png"),
            SimpleUploadedFile("fake.png", b"<script>1</script>", "image/png")]})
        rack, fake = i.attachments.all()
        r = self.client.get(reverse("work:attachment", args=[rack.key]))
        self.assertEqual((r["Content-Type"], b"".join(r.streaming_content)), ("image/png", PNG))
        self.assertTrue(r["Content-Disposition"].startswith("inline"))
        r = self.client.get(reverse("work:attachment", args=[fake.key]))
        self.assertEqual(r["Content-Type"], "application/octet-stream")
        self.assertTrue(r["Content-Disposition"].startswith("attachment"))
        self.assertEqual(r["X-Content-Type-Options"], "nosniff")
        b"".join(r.streaming_content)
        self.client.post(reverse("work:attachment_delete", args=[rack.key]))
        with self.assertRaises(FileNotFoundError):
            open(files.path(rack), "rb")

    def test_too_big(self):
        i = self.item()
        with mock.patch("work.files.MAX_BYTES", 10):
            self.post("attach", i.pk, file=SimpleUploadedFile("rack.png", PNG))
        self.assertEqual(i.attachments.count(), 0)


def _user(pk, email, name):
    return {"pk": pk, "username": email.split("@")[0], "email": email, "name": name}


class DirectoryTests(TestCase):
    def sync(self, admins, volunteers, status=200):
        def answer(request):
            self.assertEqual(request.headers["Authorization"], "Bearer t")
            who = admins if request.url.params["groups_by_name"] == "IX Administrators" else volunteers
            page = int(request.url.params["page"])
            return httpx.Response(status, json={"results": who[page - 1:page],
                                                "pagination": {"next": page + 1 if page < len(who) else 0}})
        real = httpx.Client
        with override_settings(AUTHENTIK_DIRECTORY_TOKEN="t", AUTHENTIK_URL="https://login.example.org"), \
                mock.patch("work.directory.httpx.Client",
                           lambda **kw: real(transport=httpx.MockTransport(answer), **kw)):
            return directory.sync()

    def test_sync_pages_marks_groups_and_retires(self):
        ada, bo, cy = _user(1, "ada@example.org", "Ada"), _user(2, "bo@example.org", "Bo"), _user(3, "cy@example.org", "Cy")
        self.assertEqual(self.sync([ada, bo], [bo, cy])["operators"], 3)
        self.assertEqual([(o.name, o.is_admin, o.is_volunteer) for o in Operator.objects.all()],
                         [("Ada", True, False), ("Bo", True, True), ("Cy", False, True)])
        self.assertEqual(self.sync([_user(1, "ada@new.example", "Ada")], [])["left"], 2)
        self.assertEqual(Operator.objects.get(active=True).email, "ada@new.example")
        self.assertEqual(Operator.objects.count(), 3)
        self.assertEqual(Place.objects.filter(kind="person").count(), 3)

    def test_failures_change_nothing(self):
        self.sync([_user(1, "ada@example.org", "Ada")], [])
        with self.assertRaises(httpx.HTTPStatusError):
            self.sync([], [], status=403)
        with self.assertRaises(RuntimeError):
            self.sync([], [_user(2, "bo@example.org", "Bo")])
        self.assertEqual(Operator.objects.get(active=True).name, "Ada")

    def test_sync_adopts_a_row_made_at_first_use(self):
        op = directory._save("Ada@example.org", name="Ada")
        self.sync([_user(1, "ada@example.org", "Ada Example")], [])
        op.refresh_from_db()
        self.assertEqual((op.authentik_id, op.name), (1, "Ada Example"))
        self.assertEqual(Operator.objects.count(), 1)

    def test_the_built_in_account_is_not_a_person(self):
        self.sync([_user(1, "ada@example.org", "Ada"), _user(2, "root@example.org", "Default Admin") | {"username": "akadmin"}], [])
        self.assertEqual(Operator.objects.get().name, "Ada")

    def test_no_token_does_nothing(self):
        with override_settings(AUTHENTIK_DIRECTORY_TOKEN=""):
            self.assertIn("skipped", directory.sync())


@override_settings(LG_USE_FIXTURES=False,
                   CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}})
class SiteListTests(SimpleTestCase):
    def test_last_good_list_survives_an_outage(self):
        cache.clear()
        self.addCleanup(cache.clear)
        with mock.patch("work.sites._fetch", return_value=SITES):
            self.assertEqual(sites.codes(), ["sfo02", "scl02", "fmt01"])
        cache.delete(sites.FRESH)
        with mock.patch("work.sites._fetch", side_effect=httpx.ConnectError("down")), self.assertLogs("work"):
            self.assertEqual(sites.codes(), ["sfo02", "scl02", "fmt01"])
