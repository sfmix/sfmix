"""Work tracker tests (design doc 022, step 1). All people and items are synthetic."""
import datetime
import re
import shutil
import tempfile
import time
from unittest import mock

import httpx
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from django.utils import timezone
from django.test import SimpleTestCase, TestCase, override_settings
from django.urls import get_resolver, reverse

from . import directory, files, sites, slack, stock, summary, tasks
from .devmock.netbox import FakeNetBox
from .models import Attachment, ItemLink, ItemSite, Operator, PartNeed, Tour, TourAnswer, TourFile, TourStop, WorkItem
from .views import split_lines

ADMIN, VOLUNTEER, PARTICIPANT = ["IX Administrators"], ["IX Volunteers"], ["as64496"]
PNG = b"\x89PNG\r\n\x1a\n" + b"\0" * 32
SITES = [{"code": "sfo02", "name": "200 Paul", "city": "San Francisco"}, {"code": "scl02", "name": "CoreSite SV4"},
         {"code": "fmt01", "name": "Hurricane Electric FMT2"}]


def _views():
    for r in get_resolver().url_patterns:
        for p in getattr(r, "url_patterns", []):
            if p.callback.__module__ in ("work.views", "work.tours"):
                yield p


TOUR_VIEWS = ("tour", "tour_edit", "tour_items", "stop_add", "tour_people", "poll", "tour_schedule", "tour_cancel",
              "tour_close", "tour_day", "tour_pack", "tour_ics", "tour_log", "tour_log_save", "tour_slack", "tour_summary")


class Base(TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        o = override_settings(
            WORK_FILES_DIR=tmp, LG_USE_FIXTURES=False, NETBOX_STOCK_TOKEN="t",
            CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
            STORAGES={"staticfiles": {"BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage"}})
        o.enable()
        self.addCleanup(o.disable)
        p = mock.patch("work.sites.all_sites", return_value=SITES)
        p.start()
        self.addCleanup(p.stop)
        cache.clear()
        self.netbox = FakeNetBox()
        self.real_client = real = httpx.Client
        p = mock.patch("work.stock.httpx.Client",
                       lambda **kw: real(**kw | {"transport": httpx.MockTransport(self.netbox)}))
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

    def need(self, item, key="module:1", name="LC-LC 3 m", **kw):
        return PartNeed.objects.create(item=item, part_key=key, part_name=name, **kw)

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
        n = self.need(i)
        tour = Tour.objects.create(name="South Bay", organizer=Operator.objects.create(email="o@example.org"))
        stop = TourStop.objects.create(tour=tour, site="scl02", position=0)
        link = ItemLink.objects.create(item=i, kind="url", ref="https://example.org/")
        pks = {"part": "module:1", "need_edit": n.pk, "link_delete": link.pk, "attachment": a.key, "stop_edit": stop.pk, **dict.fromkeys(TOUR_VIEWS, tour.pk),
               "slack_id": tour.organizer_id, "tour_file": a.key,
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
        self.need(i, quantity=2, location_id=1, location_name="fmt01 Storage")
        for url in ("/admin/work/", "/admin/work/sites/", "/admin/work/equipment/?site=scl02", "/admin/work/parts/",
                    "/admin/work/parts/?place=1", "/admin/work/parts/module:1/", "/admin/work/parts/device:1/", "/admin/work/new/?site=scl02", "/admin/work/split/",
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
        self.post("need_add", i.pk, part=" lc-lc  3 M", quantity=2)
        self.post("need_add", i.pk, part="q.100", quantity=1)
        self.post("need_add", i.pk, part="Fiber scope", kind="Tool")
        self.assertEqual([(n.part_key, n.part_name, n.is_tool) for n in i.needs.all()],
                         [("module:3", "Acme Q.100 (QSFP28 100GBASE-LR4)", False), ("module:104", "Fiber scope", True),
                          ("module:1", "LC-LC 3 m", False)])
        self.assertEqual(self.netbox.messages, ["Ada Example, in the portal: new part"])

    def test_need_state_and_place(self):
        i = self.item()
        n = self.need(i, name="optic")
        self.post("need_edit", n.pk, quantity=2, state="on-hand", place="2")
        n.refresh_from_db()
        self.assertEqual((n.quantity, n.state, n.location_id, n.location_name), (2, "on-hand", 2, "scl02 Cabinet"))
        self.assertEqual(i.events.get().new, "2 × optic, on hand, scl02 Cabinet")
        r = self.client.post(reverse("work:need_edit", args=[n.pk]), {"delete": "1", "next": "https://evil.example/"})
        self.assertTrue(r["Location"].startswith("/admin/work/"))
        self.assertEqual(i.needs.count(), 0)

    def test_equipment_sums_parts_and_takes_the_largest_tool(self):
        for k, (qty, state) in enumerate([(2, "needed"), (2, "on-hand"), (2, "ordered")]):
            i = self.item("job %d" % k, ["scl02"], needs_visit=True)
            self.need(i, name="cord", quantity=qty, state=state)
            self.need(i, "module:2", "scope", is_tool=True, state="packed" if k else "needed")
        remote = self.item("remote", ["scl02"])
        self.need(remote, name="cord", quantity=50)
        self.need(self.item("done", ["scl02"], needs_visit=True, status="done"), name="cord", quantity=50)

        def rows(qs):
            return [(r["name"], r["total"], r["to_get"])
                    for r in self.client.get("/admin/work/equipment/?" + qs).context["rows"]]
        self.assertEqual(rows("site=scl02"), [("cord", 6, 2), ("scope", 1, 0)])
        self.assertEqual(rows("site=scl02&all=1"), [("cord", 56, 52), ("scope", 1, 0)])
        self.assertEqual(rows("item=%d" % remote.pk), [("cord", 50, 50)])
        self.assertEqual(rows(""), [])
        self.assertContains(self.client.get("/admin/work/equipment/?site=scl02"), "40 at fmt01 Storage")

    def test_an_item_at_two_chosen_sites_counts_once(self):
        self.need(self.item(codes=["scl02", "sfo02"], needs_visit=True), quantity=2)
        r = self.client.get("/admin/work/equipment/?site=scl02&site=sfo02")
        self.assertEqual(r.context["rows"][0]["total"], 2)

    def test_renames_in_netbox_are_followed(self):
        n = self.need(self.item(), location_id=3, location_name="Ada")
        self.netbox.modules[0]["model"] = "LC-LC patch, 3 m"
        self.netbox.locations[0]["description"] = "the spares room"
        tasks.refresh_part_names()
        n.refresh_from_db()
        self.assertEqual((n.part_name, n.location_name), ("LC-LC patch, 3 m", "Ada Example"))
        self.assertEqual(stock.load()["locations"][1]["label"], "fmt01 Storage (the spares room)")


class SpareTests(Base):
    def setUp(self):
        super().setUp()
        self.login()

    def spares(self):
        return sorted((a["module_type"]["id"], a["storage_location"]["id"], a["custom_fields"]["quantity"], a["serial"])
                      for a in self.netbox.assets.values())

    def flash(self):
        return self.client.get("/admin/work/parts/").context["flash"]

    def test_parts_page_lists_spares_devices_and_needs_but_not_the_library(self):
        self.need(self.item(), quantity=5)
        rows = {r["name"]: (r["needed"], r["spares"]) for r in self.client.get("/admin/work/parts/").context["parts"]}
        self.assertEqual(rows, {"LC-LC 3 m": (5, 40), "Acme Q.100 (QSFP28 100GBASE-LR4)": (0, 1), "Acme Example 48": (0, 1)})
        self.assertNotIn("Library entry", [t["label"] for t in stock.load()["types"].values()])

    def test_adding_counts_up_one_record_but_serials_stand_alone(self):
        self.post("spare_add", part="LC-LC 3 m", quantity=5, place=1)
        self.post("spare_add", part="LC-LC 3 m", quantity=1, place=1, serial="SYN9")
        self.post("spare_add", part="LC-LC 3 m", quantity=2, place=1, serial="SYN10")
        self.assertEqual(self.spares(), [(1, 1, 1, "SYN9"), (1, 1, 45, None), (3, 2, 1, "SYN0002")])
        self.assertTrue(all(m.startswith("Ada Example, in the portal") for m in self.netbox.messages))

    def test_count(self):
        self.post("spare_count", **{"n-1": 38, "was-1": 40, "n-2": 1, "was-2": 1})
        self.assertEqual(self.spares()[0][2], 38)
        self.assertEqual(self.netbox.messages, ["Ada Example, in the portal: counted 38, was 40"])
        self.post("spare_count", **{"n-1": 10, "was-1": 40})
        self.assertEqual(self.spares()[0][2], 38)
        self.assertIn("there are now 38", self.flash()[-1][1])
        for bad in ("-1", "", "x", "²"):
            self.post("spare_count", **{"n-1": bad, "was-1": 38})
        self.assertEqual(self.spares()[0][2], 38)

    def test_move_part_then_the_rest(self):
        self.post("spare_edit", 1, was=40, quantity=10, place=3)
        self.assertEqual(self.spares()[:2], [(1, 1, 30, None), (1, 3, 10, None)])
        self.post("spare_edit", 1, was=30, quantity=31, place=3)
        self.post("spare_edit", 1, was=30, quantity=30, place=3)
        self.assertEqual(self.spares()[:2], [(1, 1, 0, None), (1, 3, 40, None)])
        self.post("spare_edit", 2, was=1, quantity=1, place=1)
        self.assertEqual(self.spares()[2], (3, 1, 1, "SYN0002"))

    def test_remove(self):
        self.post("spare_edit", 2, was=1, delete="1")
        self.assertEqual(len(self.spares()), 1)

    def test_netbox_down(self):
        i = self.item(codes=["scl02"])
        self.need(i, location_id=1, location_name="fmt01 Storage")
        self.client.get("/admin/work/parts/")
        cache.delete(stock.FRESH)
        self.netbox.down = True
        with self.assertLogs("work"):
            for url in ("/admin/work/items/%d/" % i.pk, "/admin/work/parts/", "/admin/work/parts/module:1/"):
                self.assertContains(self.client.get(url), "fmt01 Storage")
            self.assertContains(self.client.get("/admin/work/parts/"), "NetBox is not answering")
            self.post("need_add", i.pk, part="Brand new thing")
            self.post("spare_count", **{"n-1": 1, "was-1": 40})
        self.assertEqual((i.needs.count(), self.spares()[0][2]), (1, 40))
        cache.clear()
        with self.assertLogs("work"):
            self.assertEqual(self.client.get("/admin/work/items/%d/" % i.pk).status_code, 200)

    def test_viewing_needs_no_token(self):
        with override_settings(NETBOX_STOCK_TOKEN=""):
            self.assertEqual(self.client.get("/admin/work/parts/").status_code, 200)


class TourTests(Base):
    def setUp(self):
        super().setUp()
        self.login()
        self.bo = Operator.objects.create(email="bo@example.org", name="Bo Example")

    def tour(self, items=(), **kw):
        self.post("tour_new", **{"name": "South  Bay", "day": ["2027-01-16", "2027-01-15"], "site": ["scl02", "fmt01", "bogus"],
                                 "hours": "5", "item": [i.pk for i in items]} | kw)
        return Tour.objects.latest("pk")

    def test_propose(self):
        i = self.item(codes=["scl02"], needs_visit=True)
        t = self.tour([i])
        self.assertEqual((t.name, t.days, str(t.organizer), t.status),
                         ("South Bay", ["2027-01-15", "2027-01-16"], "Ada Example", "proposed"))
        self.assertEqual([s.site for s in t.stops.all()], ["scl02", "fmt01"])
        self.assertEqual([str(p.operator) for p in t.people.all()], ["Ada Example"])
        i.refresh_from_db()
        self.assertEqual((i.tour, i.events.get().new), (t, "South Bay"))
        other = self.tour([i], name="Second")
        self.assertEqual(other.items.count(), 0)

    def test_bad_forms_say_why_and_keep_the_input(self):
        for bad in ({"day": []}, {"day": ["soon"]}, {"name": " "}, {"hours": "nan"}, {"hours": "0"},
                    {"day": ["2027-01-%02d" % d for d in range(1, 32)] + ["2027-03-%02d" % d for d in range(1, 32)]
                     + ["2027-05-01"]}):
            data = {"name": "Kept", "day": ["2027-01-15"], "hours": "4", "site": ["scl02"]} | bad
            r = self.client.post("/admin/work/tours/new/", data)
            self.assertEqual(r.status_code, 400, bad)
        self.assertEqual(Tour.objects.count(), 0)

    def answers(self, t, op, **slots):
        for k, a in slots.items():
            d, p = k[1:].split("_")
            TourAnswer.objects.create(tour=t, operator=op, day="2027-01-" + d, part=p, answer=a)

    def test_poll_saves_only_offered_slots_and_ranks(self):
        t = self.tour()
        url = "/admin/work/tours/%d/poll/" % t.pk
        self.client.post(url, {"answers": '{"2027-01-15/am": "yes", "2027-01-15/pm": "maybe", "2027-02-01/am": "yes",'
                                          ' "2027-01-16/am": "sure", "2027-01-16/xx": "yes"}'})
        self.assertEqual(t.answers.count(), 2)
        self.answers(t, self.bo, d15_pm="yes", d16_eve="yes", d15_am="no")
        r = self.client.get(url)
        self.assertEqual([(s["day"].day, s["part"]) for s in r.context["ranked"]], [(15, "pm"), (16, "eve"), (15, "am")])
        self.assertEqual(r.context["waiting"], [])
        self.assertEqual(r.context["mine"], {"2027-01-15/am": "yes", "2027-01-15/pm": "maybe"})
        self.client.post(url, {"answers": "{}"})
        self.assertEqual([str(o) for o in self.client.get(url).context["waiting"]], ["Ada Example"])
        for bad in ("", "[]", "7", '{"x": "yes"}'):
            self.assertEqual(self.client.post(url, {"answers": bad}).status_code, 400, bad)

    def test_poll_offers_a_calendar_only_with_a_client(self):
        url = "/admin/work/tours/%d/poll/" % self.tour().pk
        for client, header in (("", "same-origin"), ("c.apps.example", "same-origin-allow-popups")):
            with override_settings(GOOGLE_OAUTH_CLIENT_ID=client):
                r = self.client.get(url)
            self.assertEqual(r["Cross-Origin-Opener-Policy"], header)
            self.assertEqual(b"poll-calendar.js" in r.content, bool(client))
        # 08:00 to 12:00 Pacific on 2027-01-15
        self.assertContains(r, 'data-from="1800028800000" data-to="1800043200000"')

    def test_schedule_adds_who_said_yes_and_makes_calendar_entries(self):
        t = self.tour()
        self.answers(t, self.bo, d15_am="yes")
        self.post("tour_schedule", t.pk, date="2027-01-15", time="09:30", hours="5")
        t.refresh_from_db()
        self.assertEqual((t.status, t.starts_at.isoformat()), ("scheduled", "2027-01-15T17:30:00+00:00"))
        self.assertEqual(t.people.count(), 2)
        late = self.client.post("/admin/work/tours/%d/poll/" % t.pk, {"answers": "{}"})
        self.assertEqual((late["Location"], t.answers.count()), ("/admin/work/tours/%d/" % t.pk, 1))
        body = self.client.get("/admin/work/tours/%d/tour.ics" % t.pk).content
        for want in (b"DTSTART:20270115T173000Z", b"DTEND:20270115T223000Z", b"SUMMARY:SFMIX tour: South Bay", b"SEQUENCE:1"):
            self.assertIn(want + b"\r\n", body)
        self.assertTrue(all(len(x) <= 75 for x in body.split(b"\r\n")))
        self.assertIn("20270115T173000Z%2F20270115T223000Z", self.client.get("/admin/work/tours/%d/" % t.pk).context["google"])
        self.post("tour_schedule", t.pk, date="someday", time="09:30")
        t.refresh_from_db()
        self.assertEqual(t.starts_at.isoformat(), "2027-01-15T17:30:00+00:00")

    def test_page_offers_waiting_items_and_warns(self):
        waiting = self.item("waiting", ["fmt01"], needs_visit=True)
        self.item("remote", ["fmt01"])
        self.item("elsewhere", ["sfo02"], needs_visit=True)
        t = self.tour([self.item("heavy", ["sfo02"], needs_visit=True, people_needed=2, hours=9)])
        c = self.client.get("/admin/work/tours/%d/" % t.pk).context
        self.assertEqual([i.pk for i in c["offered"]], [waiting.pk])
        self.assertEqual(len(c["loose"]), 1)
        self.assertEqual(len(c["warnings"]), 2)
        self.post("tour_items", t.pk, item=[waiting.pk])
        self.assertEqual(t.items.count(), 2)
        self.post("tour_items", t.pk, remove=waiting.pk)
        self.assertEqual(t.items.count(), 1)

    def test_stops(self):
        t = self.tour()
        self.post("stop_add", t.pk, place="1")
        self.post("stop_add", t.pk, site="scl02")
        pickup = t.stops.get(location_id=1)
        self.post("stop_edit", pickup.pk, do="up")
        self.assertEqual([str(s) for s in t.stops.all()], ["scl02", "fmt01 Storage", "fmt01"])
        self.post("stop_edit", t.stops.first().pk, do="access", ready="on", note="Ada and Bo")
        self.assertTrue(t.stops.first().access_ready)
        self.post("stop_edit", pickup.pk, do="remove")
        self.assertEqual(t.stops.count(), 2)

    def test_people(self):
        t = self.tour()
        self.post("tour_people", t.pk, operator=self.bo.pk, role="remote")
        self.post("tour_people", t.pk, role="")
        self.assertEqual([(str(p.operator), p.role) for p in t.people.all()], [("Bo Example", "remote")])
        self.assertEqual(self.post("tour_people", t.pk, role="boss").status_code, 404)

    def test_day_page_ticks_and_packs(self):
        i, j = self.item(codes=["scl02"]), self.item(codes=["fmt01"])
        t = self.tour([i, j])
        self.need(i), self.need(j)
        self.post("tour_pack", t.pk, key="module:1")
        self.assertEqual({n.state for n in PartNeed.objects.all()}, {"packed"})
        self.post("tour_pack", t.pk, key="module:1", undo="1")
        self.assertEqual({n.state for n in PartNeed.objects.all()}, {"on-hand"})
        url = "/admin/work/tours/%d/day/" % t.pk
        self.assertContains(self.client.get(url), 'underline" href="/admin/work/items/%d/">#%d</a>' % (i.pk, i.pk))
        r = self.client.post("/admin/work/items/%d/status/" % i.pk, {"status": "done", "next": url})
        self.assertEqual(r["Location"], url)
        self.assertEqual(self.client.get(url).status_code, 200)

    def test_section_links_have_targets(self):
        t = self.tour([self.item(codes=["scl02"])], note="Bring lunch")
        stop = "stop-%d" % t.stops.first().pk
        for path, some in (("", {"notes", "stops", stop, "items", "packing", "history", "people", "schedule"}),
                           ("day/", {"packing", stop})):
            html = self.client.get("/admin/work/tours/%d/%s" % (t.pk, path)).content.decode()
            links = re.findall(r'class="nd-anchor" href="#([^"]*)"', html)
            self.assertLessEqual(some, set(links))
            for i in links:
                self.assertEqual(html.count(' id="%s"' % i), 1, i)

    def test_close_returns_what_was_left(self):
        done, left = self.item("done", ["scl02"]), self.item("left", ["scl02"])
        t = self.tour([done, left])
        self.assertEqual(self.client.get("/admin/work/tours/%d/close/" % t.pk).status_code, 404)
        self.post("tour_schedule", t.pk, date="2027-01-15", time="09:30")
        self.assertEqual(self.client.get("/admin/work/tours/%d/close/" % t.pk).status_code, 200)
        self.post("tour_close", t.pk, done=[done.pk])
        for x in (t, done, left):
            x.refresh_from_db()
        self.assertEqual((t.status, done.status, done.tour, left.status, left.tour), ("done", "done", t, "open", None))
        self.assertEqual((left.events.first().old, left.events.first().new), ("South Bay", "none, left undone"))
        self.assertEqual(self.post("tour_people", t.pk, role="remote").status_code, 404)
        self.assertEqual(self.client.get("/admin/work/tours/").status_code, 200)

    def test_cancel_returns_everything(self):
        i = self.item()
        t = self.tour([i])
        self.post("tour_cancel", t.pk)
        i.refresh_from_db()
        self.assertIsNone(i.tour)


class FakeSlack:
    """Just enough of Slack's API. Members: U0000BO and the bot."""

    def __init__(self):
        self.calls, self.members, self.history, self.taken = [], ["U00000BOT"], [], set()
        self.fail, self.replies, self.file = {}, {}, (200, "image/png", PNG)

    def of(self, method):
        return [a for m, a in self.calls if m == method]

    def __call__(self, request):
        if request.url.host == "files.slack.com":
            status, kind, body = self.file
            return httpx.Response(status, content=body, headers={"Content-Type": kind})
        assert request.headers["Authorization"] == "Bearer x"
        method = request.url.path.rsplit("/", 1)[1]
        a = dict(httpx.QueryParams(request.content.decode()))
        self.calls.append((method, a))
        err = self.fail.get(method)
        if method == "users.lookupByEmail" and a["email"] != "bo@example.org":
            err = "users_not_found"
        if method == "conversations.create" and a["name"] in self.taken:
            err = "name_taken"
        if err:
            return httpx.Response(200, json={"ok": False, "error": err})
        if method == "conversations.invite":
            self.members.append(a["users"])
        return httpx.Response(200, json={"ok": True, "ts": "1.0", "channel": {"id": "C1"}, "members": self.members, "user": {
            "id": "U0000BO", "real_name": "Cy Example"}, "messages": self.replies.get(a.get("ts"), self.history)})


class SlackTests(Base):
    def setUp(self):
        super().setUp()
        o = override_settings(SLACK_BOT_TOKEN="x", WORK_SLACK_CHANNEL="C0", WORK_SLACK_TOUR_PREFIX="test-tour-")
        o.enable()
        self.addCleanup(o.disable)
        self.slack, real = FakeSlack(), self.real_client
        p = mock.patch("work.slack._client", lambda: real(transport=httpx.MockTransport(self.slack),
                                                          headers={"Authorization": "Bearer x"}))
        p.start()
        self.addCleanup(p.stop)
        self.login()
        self.bo = Operator.objects.create(email="bo@example.org", name="Bo Example")
        self.t = Tour.objects.create(name="South Bay & <more>", organizer=self.bo, days=["2027-01-15"])
        self.t.people.create(operator=self.bo)

    def test_views_queue_a_job_only_with_a_token(self):
        for token, n in (("x", 1), ("", 0)):
            with override_settings(SLACK_BOT_TOKEN=token), mock.patch("django_q.tasks.async_task") as task, \
                    self.captureOnCommitCallbacks(execute=True):
                self.post("tour_new", name="A", day="2027-01-15", hours=4)
            self.assertEqual(task.call_count, n)
        self.assertEqual(self.slack.calls, [])

    def test_propose_makes_one_private_channel(self):
        self.slack.taken = {"test-tour-2027-01-south-bay-more"}
        self.assertEqual(slack.update(self.t.pk, "proposed", "https://p.example/t/1/"), "ok")
        slack.update(self.t.pk, "people", "https://p.example/t/1/")
        made = self.slack.of("conversations.create")
        self.assertEqual([(a["name"], a["is_private"]) for a in made],
                         [("test-tour-2027-01-south-bay-more", "true"), ("test-tour-2027-01-south-bay-more-2", "true")])
        self.assertEqual(self.slack.of("conversations.invite"), [{"channel": "C1", "users": "U0000BO"}])
        posts = self.slack.of("chat.postMessage")
        self.assertEqual([p["channel"] for p in posts], ["C1", "C0"])
        self.assertIn("South Bay &amp; &lt;more&gt;", posts[1]["text"])
        self.assertTrue(posts[1]["text"].endswith(" Channel: <#C1>"))
        self.assertEqual(len(self.slack.of("pins.add")), 1)

    def test_publishing_posts_the_log_once(self):
        Tour.objects.filter(pk=self.t.pk).update(status="done", starts_at=timezone.now(), slack_archived=True)
        for data, n in (({}, 0), ({"publish": "1"}, 1), ({"publish": "1"}, 0)):
            with mock.patch("django_q.tasks.async_task") as task, self.captureOnCommitCallbacks(execute=True):
                self.post("tour_log_save", self.t.pk, log="Fitted <2> shelves.", **data)
            self.assertEqual(task.call_count, n)
            if n:
                self.assertEqual(slack.update(*task.call_args.args[1:]), "ok")
        post, = self.slack.of("chat.postMessage")
        self.assertEqual(post["channel"], "C0")
        self.assertRegex(post["text"], r"^Visit log: <http\S+/admin/work/tours/%d/log/\|South Bay &amp; &lt;more&gt;>\n\nFitted &lt;2&gt; shelves\.$" % self.t.pk)
        self.t.log = "a line\n" * 1000
        long = slack._announcement(self.t, "published", "https://p.example/")
        self.assertLess(len(long), 3200)
        self.assertTrue(long.endswith("a line\n… (the rest is in the portal)"))

    def test_a_failure_is_shown_and_cleared(self):
        self.slack.fail = {"conversations.create": "restricted_action"}
        with self.assertLogs("work"):
            slack.update(self.t.pk, "proposed", "https://p.example/")
        self.assertContains(self.client.get("/admin/work/tours/%d/" % self.t.pk), "Making the channel: restricted_action")
        self.slack.fail = {}
        slack.update(self.t.pk, "retry", "https://p.example/")
        self.t.refresh_from_db()
        self.assertEqual((self.t.slack_error, self.t.slack_channel), ("", "C1"))

    def test_every_operator_is_invited_once(self):
        for n, flags in enumerate(({"is_admin": True}, {"is_volunteer": True}, {}, {"is_admin": True, "active": False})):
            Operator.objects.create(email="n%d@example.org" % n, name="N%d" % n, slack_id="U0000N%d" % n, **flags)
        invited = lambda: [a["users"] for a in self.slack.of("conversations.invite")]
        slack.update(self.t.pk, "proposed", "https://p.example/")
        self.assertEqual(invited(), ["U0000BO", "U0000N0", "U0000N1"])
        self.slack.members = ["U00000BOT"]  # all leave: only the person on the tour is brought back
        slack.update(self.t.pk, "people", "https://p.example/")
        self.assertEqual(invited()[3:], ["U0000BO"])
        Operator.objects.create(email="new@example.org", name="New", slack_id="U0000NEW", is_volunteer=True)
        slack.copy_all()
        self.assertEqual(invited()[4:], ["U0000NEW"])

    def test_someone_with_another_email(self):
        ada = Operator.objects.create(email="ada@other.example", name="Ada")
        self.t.people.create(operator=ada)
        self.assertEqual(slack.update(self.t.pk, "proposed", "https://p.example/"), "ok")
        self.assertContains(self.client.get("/admin/work/tours/%d/" % self.t.pk), "No Slack account found yet for Ada")
        for bad, good in ((" nope ", ""), ("u0123abcd", "U0123ABCD")):
            with mock.patch("work.slack.tell"):
                self.post("slack_id", ada.pk, slack_id=bad, tour=self.t.pk)
            ada.refresh_from_db()
            self.assertEqual(ada.slack_id, good)

    def test_copy_keeps_everything_once(self):
        self.t.slack_channel = "C1"
        self.t.save()
        f = {"id": "F1", "name": "rack.png", "size": 40, "mimetype": "image/png", "url_private_download": "https://files.slack.com/a"}
        self.slack.history = [
            {"ts": "1700000000.1", "user": "U0000CY", "text": "See <https://x.example/a?b=1&amp;c|this>, <@U0000CY>", "reply_count": 1,
             "files": [f, f | {"id": "F2", "url_private_download": "https://evil.example/a"}, {"id": "F3", "mode": "tombstone"}]},
            {"ts": "1700000001.1", "user": "U0000CY", "subtype": "channel_join", "text": "joined"}]
        self.slack.replies = {"1700000000.1": [{"ts": "1700000002.1", "thread_ts": "1700000000.1", "user": "U0000CY", "text": "yes",
                                                "files": [f | {"id": "F4", "name": "reply.png"}]}]}
        self.assertEqual(slack.copy_all(), {"saved": 1, "failed": 0})
        self.slack.history = []
        slack.copy_all()
        self.assertEqual([(m.author, m.text) for m in self.t.messages.all()],
                         [("Cy Example", "See this (https://x.example/a?b=1&c), @Cy Example"), ("Cy Example", "yes")])
        saved = TourFile.objects.order_by("name")
        self.assertEqual([(x.name, x.message.text[:3], x.image_type) for x in saved],
                         [("rack.png", "See", "image/png"), ("reply.png", "yes", "image/png")])
        for x in saved:
            r = self.client.get("/admin/work/tour-files/%s/" % x.key)
            self.assertEqual(b"".join(r.streaming_content), PNG)

    def test_a_sign_in_page_is_not_saved_as_a_photo(self):
        self.t.slack_channel = "C1"
        self.t.save()
        self.slack.file = (200, "text/html; charset=utf-8", b"<html>")
        self.slack.history = [{"ts": "1.1", "user": "U0000CY", "text": "", "files": [
            {"id": "F1", "mimetype": "image/png", "url_private_download": "https://files.slack.com/a"}]}]
        with self.assertLogs("work"):
            self.assertEqual(slack.copy_all()["failed"], 1)
        self.assertEqual(TourFile.objects.count(), 0)

    def test_archived_a_week_after_closing_and_only_once_saved(self):
        self.t.slack_channel, self.t.status = "C1", "done"
        for days, fail, archived in ((6, {}, False), (8, {"conversations.history": "ratelimited"}, False), (8, {}, True)):
            self.t.closed_at = timezone.now() - datetime.timedelta(days=days)
            self.t.save()
            self.slack.fail = fail
            with self.assertLogs("work") if fail else self.assertNoLogs("work"):
                slack.copy_all()
            self.t.refresh_from_db()
            self.assertEqual(self.t.slack_archived, archived)
        slack.copy_all()
        self.assertEqual(len(self.slack.of("conversations.archive")), 1)


class VisitLogTests(Base):
    def test_draft_publish_and_site_pages(self):
        self.login()
        done, left = self.item("fit the shelf", ["scl02"]), self.item("trace a cord", ["fmt01"], status="blocked", blocked_reason="no key")
        self.need(done, quantity=2)
        self.post("tour_new", name="South Bay", day="2027-01-15", hours=4, site=["scl02", "fmt01"], item=[done.pk, left.pk])
        t = Tour.objects.get()
        self.post("tour_schedule", t.pk, date="2027-01-15", time="09:30")
        r = self.post("tour_close", t.pk, done=[done.pk])
        url = "/admin/work/tours/%d/log/" % t.pk
        self.assertEqual(r["Location"], url)
        t.refresh_from_db()
        for want in ("Friday 2027-01-15, 09:30", "Who: Ada Example", "Done: #%d fit the shelf" % done.pk,
                     "Left: #%d trace a cord: no key" % left.pk, "2 × LC-LC 3 m, for #%d" % done.pk):
            self.assertIn(want, t.log)
        self.assertNotContains(self.client.get("/admin/work/sites/"), "ast visit")
        self.post("tour_log_save", t.pk, log="", publish="1")
        self.post("tour_log_save", t.pk, log="We went.\r\nIt worked.", publish="1")
        t.refresh_from_db()
        self.assertEqual(t.log, "We went.\nIt worked.")
        self.assertContains(self.client.get(url), "It worked.")
        self.assertContains(self.client.get("/admin/work/sites/"), "ast visit 2027-01-15", count=2)
        self.assertEqual(self.client.get("/admin/work/tours/%d/" % t.pk).status_code, 200)


@override_settings(WORK_LLM_KEY="k", WORK_LLM_URL="https://openrouter.ai/api/v1/chat/completions")
class SummaryTests(Base):
    def setUp(self):
        super().setUp()
        self.login()
        self.t = Tour.objects.create(name="South Bay", status="done", days=["2027-01-15"], log="What happened:\n\n",
                                     starts_at=timezone.now(), closed_at=timezone.now(),
                                     organizer=Operator.objects.create(email="bo@example.org", name="Bo"))
        for n, (text, bot) in enumerate((("The shelf is in.", False), ("This channel is saved", True), ("", False))):
            self.t.messages.create(ts="%d.0" % n, thread="0.0", author="Bo", at=timezone.now(), text=text, by_bot=bot)
        self.sent = []

    def run_with(self, status=200, body=None, **choice):
        def post(url, **kw):
            self.sent.append((url, kw))
            return httpx.Response(status, json=body or {"choices": [{"finish_reason": "stop"} | choice]})
        with mock.patch("work.summary.httpx.post", post):
            summary.write(self.t.pk)
        self.t.refresh_from_db()

    def test_sends_only_peoples_text_and_only_to_hosts_that_keep_nothing(self):
        self.run_with(message={"content": " Bo fitted the shelf. "})
        self.assertEqual((self.t.summary, self.t.log), ("Bo fitted the shelf.", "What happened:\n\n"))
        url, kw = self.sent[0]
        self.assertEqual(kw["json"]["provider"], {"zdr": True, "data_collection": "deny"})
        self.assertRegex(kw["json"]["messages"][1]["content"], r"^\[[-0-9 :]+\] Bo: The shelf is in\.$")
        self.assertContains(self.client.get("/admin/work/tours/%d/log/" % self.t.pk), "Bo fitted the shelf.")

    def test_every_failure_is_a_note_and_keeps_the_last_summary(self):
        self.run_with(message={"content": "Good."})
        ok = {"content": "x"}
        for kw, note in (({"status": 402, "body": {"error": {"code": 402}}}, "credits"), ({"message": ok, "finish_reason": "length"}, "finish"),
                         ({"message": {"content": None}}, "finish"), ({"body": {"error": {"code": 502}}}, "refused"),
                         ({"message": ok, "error": {"code": 502}}, "refused")):
            with self.assertLogs("work"):
                self.run_with(**kw)
            self.assertIn(note, self.t.summary_note)
            self.assertEqual(self.t.summary, "Good.")
        self.run_with(message={"content": "NOTHING"})
        self.assertIn("say nothing", self.t.summary_note)

    def test_no_conversation_sends_nothing(self):
        self.t.messages.filter(by_bot=False).delete()
        self.run_with()
        self.assertEqual(self.sent, [])

    def test_queued_on_closing_only_with_a_key(self):
        for key, n in (("k", 1), ("", 0)):
            with override_settings(WORK_LLM_KEY=key), mock.patch("django_q.tasks.async_task") as task:
                self.post("tour_summary", self.t.pk)
                self.assertEqual(task.call_count, n)
                with mock.patch("work.slack._client"):
                    slack.update(self.t.pk, "closed", "https://p.example/")
                self.assertEqual(task.call_count, 2 * n)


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
