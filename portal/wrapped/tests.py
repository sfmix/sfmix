import copy
import io
import json
import re
import tempfile
import time
from datetime import datetime
from pathlib import Path
from unittest import mock

from django.contrib.auth import get_user_model
from django.core.management import CommandError, call_command
from django.test import SimpleTestCase, TestCase, override_settings
from django.utils.html import escape
from PIL import Image

from . import build, story
from .editions import edition, y2026, years

MOCK = json.loads((story.DEVMOCK / "2026.json").read_text())
PLAIN_STATIC = {"staticfiles": {"BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage"}}


class PageTests(TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        o = override_settings(WRAPPED_DIR=self.tmp.name, LG_USE_FIXTURES=False, STORAGES=PLAIN_STATIC)
        o.enable()
        self.addCleanup(o.disable)
        self.write(MOCK)
        self.user = get_user_model().objects.create_user("m@example.org", "m@example.org")

    def write(self, data):
        Path(self.tmp.name, "2026.json").write_text(json.dumps(data))

    def login(self, *asns, admin=False):
        self.client.force_login(self.user)
        s = self.client.session
        s.update({"oidc_asns": list(asns), "oidc_is_ix_admin": admin, "oidc_id_token_expiration": time.time() + 3600})
        s.save()

    def get(self, path=""):
        return self.client.get("/wrapped/2026/" + path)

    def test_everyone_sees_the_exchange(self):
        r = self.get()
        words = y2026.WORDS["exchange"]
        self.assertContains(r, escape(words["open"]["title"]))
        self.assertContains(r, escape(words["thanks"]["sign_in"]))

    def test_a_posted_link_has_a_preview(self):
        for path in ("/wrapped/", "/wrapped/2026/"):
            body = self.client.get(path).content.decode()
            self.assertIn('property="og:url" content="http://testserver%s"' % path, body)
            image = re.search(r'property="og:image" content="http://testserver(/wrapped/2026/card\.png\?v=\w+)"', body)[1]
        r = self.client.get(image)
        self.assertEqual(r["Content-Type"], "image/png")
        self.assertEqual(Image.open(io.BytesIO(r.content)).size, (1200, 630))
        self.login(64496)
        self.assertNotContains(self.get("AS64496/"), "og:")
        self.write({**MOCK, "exchange": {**MOCK["exchange"], "networks": 13}})
        self.assertNotContains(self.get(), image)
        self.write({**MOCK, "complete": False})
        self.client.logout()
        self.assertEqual(self.client.get(image).status_code, 404)

    def test_the_public_pages_hold_no_network_numbers(self):
        data = copy.deepcopy(MOCK)
        for n in data["networks"].values():
            n["sent_bytes"] = n["received_bytes"] = 987654321987
            n["days"] = [{"d": "2026-08-01", "avg": 192837465}]
            n["peers"]["top"] = [{"asn": 64500, "name": "SECRET PEER", "share": 1}]
        self.write(data)
        for login in (None, (64496,)):
            if login:
                self.login(*login)
            body = self.get().content.decode() + self.client.get("/wrapped/").content.decode()
            for secret in ("988 GB", "987654321987", "192837465", "SECRET PEER"):
                self.assertNotIn(secret, body)

    def test_a_network_is_seen_by_its_own_people_and_administrators_only(self):
        r = self.get("AS64496/")
        self.assertRedirects(r, "/login/?next=/wrapped/2026/AS64496/", fetch_redirect_response=False)
        self.login(64497)
        self.assertEqual(self.get("AS64496/").status_code, 403)
        self.login(64496)
        r = self.get("AS64496/")
        self.assertContains(r, "Example Networks")
        self.assertIn("no-store", r["Cache-Control"])
        self.login(admin=True)
        self.assertEqual(self.get("AS64496/").status_code, 200)

    def test_logos_show_where_we_have_them(self):
        art = {"light": {"file": "a.webp"}, "dark": {"file": "b.webp", "paper": "#ffffff"}}
        peer = MOCK["networks"]["64496"]["peers"]["top"][0]["asn"]
        self.login(64496)
        with mock.patch.dict(story.LOGOS, {"64496": art, str(peer): art}, clear=True):
            r = self.get("AS64496/")
        self.assertContains(r, 'style="background:#ffffff"><img src="/static/wrapped/logos/b.webp"', count=1)
        self.assertContains(r, "logos/a.webp")
        self.assertContains(r, '<span class="logo blank"></span>')  # a peer without one

    def test_an_unfinished_year_shows_to_administrators_only(self):
        self.write({**MOCK, "complete": False})
        self.assertEqual(self.get().status_code, 404)
        self.login(64496)
        self.assertEqual(self.get().status_code, 404)
        self.assertEqual(self.get("AS64496/").status_code, 404)
        self.assertEqual(self.client.get("/wrapped/").status_code, 404)
        self.login(admin=True)
        self.assertEqual(self.get().status_code, 200)
        self.assertContains(self.client.get("/wrapped/"), 'href="/wrapped/2026/"')

    def test_the_list_of_years_offers_your_own_networks_only(self):
        r = self.client.get("/wrapped/")
        self.assertContains(r, 'href="/wrapped/2026/"')
        self.assertContains(r, "/login/?next=/wrapped/")
        self.assertNotContains(r, "/wrapped/2026/AS")
        self.login(64496)
        r = self.client.get("/wrapped/")
        self.assertContains(r, 'href="/wrapped/2026/AS64496/"')
        self.assertNotContains(r, "AS64497")

    def test_a_year_without_a_file_or_an_edition_is_not_found(self):
        self.assertEqual(self.client.get("/wrapped/2025/").status_code, 404)
        self.login(64500)
        self.assertEqual(self.get("AS64500/").status_code, 404)


class EditionTests(SimpleTestCase):
    """Every edition stays viewable, and handles thin data."""

    def editions(self):
        self.assertTrue(years())
        for year in years():
            yield edition(year), json.loads((story.DEVMOCK / ("%d.json" % year)).read_text())

    def test_every_edition_has_its_own_mark(self):
        for ed, data in self.editions():
            self.assertRegex(ed.COLOR, r"^#[0-9a-f]{6}$")
            mark = Path(__file__).parent / "static/wrapped" / str(data["year"]) / "mark.svg"
            self.assertIn('id="mark"', mark.read_text())

    def test_the_card_never_names_a_peer(self):
        for ed, data in self.editions():
            for n in data["networks"].values():
                card = json.dumps([s["art"] for s in ed.network(n, data["exchange"]) if (s.get("art") or {}).get("kind") == "card"])
                self.assertIn(n["name"], card)
                for p in n["peers"]["top"] + n["peers"]["new"]:
                    self.assertNotIn(p["name"], card)

    def test_a_nearly_idle_network_still_gets_an_opening_and_a_card(self):
        for ed, data in self.editions():
            labels = [s["label"] for s in ed.network(data["networks"]["64499"], data["exchange"])]
            self.assertEqual(labels, ["Opening", "Your card"])
            self.assertTrue(ed.network(data["networks"]["64499"], data["exchange"])[-1]["art"]["rows"])

    def test_the_words_are_filled_in(self):
        """A mistyped {placeholder} fails here, or shows up as a brace."""
        for ed, data in self.editions():
            x = data["exchange"]
            some = [*data["networks"].values(), {**data["networks"]["64496"], "joined": "2026-09-01", "since": "2026-09-01"}]
            self.assertNotRegex(json.dumps(ed.share(x)), r"\{[a-z_]+\}")
            for slides in (ed.exchange(x), ed.exchange({**x, "joined": x["joined"][:1]}), *(ed.network(n, x) for n in some)):
                said = json.dumps([{k: v for k, v in s.items() if k != "words"} for s in slides if s.pop("art", 1)])
                self.assertNotRegex(said, r"\{[a-z_]+\}")

    def test_any_amount_can_be_pictured(self):
        for power in range(9, 19):
            shown = y2026.scales(3.3 * 10 ** power)
            self.assertEqual(len(shown), 3, power)
            for number, _ in shown:
                self.assertLess(int(number.replace(",", "")), 20_000, power)

    def test_nobody_joined(self):
        for ed, data in self.editions():
            self.assertNotIn("New networks", [s["label"] for s in ed.exchange({**data["exchange"], "joined": []})])

    def test_the_board_can_draw_every_letter(self):
        js = (Path(__file__).parent / "static/wrapped/2026/art.js").read_text()
        font = set(re.findall(r'"(.)": "[01]', js))
        words = "0123456789. " + "".join(story.volume(10 ** (3 * i))[1] + story.rate(10 ** (3 * i))[1] for i in range(7))
        self.assertEqual(set(words) - font, set())


class StoryTests(SimpleTestCase):
    @override_settings(STORAGES=PLAIN_STATIC)
    def test_every_logo_has_its_file(self):
        folder = Path(__file__).parent / "static/wrapped/logos"
        used = {v[on]["file"] for v in story.LOGOS.values() for on in ("light", "dark")}
        self.assertEqual(used, {p.name for p in folder.iterdir()})
        for asn in story.LOGOS:
            self.assertRegex(story.logo(asn, "light")["paper"], r"^(#[0-9a-f]{6})?$")
        self.assertIsNone(story.logo(64496, "light"))

    def test_numbers(self):
        self.assertEqual(story.volume(851_600_000_000_000_000), ("852", "PB"))
        self.assertEqual(story.volume(999_700_000_000_000), ("1.00", "PB"))
        self.assertEqual(story.rate(20.5e9), ("20.5", "Gbps"))
        self.assertEqual([story.roughly(n) for n in (2.04, 356.4, 12345)], ["2", "360", "12,000"])
        self.assertEqual([story.hour(h) for h in (0, 11, 12, 23)], ["12 am", "11 am", "12 pm", "11 pm"])

    def network(self, cell=lambda d, h: 1, days=lambda i: 1):
        return {"days": [{"avg": days(i)} for i in range(60)], "week": [[cell(d, h) for h in range(24)] for d in range(7)]}

    def test_rhythms(self):
        def at(*hours):
            return self.network(lambda d, h: 5 if h in hours else 1)
        for n, want in ((self.network(), "steady"), (at(2), "night"), (at(23), "night"), (at(19), "evening"),
                        (at(9), "morning"), (at(14), "afternoon"), (self.network(lambda d, h: 2 if d > 4 else 1), "weekend"),
                        (self.network(days=lambda i: 1 + i), "climber"),
                        ({**self.network(), "days": []}, None), (self.network(lambda d, h: 0), None)):
            self.assertEqual(story.rhythm(n), want)


class FakeThanos:
    """Steady traffic from July 14 for AS64496 (sending 8 Gbps) and AS64497."""

    since = datetime(2026, 7, 14, tzinfo=build.TZ).timestamp()
    newcomer_left = float("inf")

    def span(self, query, start, end, step, resolution="5m", chunk=None):
        if "sflow" in query:
            found = self.sources(int(re.search(r'dst_asn="(\d+)"', query)[1]), range(start, end + 1, step))
            if "sum_over_time" not in query:
                return found
            # AS64500 has samples for only 1% of the week, the others for all of it
            seen = lambda labels: 120960 * (0.01 if dict(labels)["src_asn"] == "64500" else 1)
            return {labels: {t: bps * seen(labels) for t, bps in v.items()} for labels, v in found.items()}
        if "port_info" in query or "Octets" in query:
            return self.ports(query, range(start, end + 1, step))
        ts = [t for t in range(start, end + 1, step) if t > self.since]
        if "participant_bps" not in query:
            return {(): {t: 10e9 for t in ts}}
        if "[5m:]" in query:
            return {(): {t: 9e9 + t for t in ts}}
        # 64511 became 64496 on September 1
        cut = datetime(2026, 9, 1, tzinfo=build.TZ).timestamp()
        return {(("asn", "64511"),): {t: 8e9 for t in ts if t <= cut},
                (("asn", "64496"),): {t: 8e9 for t in ts if t > cut},
                (("asn", "64497"),): {t: 2e9 for t in ts},
                (("asn", "64499"),): {t: 1e6 for t in ts if t <= self.newcomer_left}}

    def ports(self, query, ts):
        return {}

    def sources(self, dst, weeks):
        cut = datetime(2026, 9, 1, tzinfo=build.TZ).timestamp()
        rows = {64497: [("64511", 5e6, lambda t: t <= cut), ("64496", 5e6, lambda t: t > cut)],
                64496: [("63055", 9e6, lambda t: True), ("64498", 10, lambda t: True), ("64500", 5e4, lambda t: True), ("64499", 2e6, lambda t: t > cut)]}
        return {(("src_asn", a),): {t: bps for t in weeks if when(t)} for a, bps, when in rows.get(dst, [])}


class BuildTests(SimpleTestCase):
    IXF = {"ixp_list": [{"switch": [{"colo": "A"}, {"colo": "A"}, {"colo": "B"}]}],
           "member_list": [{"asnum": a, "name": n, "connection_list": [{"if_list": [{"if_speed": 10000}]}]}
                           for a, n in ((64496, "Example"), (64497, "Friendly"), (64499, "Newcomer"), (12276, "SFMIX"))]}
    TENANTS = [{"created": "2026-08-26T00:00:00Z", "custom_fields": {"as_number": 64499}},
               {"created": "2026-08-26T00:00:00Z", "custom_fields": {"as_number": 64496}},
               {"created": "2024-01-01T00:00:00Z", "custom_fields": {"as_number": 64497}}]

    def build(self, now):
        return build.build(2026, FakeThanos(), self.IXF, self.TENANTS, {64511: 64496}, now=now.timestamp())

    def test_a_finished_year(self):
        d = self.build(datetime(2027, 1, 20, tzinfo=build.TZ))
        self.assertTrue(d["complete"])
        x, n = d["exchange"], d["networks"]["64496"]
        self.assertEqual((x["since"], x["until"], x["sites"], x["capacity_bps"]), ("2026-07-14", "2026-12-31", 2, 30 * 10**9))
        # July 14 to December 31 is 171 days, plus the hour the clocks went back
        self.assertEqual(x["bytes"], round(10e9 / 8 * 3600 * (171 * 24 + 1)))
        self.assertEqual(len(x["days"]), 171)
        # The renumbered network has one unbroken history, and did not join this year.
        self.assertEqual(n["sent_bytes"], round(8e9 / 8 * 3600 * (171 * 24 + 1)))
        self.assertEqual([j["asn"] for j in x["joined"]], [64499])
        self.assertEqual(x["networks"], 3)
        # SFMIX's own networks, pairs below the floor and a brief burst do not count; a pair first seen in September is new.
        self.assertEqual(n["peers"]["count"], 2)
        self.assertEqual([p["name"] for p in n["peers"]["new"]], ["Newcomer"])
        self.assertEqual(n["peers"]["top"][0]["name"], "Friendly")

    def test_a_newcomer_that_already_left_is_not_announced(self):
        thanos = FakeThanos()
        for left, announced in ((datetime(2026, 12, 25, tzinfo=build.TZ), [64499]), (datetime(2026, 11, 1, tzinfo=build.TZ), []),
                                (datetime(2026, 1, 1, tzinfo=build.TZ), [])):
            thanos.newcomer_left = left.timestamp()
            d = build.build(2026, thanos, self.IXF, self.TENANTS, now=datetime(2027, 1, 20, tzinfo=build.TZ).timestamp())
            self.assertEqual([j["asn"] for j in d["exchange"]["joined"] if j["asn"] == 64499], announced)

    def test_a_year_in_progress(self):
        d = self.build(datetime(2026, 12, 27, 12, tzinfo=build.TZ))
        self.assertFalse(d["complete"])
        self.assertEqual(d["exchange"]["until"], "2026-12-27")

    def test_peers_count_from_the_first_whole_week(self):
        thanos, sources = FakeThanos(), FakeThanos().sources
        march = datetime(2026, 3, 1, tzinfo=build.TZ).timestamp()
        thanos.sources = lambda dst, weeks: sources(dst, [t for t in weeks if t > march])
        d = build.build(2026, thanos, self.IXF, self.TENANTS, now=datetime(2027, 1, 20, tzinfo=build.TZ).timestamp())
        self.assertEqual(d["exchange"]["pairs_since"], "2026-03-02")

    def test_a_port_recorded_late_still_counts(self):
        """AS64497 moved to Et2 on October 1. NetBox heard on October 3."""
        moved, heard = (datetime(2026, 10, d, tzinfo=build.TZ).timestamp() for d in (1, 3))

        class Moved(FakeThanos):
            def ports(self, query, ts):
                ts = [t for t in ts if t > self.since]
                on = lambda name, **more: tuple(sorted({"host": "switch", "ifname": name, **more}.items()))
                if "port_info" in query:
                    return {on("Po1.998"): {t: 1 for t in ts}, on("Et2"): {t: 1 for t in ts if t > heard}}
                if "ifAlias" in query:
                    return {on("Po1", ifAlias="Peer: Example (AS64496)"): {t: 1 for t in ts},
                            on("Et2", ifAlias="Peer: Friendly (AS64497)"): {t: 1 for t in ts if t > moved},
                            on("Et3", ifAlias="Peer: SFMIX (AS12276)"): {t: 1 for t in ts}}
                assert 'ifname="Et2"' in query, query
                return {on("Et2"): {t: 3e9 for t in ts if t > moved}}

        now = datetime(2027, 1, 20, tzinfo=build.TZ).timestamp()
        plain, healed = (build.build(2026, t, self.IXF, self.TENANTS, now=now) for t in (FakeThanos(), Moved()))
        extra = round(3e9 / 8 * 3600 * 48)
        for part in (lambda d: d["networks"]["64497"]["sent_bytes"], lambda d: d["networks"]["64497"]["received_bytes"],
                     lambda d: d["exchange"]["bytes"]):
            self.assertEqual(part(healed) - part(plain), extra)
        self.assertEqual(plain["networks"]["64496"], healed["networks"]["64496"])

    def test_saved_counters_fill_only_what_is_missing(self):
        since = int(FakeThanos.since)
        saved = {64497: {"sent": {"avg": {since: 1e9, since + 3600: 5e9}}}}
        now = datetime(2027, 1, 20, tzinfo=build.TZ).timestamp()
        plain, filled = (build.build(2026, FakeThanos(), self.IXF, self.TENANTS, now=now, counters=c, nicknames=n)
                         for c, n in ((None, None), (saved, {64497: "Pal"})))
        sent = lambda d: d["networks"]["64497"]["sent_bytes"]
        self.assertEqual(sent(filled) - sent(plain), round(1e9 / 8 * 3600))
        self.assertEqual(filled["networks"]["64497"]["name"], "Pal")

    def test_the_file_is_never_written_into_a_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, ".git").mkdir()
            with self.assertRaises(CommandError):
                call_command("build_wrapped", "2026", output=Path(tmp, "2026.json"))
