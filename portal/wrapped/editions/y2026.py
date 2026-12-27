"""2026: the Year of the Fire Horse, drawn in lights.

The horse is Muybridge's, photographed at a gallop in Palo Alto in 1878. The Bay Bridge
turned 90, so the days of the year hang from it as cables. All the words are in y2026.toml.
"""
import io
import tomllib
from pathlib import Path

from django.conf import settings
from PIL import Image, ImageDraw, ImageFont

from .. import story

TITLE = "SFMIX Wrapped 2026"
COLOR = "#20186b"
WORDS = tomllib.loads(Path(__file__).with_suffix(".toml").read_text())
ART = Path(__file__).parent.parent / "static/wrapped/2026"
DAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")


def _slide(template, color, label, **ctx):
    return {"template": "wrapped/2026/%s.html" % template, "color": color, "label": label, "words": WORDS,
            "beside": template in ("open", "thanks", "card", "bridge", "week"), **ctx}


def _with_logos(networks):
    return [{**n, "logo": story.logo(n["asn"], "light")} for n in networks]


def _board(number, unit):
    return {"kind": "board", "text": "%s %s" % (number, unit)}


def _when(iso):
    date, time = story.moment(iso)
    return {"date": date, "time": time}


def _bridge(days):
    return {"kind": "bridge", "days": [[d["d"], d["avg"]] for d in days]}


def scales(size):
    """[(number, words)]: up to three ways to picture ``size`` bytes, smallest thing first."""
    fits = [(size / t["bytes"], t["say"]) for t in WORDS["scales"]["things"] if size / t["bytes"] >= 2]
    nearest = sorted(fits, key=lambda f: max(f[0] / 100, 100 / f[0]))[:3]
    return [(story.roughly(n), say) for n, say in fits if (n, say) in nearest]


def exchange(x):
    w = WORDS["exchange"]
    amount, peak = story.volume(x["bytes"]), story.rate(x["peak"]["bps"])
    busy, quiet = story.week_extremes(x["week"])
    best = max(x["days"], key=lambda d: d["avg"])
    usual = sum(d["avg"] for d in x["days"]) / len(x["days"])
    slides = [
        _slide("open", "night", "Opening", **w["open"]),
        _slide("number", "fire", "Data moved", title=w["moved"]["title"], board=_board(*amount), said=" ".join(amount),
               text=w["moved"]["text"].format(since=story.day(x["since"]), until=story.day(x["until"])),
               scales=scales(x["bytes"])),
        _slide("number", "marigold", "The record", title=w["record"]["title"], board=_board(*peak), said=" ".join(peak),
               text=w["record"]["text"].format(**_when(x["peak"]["at"])),
               more=w["record"]["more"].format(times="%.1f" % (x["peak"]["bps"] / usual))),
        _slide("bridge", "night", "Every day", title=w["days"]["title"], art=_bridge(x["days"]),
               text=w["days"]["text"].format(best=story.day(best["d"]))),
        _slide("week", "plum", "A week", title=w["week"]["title"], art={"kind": "week", "week": x["week"]},
               text=w["week"]["text"].format(busy_day=DAYS[busy[0]], busy_hour=story.hour(busy[1]),
                                             quiet_day=DAYS[quiet[0]], quiet_hour=story.hour(quiet[1]))),
    ]
    if x["joined"]:
        count = len(x["joined"])
        slides.append(_slide("joined", "seafoam", "New networks", title=w["joined"]["title"], joined=_with_logos(x["joined"]),
                             text=w["joined"]["one" if count == 1 else "many"].format(count=count)))
    f = w["field"]
    slides += [
        _slide("field", "fire", "The field", title=f["title"], facts=[
            (x["networks"], f["networks"]), (x["sites"], f["sites"]),
            (" ".join(story.rate(x["capacity_bps"])), f["capacity"]), ("{:,}".format(x["pairs"]), f["pairs"])]),
        _slide("thanks", "night", "Thank you", **w["thanks"]),
    ]
    return slides


def share(x):
    w = WORDS["exchange"]["share"]
    moved, fastest = " ".join(story.volume(x["bytes"])), " ".join(story.rate(x["peak"]["bps"]))
    since, until = story.day(x["since"]), story.day(x["until"])
    return {"title": w["title"], "text": w["text"].format(moved=moved, fastest=fastest, since=since, until=until),
            "facts": [[moved, w["moved"].format(since=since)], [fastest, w["fastest"]], [str(x["networks"]), w["networks"]]]}


def draw_share(facts):
    """share.png has the logo and the horse, drawn with art.js. Only the numbers are added here."""
    img = Image.open(ART / "share.png")
    draw = ImageDraw.Draw(img)
    big = ImageFont.truetype(ART / "Shrikhand-Regular.ttf", 82)
    small = ImageFont.truetype(settings.BASE_DIR / "static/fonts/InterVariable.ttf", 33)
    small.set_variation_by_axes([32, 600])  # optical size, weight
    widths = [max(draw.textlength(number, big), draw.textlength(words, small)) for number, words in facts]
    x, gap = 72, (img.width - 144 - sum(widths)) / (len(facts) - 1)
    for (number, words), width in zip(facts, widths):
        draw.text((x, 508), number, "#fff6df", big, anchor="ls")
        draw.text((x, 560), words, "#ffb81c", small, anchor="ls")
        x += width + gap
    out = io.BytesIO()
    img.save(out, "PNG")
    return out.getvalue()


def network(n, x):
    w, says = WORDS["network"], WORDS["network"]["card"]
    total, peers, name = n["sent_bytes"] + n["received_bytes"], n["peers"], n["name"]
    new_here, since = n["joined"] and n["since"] > x["since"], story.day(n["since"])
    slides = []
    card = {"kind": "card", "name": name, "asn": n["asn"], "logo": story.logo(n["asn"], "dark"), "rows": [], "footer": says["footer"]}

    # A nearly idle port gets a short, cheerful story and no sad numbers.
    if total >= 1e9:
        amount = story.volume(total)
        slides.append(_slide(
            "number", "fire", "Data moved", title=w["moved"]["title"], board=_board(*amount), said=" ".join(amount),
            text=w["moved"]["text"].format(
                sent=" ".join(story.volume(n["sent_bytes"])), received=" ".join(story.volume(n["received_bytes"])),
                period=w["moved"]["since_joining" if new_here else "since_date"].format(date=since)),
            scales=scales(total)))
        card["rows"].append([" ".join(amount), says["moved_since_joining" if new_here else "moved_since_date"].format(date=since)])
        if n["peak"]:
            best = story.rate(n["peak"]["bps"])
            slides.append(_slide(
                "number", "marigold", "Your fastest moment", title=w["record"]["title"],
                board=_board(*best), said=" ".join(best),
                text=w["record"]["text"].format(direction=n["peak"]["direction"], **_when(n["peak"]["at"])),
                more=w["record"]["more"].format(exchange=" ".join(story.rate(n["peak"]["exchange_bps"])))
                if n["peak"]["exchange_bps"] else ""))
            card["rows"].append([" ".join(best), says["fastest"]])
        kind = WORDS["rhythms"].get(story.rhythm(n))
        if kind:
            slides.append(_slide("week", "plum", "Your rhythm", title=WORDS["week"]["title"].format(kind=kind[0]), text=kind[1],
                                 art={"kind": "week", "week": n["week"]}))
            card["type"] = "The " + kind[0]
        if len(n["days"]) >= 28:
            slides.append(_slide("bridge", "night", "Every day", art=_bridge(n["days"]), **w["days"]))
    if peers["count"]:
        largest = peers["top"][0]["share"] if peers["top"] else 1
        one = peers["count"] == 1
        slides.append(_slide(
            "peers", "seafoam", "Your peers",
            title=w["peers"]["one" if one else "many"].format(count=peers["count"]),
            top=[{**p, "percent": "%.0f" % (100 * p["share"]) if p["share"] >= .01 else "under 1",
                  "width": round(100 * p["share"] / largest)} for p in _with_logos(peers["top"])],
            text=w["peers"]["text"].format(date=story.day(x["pairs_since"]))))
        card["rows"].append([str(peers["count"]), says["one_peer" if one else "peers"]])
    if peers["new"]:
        left = len(peers["new"]) - 8
        slides.append(_slide("new_peers", "fire", "New peers", new=_with_logos(peers["new"][:8]), title=w["new_peers"]["title"],
                             text=w["new_peers"]["text"], more=w["new_peers"]["more"].format(count=left) if left > 0 else ""))
    hello = w["open"] if card["rows"] else {**w["open"], **w["idle"]}
    if not card["rows"]:
        card["rows"].append(says["idle"])
    slides.insert(0, _slide("open", "night", "Opening", **{**hello, "title": hello["title"].format(name=name), "logo": card["logo"]}))
    slides.append(_slide("card", "night", "Your card", title=says["title"], text=says["text"], art=card))
    return slides
