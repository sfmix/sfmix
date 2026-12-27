"""2026: the Year of the Fire Horse, drawn in lights.

The horse is Muybridge's, photographed at a gallop in Palo Alto in 1878. The Bay Bridge
turned 90, so the days of the year hang from it as cables.
"""
from .. import story

TITLE = "SFMIX Wrapped 2026"
DAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
# People in the nine Bay Area counties, and bytes in an hour of 4K video at 15 Mbps.
BAY_AREA, HOUR_OF_4K = 7_700_000, 6.75e9

RHYTHMS = {
    "climber": ("The Dark Horse", "You finished the year at a very different pace from where you started. "
                                  "Your last two weeks averaged at least twice your first two."),
    "weekend": ("The Weekend Wrangler", "Your traffic kicks up its heels on Saturday and Sunday."),
    "steady": ("The Steady Trotter", "Day or night, you hold your pace. Every network needs a horse like you."),
    "night": ("The Night Rider", "Your busiest hours come when most of the Bay is asleep."),
    "evening": ("The Sunset Galloper", "You hit full stride in the evening, when the Bay gets home and logs on."),
    "morning": ("The Early Starter", "You are out of the gate before lunch."),
    "afternoon": ("The Midday Mustang", "You run hardest in the middle of the day."),
}


def _slide(template, color, label, **ctx):
    return {"template": "wrapped/2026/%s.html" % template, "color": color, "label": label,
            "beside": template in ("open", "thanks", "card", "bridge", "week"), **ctx}


def _board(number, unit):
    return {"kind": "board", "text": "%s %s" % (number, unit)}


def _when(iso):
    date, time = story.moment(iso)
    return {"date": date, "time": time}


def _bridge(days):
    return {"kind": "bridge", "days": [[d["d"], d["avg"]] for d in days]}


def exchange(x):
    amount, peak = story.volume(x["bytes"]), story.rate(x["peak"]["bps"])
    busy, quiet = story.week_extremes(x["week"])
    best = max(x["days"], key=lambda d: d["avg"])
    usual = sum(d["avg"] for d in x["days"]) / len(x["days"])
    slides = [
        _slide("open", "night", "Opening", title="The year we ran at a gallop",
               text="2026 was the Year of the Fire Horse. Here is how it went at the exchange."),
        _slide("number", "fire", "Data moved", title="We moved a lot of data", board=_board(*amount), said=" ".join(amount),
               text="That crossed the exchange from %s to %s." % (story.day(x["since"]), story.day(x["until"])),
               more="It would keep everyone in the Bay Area watching 4K video for %d hours straight."
                    % round(x["bytes"] / BAY_AREA / HOUR_OF_4K)),
        _slide("number", "marigold", "The record", title="Our fastest moment", board=_board(*peak), said=" ".join(peak),
               text="We hit it on %(date)s, at %(time)s." % _when(x["peak"]["at"]),
               more="That is %.1f times our average pace." % (x["peak"]["bps"] / usual)),
        _slide("bridge", "night", "Every day", title="Our days, hung on the Bay Bridge",
               art=_bridge(x["days"]),
               text="The bridge turned 90 this year. Each cable is one day, and brighter means busier. "
                    "The brightest is %s." % story.day(best["d"])),
        _slide("week", "plum", "A week", title="Our week, by the hour", art={"kind": "week", "week": x["week"]},
               text="We run hardest on %s around %s, and catch our breath on %s around %s." % (
                   DAYS[busy[0]], story.hour(busy[1]), DAYS[quiet[0]], story.hour(quiet[1]))),
    ]
    if x["joined"]:
        slides.append(_slide("joined", "seafoam", "New networks", title="New out of the gate", joined=x["joined"],
                             text="%d network%s joined the exchange this year. Welcome!"
                                  % (len(x["joined"]), "" if len(x["joined"]) == 1 else "s")))
    capacity = " ".join(story.rate(x["capacity_bps"]))
    slides += [
        _slide("field", "fire", "The field", title="The whole field", facts=[
            (x["networks"], "networks on the exchange"), (x["sites"], "sites around the Bay"),
            (capacity, "of ports to run on"),
            ("{:,}".format(x["pairs"]), "pairs of networks that traded traffic")]),
        _slide("thanks", "night", "Thank you", title="Thank you for the ride",
               text="To every participant, volunteer and sponsor who kept us running. "
                    "Next year belongs to the Goat."),
    ]
    return slides


def network(n, x):
    total, peers = n["sent_bytes"] + n["received_bytes"], n["peers"]
    since = "since you joined" if n["joined"] and n["since"] > x["since"] else "since %s" % story.day(n["since"])
    slides = [_slide("open", "night", "Opening", title="%s, you had a good run" % n["name"],
                     text="2026 was the Year of the Fire Horse. Here is how yours went at SFMIX.")]
    card = {"kind": "card", "name": n["name"], "asn": n["asn"], "rows": []}

    # A nearly idle port gets a short, cheerful story and no sad numbers.
    if total >= 1e9:
        amount = story.volume(total)
        slides.append(_slide(
            "number", "fire", "Data moved", title="You kept us busy", board=_board(*amount), said=" ".join(amount),
            text="You sent %s and received %s %s." % (
                " ".join(story.volume(n["sent_bytes"])), " ".join(story.volume(n["received_bytes"])), since)))
        card["rows"].append([" ".join(amount), "moved " + since.replace("you", "we")])
        if n["peak"]:
            best, when = story.rate(n["peak"]["bps"]), _when(n["peak"]["at"])
            slides.append(_slide(
                "number", "marigold", "Your fastest moment", title="Your fastest moment",
                board=_board(*best), said=" ".join(best),
                text="You %s that much on %s, at %s." % (n["peak"]["direction"], when["date"], when["time"]),
                more="The whole exchange was running at %s at the time." % " ".join(story.rate(n["peak"]["exchange_bps"]))
                if n["peak"]["exchange_bps"] else ""))
            card["rows"].append([" ".join(best), "at our fastest"])
        kind = RHYTHMS.get(story.rhythm(n))
        if kind:
            slides.append(_slide("week", "plum", "Your rhythm", title="You are the " + kind[0].removeprefix("The "), text=kind[1],
                                 art={"kind": "week", "week": n["week"]}))
            card["type"] = kind[0]
        if len(n["days"]) >= 28:
            slides.append(_slide("bridge", "night", "Every day", art=_bridge(n["days"]),
                                 title="Your days, hung on the Bay Bridge",
                                 text="The bridge turned 90 this year. Each cable is one of your days, "
                                      "and brighter means busier."))
    if peers["count"]:
        largest = peers["top"][0]["share"] if peers["top"] else 1
        slides.append(_slide(
            "peers", "seafoam", "Your peers", count=peers["count"],
            title="You ran with %d network%s" % (peers["count"], "" if peers["count"] == 1 else "s"),
            top=[{**p, "percent": "%.0f" % (100 * p["share"]) if p["share"] >= .01 else "under 1",
                  "width": round(100 * p["share"] / largest)} for p in peers["top"]],
            text="These were your closest companions, by share of your traffic%s." % (
                " since %s" % story.day(x["pairs_since"]))))
        card["rows"].append([str(peers["count"]), "network we peered with" if peers["count"] == 1 else "networks we peered with"])
    if peers["new"]:
        slides.append(_slide("new_peers", "fire", "New peers", new=peers["new"][:8], more=max(0, len(peers["new"]) - 8),
                             title="Fresh faces", text="You started trading traffic with these networks this year."))
    if not card["rows"]:
        slides[0]["title"] = "%s, you are in the gate" % n["name"]
        slides[0]["text"] = "2026 was the Year of the Fire Horse. We are glad you are here, and ready when you are."
        card["rows"].append(["In the gate", "and ready to run in 2027"])
    slides.append(_slide("card", "night", "Your card", title="Take a lap", art=card,
                         text="Save your card and show it off. It names you, and none of your peers."))
    return slides
