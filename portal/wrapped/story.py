"""What every edition shares: reading the file, saying numbers, and naming a network's rhythm.

The words, pictures and order of slides belong to the edition (editions/).
"""
import json
from datetime import date, datetime
from pathlib import Path

from django.conf import settings
from django.templatetags.static import static

DEVMOCK = Path(__file__).parent / "devmock"
LOGOS = json.loads((Path(__file__).parent / "logos.json").read_text())


def load(year):
    """The frozen file for ``year``, or None."""
    path = Path(settings.WRAPPED_DIR) / ("%d.json" % year)
    if settings.LG_USE_FIXTURES:
        path = DEVMOCK / path.name
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return None


def logo(asn, on):
    """The network's logo for a "light" or "dark" background, or None.

    ``paper`` is there when the logo cannot be read on that background without a tile of that colour behind it.
    """
    if str(asn) not in LOGOS:
        return None
    found = LOGOS[str(asn)][on]
    paper = found.get("paper", "")
    return {"src": static("wrapped/logos/" + found["file"]), "paper": paper, "dark_paper": paper != "" and int(paper[1:3], 16) < 128}


def scaled(n, units, step=1000):
    """(number to three figures, unit): 851600000000000000 -> ("852", "PB")."""
    i = 0
    while float("%.3g" % n) >= step and i < len(units) - 1:
        n, i = n / step, i + 1
    return ("%.0f" if n >= 100 else "%.1f" if n >= 10 else "%.2f") % n, units[i]


def roughly(n):
    """Two figures are plenty for a comparison: 356.4 -> "360", 12345 -> "12,000"."""
    return "{:,.0f}".format(float("%.2g" % n))


def volume(n):
    return scaled(n, ("bytes", "KB", "MB", "GB", "TB", "PB", "EB"))


def rate(n):
    return scaled(n, ("bps", "Kbps", "Mbps", "Gbps", "Tbps"))


def day(iso):
    d = date.fromisoformat(iso[:10])
    return "%s %d" % (d.strftime("%B"), d.day)


def moment(iso):
    """("Tuesday, October 20", "7:05 pm")"""
    t = datetime.fromisoformat(iso)
    return "%s, %s" % (t.strftime("%A"), day(iso)), t.strftime("%I:%M %p").lstrip("0").lower()


def hour(h):
    return "%d %s" % (h % 12 or 12, "am" if h < 12 else "pm")


def week_extremes(week):
    """((day, hour) of the busiest cell, (day, hour) of the quietest)."""
    cells = [(v, d, h) for d, row in enumerate(week) for h, v in enumerate(row) if v]
    return (max(cells)[1:], min(cells)[1:]) if cells else (None, None)


def rhythm(network):
    """The network's own pattern as one key, or None when there is too little to go on.

    It never compares networks with each other, and every answer is a good one.
    """
    days, week = network["days"], network["week"]
    flat = [v for row in week for v in row]
    if len(days) < 28 or not sum(flat):
        return None
    mean = sum(flat) / len(flat)
    weekdays, weekend = [v for r in week[:5] for v in r], [v for r in week[5:] for v in r]
    weekend_ratio = (sum(weekend) / len(weekend)) / (sum(weekdays) / len(weekdays) or 1)
    by_hour = [sum(row[h] for row in week) / 7 / mean for h in range(24)]
    start, finish = (sum(d["avg"] for d in part) / 14 for part in (days[:14], days[-14:]))
    if start and finish / start >= 2:
        return "climber"
    if weekend_ratio >= 1.15:
        return "weekend"
    if max(by_hour) <= 1.2:
        return "steady"
    top = max(range(24), key=by_hour.__getitem__)
    if top >= 22 or top < 5:
        return "night"
    if top >= 17:
        return "evening"
    return "morning" if top < 12 else "afternoon"
