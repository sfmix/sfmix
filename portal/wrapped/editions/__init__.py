"""One module per year: y2026.py, y2027.py and so on (design doc 024, "A new look every year").

An edition owns its slides, words, templates (templates/wrapped/<year>/) and art
(static/wrapped/<year>/). It provides:

    TITLE                    the page title
    COLOR                    a dark colour behind its mark on the list of years
    exchange(x)              slides about the exchange, from data["exchange"]
    network(n, x)            slides about one network
    share(x)                 the public link preview: "title", "text", and "facts" for the picture, [[number, words], ...]
    draw_share(facts)        that picture, as 1200x630 PNG bytes

A slide is a dict: "template" (a file in the edition's folder), "color" (a class in its
theme.css), "label" (read out by screen readers) and whatever the template needs. "art" is
passed to the edition's art.js. "beside" puts the canvas next to the words on landscape phones.
"""
from importlib import import_module
from pathlib import Path


def years():
    """Every year with an edition, newest first."""
    return sorted((int(p.stem[1:]) for p in Path(__file__).parent.glob("y*.py")), reverse=True)


def edition(year):
    try:
        return import_module("wrapped.editions.y%d" % year)
    except ModuleNotFoundError:
        return None
