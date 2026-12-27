"""One module per year: y2026.py, y2027.py and so on (design doc 024, "A new look every year").

An edition owns its slides, words, templates (templates/wrapped/<year>/) and art
(static/wrapped/<year>/). It provides:

    TITLE                    the page title
    exchange(x)              slides about the exchange, from data["exchange"]
    network(n, x)            slides about one network

A slide is a dict: "template" (a file in the edition's folder), "color" (a class in its
theme.css), "label" (read out by screen readers) and whatever the template needs. "art" is
passed to the edition's art.js. "beside" puts the canvas next to the words on landscape phones.
"""
from importlib import import_module


def edition(year):
    try:
        return import_module("wrapped.editions.y%d" % year)
    except ModuleNotFoundError:
        return None
