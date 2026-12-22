from django import template

register = template.Library()


@register.filter
def bps(v):
    """1.04e11 -> '104 Gbps'; '—' when unknown."""
    try:
        v = float(v)
    except (TypeError, ValueError):  # None, or "" for a missing key
        return "—"
    for unit, div in (("Tbps", 1e12), ("Gbps", 1e9), ("Mbps", 1e6), ("kbps", 1e3)):
        if v >= div:
            return "%.3g %s" % (v / div, unit)
    return "%d bps" % v


@register.filter
def speed(v):
    """4e11 -> '400G'; '?' when unknown."""
    try:
        v = float(v)
    except (TypeError, ValueError):
        return "?"
    return "%gG" % (v / 1e9) if v else "?"
