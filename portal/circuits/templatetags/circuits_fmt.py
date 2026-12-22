from django import template

register = template.Library()


@register.filter
def bps(v):
    """1.04e11 -> '104 Gbps'."""
    if v is None:
        return "—"
    v = float(v)
    for unit, div in (("Tbps", 1e12), ("Gbps", 1e9), ("Mbps", 1e6), ("kbps", 1e3)):
        if v >= div:
            return "%.3g %s" % (v / div, unit)
    return "%d bps" % v


@register.filter
def speed(v):
    """4e11 -> '400G'."""
    if not v:
        return "?"
    return "%gG" % (float(v) / 1e9)
