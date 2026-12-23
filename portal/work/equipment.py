"""What to bring: every need of a set of items, added up by part (design doc 022,
"Parts"). Parts are summed. A tool is shared, so the largest single need is enough."""
from . import stock
from .models import PartNeed


def build(needs, have):
    """[{key, name, tool, total, to_get, packed, needs, where}] from PartNeeds with their
    items loaded. ``to_get`` is what nobody has or has ordered yet; ``where`` lists
    the spares in ``have`` (stock.load)."""
    rows = {}
    for n in needs:
        rows.setdefault(n.part_key or n.part_name, {
            "key": n.part_key, "name": n.part_name, "tool": n.is_tool, "needs": []})["needs"].append(n)
    for r in rows.values():
        waiting = [n.quantity for n in r["needs"] if n.state == PartNeed.NEEDED]
        rest = [n.quantity for n in r["needs"] if n.state != PartNeed.NEEDED]
        if r["tool"]:
            r["total"] = max(waiting + rest)
            r["to_get"] = max(0, r["total"] - max(rest, default=0))
        else:
            r["total"] = sum(waiting + rest)
            r["to_get"] = sum(waiting)
        r["packed"] = all(n.state == PartNeed.PACKED for n in r["needs"])
        r["where"] = stock.where(r["key"], have)
    return sorted(rows.values(), key=lambda r: (r["tool"], r["name"].lower()))
