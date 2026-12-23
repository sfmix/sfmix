"""What to bring: every need of a set of items, added up by part (design doc 022,
"Parts"). Consumed parts are summed. A tool is shared, so the largest single need
is enough."""
from .models import Part, PartNeed


def build(needs):
    """[{part, total, to_get, needs}] from PartNeeds, with part, item and place
    loaded. ``to_get`` is what nobody has or has ordered yet."""
    rows = {}
    for n in needs:
        rows.setdefault(n.part_id, {"part": n.part, "needs": []})["needs"].append(n)
    for r in rows.values():
        waiting = [n.quantity for n in r["needs"] if n.state == PartNeed.NEEDED]
        rest = [n.quantity for n in r["needs"] if n.state != PartNeed.NEEDED]
        if r["part"].kind == Part.TOOL:
            r["total"] = max(waiting + rest)
            r["to_get"] = max(0, r["total"] - max(rest, default=0))
        else:
            r["total"] = sum(waiting + rest)
            r["to_get"] = sum(waiting)
        r["packed"] = all(n.state == PartNeed.PACKED for n in r["needs"])
    return sorted(rows.values(), key=lambda r: (r["part"].kind == Part.TOOL, r["part"].name.lower()))
