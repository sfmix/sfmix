"""The visit log's first draft: the facts the portal has (design doc 022, "The visit
log"). The organizer adds what happened, and publishes it."""
from django.utils import timezone

from .models import PartNeed, WorkItem


def draft(tour, stops, items):
    """``stops`` with their items (tours._stops), before undone items leave the tour."""
    when = timezone.localtime(tour.starts_at)
    out = ["When: %s, about %g hours" % (when.strftime("%A %Y-%m-%d, %H:%M"), tour.hours),
           "Who: " + (", ".join("%s%s" % (p.operator, " (remote)" if p.role == p.REMOTE else "")
                                for p in tour.people.select_related("operator")) or "nobody recorded"),
           "", "What happened:", "", ""]

    def block(title, rows):
        out.append(title)
        if not rows:
            out.append("- No work was planned.")
        for i in rows:
            state = "Done" if i.status == WorkItem.DONE else "Dropped" if i.status == WorkItem.DROPPED else "Left"
            why = ": " + i.blocked_reason if i.blocked_reason else ""
            out.append("- %s: #%d %s%s" % (state, i.pk, i.title, why))
        out.append("")
    seen = set()
    for s in stops:
        if s.site:
            # An item at two stops is listed at the first.
            block("%s%s" % (s, " (%s)" % s.info["name"] if s.info.get("name") else ""),
                  [i for i in s.items if i.pk not in seen])
            seen |= {i.pk for i in s.items}
    rest = [i for i in items if i.pk not in seen]
    if rest:
        block("Elsewhere", rest)
    used = PartNeed.objects.filter(item__in=[i.pk for i in items if i.status == WorkItem.DONE], is_tool=False)
    if used:
        out.append("Parts used")
        out += ["- %d × %s, for #%d" % (n.quantity, n.part_name, n.item_id) for n in used]
    return "\n".join(out).strip() + "\n"
