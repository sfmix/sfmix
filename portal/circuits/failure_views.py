"""The failure model page (design doc 021, "Failure model").

Loads per link under each failure: names and numbers, no routes. Doc 021
keeps these off participant pages, the looking glass and public dashboards,
so the page is for circuit viewers, like the Circuits page.
"""
import datetime
import re
from urllib.parse import urlencode

from django.conf import settings
from django.shortcuts import redirect, render
from django.urls import reverse
from django.views.decorators.http import require_POST

from . import failure, policy
from .models import SharedRisk
from .snapshot import load_snapshot
from .tasks import FAILURE_FUNC

KIND_NAMES = {"none": "No failure", "link": "Link", "circuit": "Circuit", "srlg": "Shared risk",
              "switch": "Switch"}
TRUST_ERROR = 0.05  # doc 021, step 4: predicted within 5% of actual


def _gbps(bps):
    return None if bps is None else round(bps / 1e9, 1)


def _pct(ratio):
    return None if ratio is None else round(100 * ratio, 1)


def _anchor(link_key):
    """The id of a link's row in the page's links table."""
    return "link-" + re.sub(r"[^A-Za-z0-9]+", "-", link_key)


def _circuit(cid, ids):
    """A circuit named by its carrier id; ``ids`` is {cid: NetBox id}."""
    return {"cid": cid, "href": "%s?circuit=%d" % (reverse("circuits:circuits"), ids[cid]) if cid in ids else ""}


def _ends(link, netbox):
    """Both ports of a link, each with its NetBox page (found by name: the
    snapshot has no device or interface ids)."""
    return [{"name": "%s %s" % (p["device"], p["ifname"]),
             "href": "%s/dcim/interfaces/?%s" % (netbox, urlencode({"device": p["device"], "name": p["ifname"]}))}
            for p in (link["a"], link["z"])]


@policy.require_circuit_viewer
def failures(request):
    res = failure.load()
    ctx = {"res": res, "can_edit": policy.can_edit_circuits(request)}
    if res:
        limit = res["limit"]
        snap = load_snapshot() or {}
        netbox = (snap.get("netbox_url") or settings.IXP_NETBOX_URL).rstrip("/")
        ids = {c["cid"]: c["id"] for c in snap.get("circuits", [])}
        cids = {i: cid for cid, i in ids.items()}
        # Keyed by the name shared_risk.counted() gives the model.
        risks = {r.name or "proposal-%d" % r.id: r for r in SharedRisk.objects.defer("geometry", "evidence")}
        cases = []
        for c in res["cases"]:
            w = c["worst"] or {}
            kind, name = c["kind"], c["name"].partition(":")[2]
            href, risk = "", None
            if kind == "link":
                href = "#" + _anchor(name)
            elif kind == "circuit":
                href = _circuit(name, ids)["href"]
            elif kind == "switch":
                href = "%s/dcim/devices/?%s" % (netbox, urlencode({"name": name}))
            elif kind == "srlg" and name in risks:  # else decided or dropped since the run
                rec = risks[name]
                risk = {"name": name, "kind": rec.get_kind_display(),
                        "members": [_circuit(cids.get(i, "#%d" % i), ids) for i in rec.members]}
                if policy.can_view_routes(request):
                    href = reverse("circuits:shared_risk_detail", args=[rec.id])
            cases.append({"href": href, "risk": risk, "worst_href": "#" + _anchor(w["link"]) if w else "",
                          "name": c["name"], "kind": KIND_NAMES.get(c["kind"], c["kind"]), "label": c["label"],
                          "failed": len(c["links"]), "worst_link": w.get("link"),
                          "worst_dir": w.get("direction"), "worst_pct": _pct(w.get("ratio")),
                          "worst_gbps": _gbps(w.get("bps")), "cut_gbps": _gbps(c["cut_bps"]),
                          "over": c["over"], "kind_key": c["kind"],
                          "warn": bool(w) and w["ratio"] > limit * 0.75})
        cases.sort(key=lambda c: (c["kind_key"] != "none", -(c["worst_pct"] or 0), c["name"]))
        links = []
        for l in res["links"]:
            row = {"id": _anchor(l["key"]), "ends": _ends(l, netbox),
                   "circuits": [_circuit(cid, ids) for cid in l["cids"]],
                   "speed_gbps": _gbps(l["speed_bps"]), "cost": " / ".join(str(c) for c in dict.fromkeys(l["cost"].values())), "dirs": []}
            for d in failure.DIRECTIONS:
                p, a = l["predicted"].get(d), l["actual"].get(d)
                row["dirs"].append({"dir": d, "pred": _gbps(p), "act": _gbps(a),
                                    "diff": _gbps(p - a) if p is not None and a is not None else None})
            links.append(row)
        err = res["model_error"]["ratio"]
        try:
            ran = datetime.datetime.fromisoformat(res["generated_at"])
        except (KeyError, ValueError):
            ran = None
        ctx.update({
            "ran": ran, "seconds": res.get("seconds"), "ref_tbps": res["ref_bps"] / 1e12,
            "cases": cases, "links": links,
            "left_out": [{"ends": _ends(l, netbox), "circuits": [_circuit(cid, ids) for cid in l["cids"]],
                          "reason": l["reason"]} for l in res["left_out"]],
            "switch_cases": [c for c in cases if c["kind_key"] == "switch"],
            "limit_pct": round(100 * limit), "error_pct": _pct(err),
            "untrusted": err is None or err > TRUST_ERROR,
            "demand_gbps": _gbps(res["demand"]["total_bps"]),
            "unplaced_gbps": _gbps(res["demand"]["unplaced_bps"]),
            "loss": [(s, _pct(v)) for s, v in res["demand"]["loss"].items() if v > 0],
            "over": [c for c in cases if c["over"] and c["kind_key"] != "switch"],
        })
    return render(request, "circuits/failures.html", ctx)


@require_POST
@policy.require_circuit_editor
def failures_run(request):
    from django_q.tasks import async_task
    async_task(FAILURE_FUNC, group="circuits")
    return redirect(reverse("circuits:failures") + "?running=1")
