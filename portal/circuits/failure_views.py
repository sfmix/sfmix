"""The failure model page (design doc 021, "Failure model").

Loads per link under each failure: names and numbers, no routes. Doc 021
keeps these off participant pages, the looking glass and public dashboards,
so the page is for circuit viewers, like the Circuits page.
"""
import datetime

from django.shortcuts import redirect, render
from django.urls import reverse
from django.views.decorators.http import require_POST

from . import failure, policy
from .tasks import FAILURE_FUNC

KIND_NAMES = {"none": "No failure", "link": "Link", "circuit": "Circuit", "srlg": "Shared risk",
              "switch": "Switch"}
TRUST_ERROR = 0.05  # doc 021, step 4: predicted within 5% of actual


def _gbps(bps):
    return None if bps is None else round(bps / 1e9, 1)


def _pct(ratio):
    return None if ratio is None else round(100 * ratio, 1)


@policy.require_circuit_viewer
def failures(request):
    res = failure.load()
    ctx = {"res": res, "can_edit": policy.can_edit_circuits(request)}
    if res:
        limit = res["limit"]
        cases = []
        for c in res["cases"]:
            w = c["worst"] or {}
            cases.append({"name": c["name"], "kind": KIND_NAMES.get(c["kind"], c["kind"]), "label": c["label"],
                          "failed": len(c["links"]), "worst_link": w.get("link"),
                          "worst_dir": w.get("direction"), "worst_pct": _pct(w.get("ratio")),
                          "worst_gbps": _gbps(w.get("bps")), "cut_gbps": _gbps(c["cut_bps"]),
                          "over": c["over"], "kind_key": c["kind"],
                          "warn": bool(w) and w["ratio"] > limit * 0.75})
        cases.sort(key=lambda c: (c["kind_key"] != "none", -(c["worst_pct"] or 0), c["name"]))
        links = []
        for l in res["links"]:
            row = {"key": l["key"], "cids": l["cids"], "speed_gbps": _gbps(l["speed_bps"]), "cost": l["cost"],
                   "dirs": []}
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
