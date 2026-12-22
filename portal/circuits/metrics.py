"""Prometheus metrics for the circuit checks (design doc 020).

Read from the snapshot at scrape time, so the web workers report what the
qcluster job last wrote. Exposed on the portal's /metrics/ endpoint, which only
trusted networks may scrape. Counts only: no circuit ids or routes in labels.
"""
import datetime
import logging

from prometheus_client.core import REGISTRY, GaugeMetricFamily

from . import checks
from .snapshot import load_snapshot

log = logging.getLogger("circuits")


class CircuitsCollector:
    def collect(self):
        snap = load_snapshot()
        if snap is None:
            return
        failing = GaugeMetricFamily(
            "sfmix_circuit_checks_failing", "Circuits failing each check", labels=["check"])
        counts = {c.name: 0 for c in checks.CHECKS}
        for c in snap["circuits"]:
            for r in c.get("checks", []):
                if r["status"] == checks.FAIL:
                    counts[r["check"]] = counts.get(r["check"], 0) + 1
        for name, n in sorted(counts.items()):
            failing.add_metric([name], n)
        yield failing

        fabric = GaugeMetricFamily(
            "sfmix_circuit_fabric_findings", "LLDP links NetBox cannot trace", labels=["kind"])
        kinds = {"backbone": 0, "intra": 0}
        for f in snap.get("fabric", []):
            kinds[f["kind"]] = kinds.get(f["kind"], 0) + 1
        for kind, n in sorted(kinds.items()):
            fabric.add_metric([kind], n)
        yield fabric

        yield from self.shared_risk()

        try:
            ts = datetime.datetime.fromisoformat(snap["generated_at"]).timestamp()
        except (KeyError, ValueError):
            return
        yield GaugeMetricFamily(
            "sfmix_circuit_snapshot_timestamp_seconds", "When the circuits snapshot was built", value=ts)

    def shared_risk(self):
        """Shared-risk records by state: counts only, never names or members."""
        from .models import SharedRisk
        try:
            recs = list(SharedRisk.objects.all())
        except Exception:
            log.exception("shared-risk metrics unavailable")
            return
        fam = GaugeMetricFamily("sfmix_circuit_shared_risk", "Shared-risk records by state", labels=["state"])
        counts = {s: 0 for s in ("waiting", "reopened", "grouped", "cleared", "asked")}
        for r in recs:
            counts[r.state] += 1
        for state, n in sorted(counts.items()):
            fam.add_metric([state], n)
        yield fam


_registered = False


def register():
    global _registered
    if not _registered:
        REGISTRY.register(CircuitsCollector())
        _registered = True
