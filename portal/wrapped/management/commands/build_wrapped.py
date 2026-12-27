"""Builds one year of SFMIX Wrapped into a JSON file, from an operator's machine.

    ssh -N -L 19904:127.0.0.1:10904 metrics.sfo02.sfmix.org &
    NETBOX_API_ENDPOINT=... NETBOX_API_TOKEN=... python manage.py build_wrapped 2026 -o /path/2026.json

The file holds every network's private numbers. Never commit it.
"""
import json
import os
from pathlib import Path

import httpx
from django.core.management.base import BaseCommand, CommandError

from dashboard.services import _netbox_get_all
from wrapped.build import Thanos, build


def renumbering(text):
    old, new = text.split("=")
    return int(old), int(new)


def whole(path):
    """A JSON file with its number-like keys (ASNs, times) as numbers."""
    return path and json.loads(path.read_text(), object_hook=lambda d: {
        int(k) if k.isdigit() else k: v for k, v in d.items()})


class Command(BaseCommand):
    help = "Work out a year's numbers for SFMIX Wrapped"

    def add_arguments(self, p):
        p.add_argument("year", type=int)
        p.add_argument("-o", "--output", required=True, type=Path)
        p.add_argument("--thanos", default="http://127.0.0.1:19904")
        p.add_argument("--ixf", default="https://lg.sfmix.org/participants.json")
        p.add_argument("--renumbered", action="append", type=renumbering, default=[], metavar="OLD=NEW")
        p.add_argument("--not-joined", action="append", type=int, default=[], metavar="ASN",
                       help="NetBox created it this year, but the network is not new")

        p.add_argument("--names", type=Path, help="JSON file of friendlier names: {asn: name}")
        p.add_argument("--counters", type=Path,
                       help="JSON file of hours Prometheus missed: {asn: {sent|received: {avg|max: {time: bps}}}}")

    def handle(self, year, output, thanos, ixf, renumbered, not_joined, names, counters, **_):
        if any((p / ".git").exists() for p in output.resolve().parents):
            raise CommandError("%s is inside a git checkout, and this file is private" % output)
        export = httpx.get(ixf, timeout=30).raise_for_status().json()
        tenants = _netbox_get_all("tenancy/tenants", {"tag": "ixp_participant", "limit": 200})
        data = build(year, Thanos(thanos), export, tenants, dict(renumbered), set(not_joined), log=self.stderr.write,
                     nicknames=whole(names), counters=whole(counters))
        output.parent.mkdir(parents=True, exist_ok=True)
        with open(os.open(output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(data, f, separators=(",", ":"))
        self.stdout.write("wrote %s (%d networks)" % (output, len(data["networks"])))
