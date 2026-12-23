"""The voter list: who are the members, and which networks are one organization.

NetBox says which connected participants are voting members (`voting_member` on the
tenant); PeeringDB says which organization each network belongs to.
"""
import json
import logging
from pathlib import Path

import httpx
from django.conf import settings
from django.core.cache import cache
from django.db import transaction
from django.utils import timezone

from dashboard import services

from .models import Voter, VoterNetwork

log = logging.getLogger(__name__)
PDB = "https://www.peeringdb.com/api"
FIXTURE = Path(__file__).parent / "devmock" / "roll.json"


class RollError(Exception):
    """The list could not be built; the message is for the administrator."""


def participants():
    """Connected participants, fresh from NetBox: [{asn, name, type, voting}]."""
    if settings.LG_USE_FIXTURES:
        return json.loads(FIXTURE.read_text())["participants"]
    if not services.refresh_cache():
        raise RollError("NetBox did not answer, so the list was not changed. Try again in a few minutes.")
    data = services._get_data()
    connected = {((p.get("custom_fields") or {}).get("participant") or {}).get("id") for p in data["peering_ports"]}
    # A participant on a shared port has only an address that points at it.
    connected |= {(ip.get("tenant") or {}).get("id") for ip in data["ip_addresses"]
                  if (ip.get("custom_fields") or {}).get("participant_lag")}
    out = []
    for t in data["tenants"]:
        cf = t.get("custom_fields") or {}
        kind = cf.get("participant_type")
        if t["id"] in connected and cf.get("as_number"):
            out.append({"asn": cf["as_number"], "name": t.get("description") or t["name"],
                        "type": kind.get("value") if isinstance(kind, dict) else kind,
                        "voting": cf.get("voting_member")})
    if not out:
        raise RollError("NetBox lists no connected participants, so the list was not changed.")
    return out


def organizations(asns, timeout=30):
    """{asn: (PeeringDB org id, org name)}"""
    if settings.LG_USE_FIXTURES:
        orgs = json.loads(FIXTURE.read_text())["organizations"]
        return {int(a): tuple(o) for a, o in orgs.items() if int(a) in asns}
    try:
        with httpx.Client(timeout=timeout, headers={"User-Agent": "ixp-portal"}) as c:
            def get(kind, **params):
                r = c.get(f"{PDB}/{kind}", params=params)
                r.raise_for_status()
                return r.json()["data"]
            nets = {n["asn"]: n["org_id"] for n in
                    get("net", fields="asn,org_id", asn__in=",".join(map(str, sorted(asns))))}
            names = {o["id"]: o["name"] for o in
                     get("org", fields="id,name", id__in=",".join(map(str, sorted(set(nets.values())))))} if nets else {}
    except (httpx.HTTPError, ValueError, KeyError) as e:
        log.warning("PeeringDB lookup for a voter list failed: %s", type(e).__name__)
        raise RollError("PeeringDB did not answer, so the list was not changed. Try again in a few minutes.") from e
    return {a: (o, names[o]) for a, o in nets.items() if o in names}


def names_for(asns):
    """The organizations behind someone's networks, to suggest as an affiliation."""
    if not asns:
        return []
    key = "voting_orgs_" + "_".join(map(str, sorted(asns)))
    names = cache.get(key)
    if names is None:
        try:
            names = sorted({name for _id, name in organizations(asns, timeout=5).values()})
        except RollError:  # NetBox knows the participants among them
            return sorted({t.get("description") or t["name"] for t in services.get_participants_for_asns(asns)})
        cache.set(key, names, 3600)
    return names


def build(vote):
    """Replace the vote's list with a fresh one. Returns how many voters it has."""
    people = {p["asn"]: p for p in participants()}
    # A rehearsal adds SFMIX's own networks, so administrators have a ballot to try.
    voting = {a: p for a, p in people.items()
              if p["voting"] is True or (vote.rehearsal and p["type"] == "Infrastructure")}
    left = [p for a, p in people.items() if a not in voting]
    orgs = organizations(set(people))
    grouped = {}
    for asn, p in sorted(voting.items()):
        org = orgs.get(asn)
        # A network PeeringDB does not know stands for itself.
        grouped.setdefault(org[0] if org else f"as{asn}", (org, []))[1].append(p)
    # A network that is not a voting member itself, in an organization that is,
    # still belongs to that voter: its people may cast the one vote.
    out = []
    for p in sorted(left, key=lambda p: p["asn"]):
        org = orgs.get(p["asn"])
        if p["voting"] is False and p["type"] != "Infrastructure" and org and org[0] in grouped:
            grouped[org[0]][1].append(p)
            continue
        undecided = p["voting"] is None
        out.append({"asn": p["asn"], "name": p["name"], "undecided": undecided,
                    "why": "Not decided in NetBox" if undecided else f"Not a voting member ({p['type']})"})
    with transaction.atomic():
        vote.voters.all().delete()
        for org, nets in grouped.values():
            voter = Voter.objects.create(vote=vote, name=org[1] if org else nets[0]["name"], pdb_org_id=org[0] if org else None)
            VoterNetwork.objects.bulk_create(
                VoterNetwork(vote=vote, voter=voter, asn=n["asn"], name=n["name"]) for n in nets)
        vote.left_out = out
        vote.roll_built_at = timezone.now()
        vote.save(update_fields=["left_out", "roll_built_at"])
    return len(grouped)


def merge(voter, into, reason):
    with transaction.atomic():
        voter.networks.update(voter=into)
        into.note = f"{into.note} Includes {voter.name}: {reason}".strip()[:300]
        into.save(update_fields=["note"])
        voter.delete()


def split(network, reason):
    """Give one network of an organization its own vote."""
    old = network.voter
    with transaction.atomic():
        new = Voter.objects.create(vote=network.vote, name=network.name or f"AS{network.asn}",
                                   note=f"Split from {old.name}: {reason}"[:300])
        network.voter = new
        network.save(update_fields=["voter"])
    return new
