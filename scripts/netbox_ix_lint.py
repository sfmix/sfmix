#!/usr/bin/env python3
import os
import sys
import re
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from typing import Dict

import pyeapi
import pynetbox
import yaml

from discovery import get_eapi_connection_parameters
from netbox_services_sync import LIVE_DEVICE_STATUSES, PVLAN_NAME_RE, ServicesAPI, current_value

"""
Perform some sanity checking against the IX-specific data in Netbox
"""


def url_strip_api(api_url: str) -> str:
    # Yikes, total hax
    return re.sub(r"/api", "", api_url)


def check_peering_lan_ip_tags(netbox: pynetbox.api) -> None:
    # For each peering_lan VLAN,
    # For each prefix associated with the VLAN,
    # For each IP in the IP prefix,
    # Check that the IP is tagged "ixp_participant" or "ixp_infrastructure"
    print("[!!] Checking that all peering LAN IPs are tagged properly")
    for peering_vlan in netbox.ipam.vlans.filter(tag="peering_lan"):
        # print(peering_vlan)
        for ip_prefix in netbox.ipam.prefixes.filter(vlan_id=peering_vlan.id):
            # print(ip_prefix)
            for ip in netbox.ipam.ip_addresses.filter(parent=ip_prefix.prefix):
                tag_slugs = [tag.slug for tag in ip.tags]
                if not (
                    ("ixp_participant" in tag_slugs)
                    or ("ixp_infrastructure" in tag_slugs)
                ):
                    print(
                        "Peering LAN IP missing `ixp_participant` or `ixp_infrastructure` tag:",
                        ip.address,
                        url_strip_api(ip.url),
                    )


def check_peering_lan_ip_participant_lag(netbox: pynetbox.api) -> None:
    # For each IP tagged "ixp_participant"
    # Check that the custom_field `participant_lag` maps back to a plausible interface,
    # Check that the interface has tag "peering_port" and one of "ixp_participant" or "ixp_infrastructure"
    print(
        "[!!] Checking that all IXP Participant IPs have a valid `participant_lag` custom field"
    )
    for ip in netbox.ipam.ip_addresses.filter(tag="ixp_participant"):
        if not ip.custom_fields.get("participant_lag"):
            print(
                f"IXP Participant IP {ip.address} is missing `participant_lag` custom field",
                url_strip_api(ip.url),
            )


def check_peering_vlan_ports(netbox: pynetbox.api) -> None:
    # For each VLAN tagged "peering_vlan"
    # Check that all ports in the VLAN have tag "peering_port"
    print("[!!] Checking that all ports in peering VLANs have tag `peering_port`")
    for peering_vlan in netbox.ipam.vlans.filter(tag="peering_lan"):
        for interface in netbox.dcim.interfaces.filter(vlan_id=peering_vlan.id):
            if interface.name == "Vxlan1":
                continue
            if "peering_port" not in [tag.slug for tag in interface.tags]:
                print(
                    f"Interface {interface.name} on device {interface.device.name} is in peering VLAN {peering_vlan.vid} but is missing `peering_port` tag",
                    url_strip_api(interface.url),
                )


def check_peering_port_custom_field_participant(netbox: pynetbox.api) -> None:
    # For each interface tagged "peering_port"
    # Check that the custom_field `participant` maps back to a plausible device,
    # Check that the device has tag "ixp_participant"
    print("[!!] Checking that peering ports have `participant` custom field")
    for interface in netbox.dcim.interfaces.filter(tag="peering_port"):
        if not interface.custom_fields.get("participant"):
            print(
                f"Peering port {interface.name} on device {interface.device.name} "
                f"is missing `participant` custom field",
                url_strip_api(interface.url),
            )
        description_matches = re.search(
            r"\(AS(\d+)\)", interface.description, re.IGNORECASE
        )
        if not description_matches:
            print(
                f"Peering port {interface.name} on device {interface.device.name} "
                f"is missing ASN in description",
                url_strip_api(interface.url),
            )
            continue
        asn = int(description_matches.group(1))
        if interface.custom_fields.get("participant"):
            if f"as{asn}" != interface.custom_fields["participant"]["slug"]:
                print(
                    f"Peering port {interface.name} on device {interface.device.name} "
                    f"has mismatched ASN in description and custom field",
                    url_strip_api(interface.url),
                )


def check_peering_port_participant_matches_description_asn(
    netbox: pynetbox.api,
) -> None:
    print(
        "[!!] Checking that peering ports have matching ASN in description and participant custom field"
    )
    for interface in netbox.dcim.interfaces.filter(tag="peering_port"):
        if interface.custom_fields.get("participant"):
            interface_participant_asn = asn_to_n(
                interface.custom_fields["participant"]["slug"]
            )
            description_matches = re.search(r"\(AS(\d+)\)", interface.description)
            if description_matches:
                description_asn = asn_to_n(f"as{description_matches.group(1)}")
                if interface_participant_asn != description_asn:
                    print(
                        f"Peering port {interface.name} on device {interface.device.name} "
                        f'has mismatched ASN in description "{description_asn}" '
                        f' and participant custom field "{interface_participant_asn}"',
                        url_strip_api(interface.url),
                    )


def check_lag_member_has_no_participant(netbox: pynetbox.api) -> None:
    # `participant` belongs on the peering port (the LAG, or a sub-interface of it like
    # Port-Channel101.998), not on LAG members. Nothing reads it from a member, so a copy there
    # only goes stale when the port is re-used, along with any shaper on it.
    print("[!!] Checking that LAG members have no `participant`")
    for interface in netbox.dcim.interfaces.filter(cf_participant__empty="false"):
        if not interface.lag:
            continue
        stale = [f"participant {interface.custom_fields['participant']['name']}"]
        if rate_limit_bps := interface.custom_fields.get("rate_limit_bps"):
            stale.append(f"rate_limit_bps {rate_limit_bps}")
        print(
            f"LAG member {interface.name} on device {interface.device.name} "
            f"(in {interface.lag.name}) has {', '.join(stale)}",
            url_strip_api(interface.url),
        )


def check_peering_subinterface_parent_has_no_participant(netbox: pynetbox.api) -> None:
    # Likewise for the parent of a peering sub-interface (Port-Channel101 for
    # Port-Channel101.998): the sub-interface is the peering port, and the parent may also carry
    # other services such as AS40271 transit sub-interfaces.
    print("[!!] Checking that parents of peering sub-interfaces have no `participant`")
    for interface in netbox.dcim.interfaces.filter(tag="peering_port"):
        if not interface.parent:
            continue
        parent = netbox.dcim.interfaces.get(interface.parent.id)
        if participant := parent.custom_fields.get("participant"):
            print(
                f"{parent.name} on device {parent.device.name} (parent of peering port "
                f"{interface.name}) has participant {participant['name']}",
                url_strip_api(parent.url),
            )


def check_participant_ports_have_services(netbox: pynetbox.api) -> None:
    # Each participant port is modelled by exactly one netbox-services Service (design doc 009):
    # a `peering` service for the participant on each peering port, and a billed `l2vpn` service
    # on each live port carrying a private VLAN. `ixp_participant` on interfaces is sticky (never
    # removed by discovery), so ports are taken from `peering_port`, which follows VLAN 998.
    print("[!!] Checking that each participant port has a service")
    services_by_port = defaultdict(list)
    for service in ServicesAPI(netbox).all():
        # Turned-down services keep their old ports for history; the port may be reused since
        if current_value(service, "status") == "decommissioned":
            continue
        for interface in service["interfaces"]:
            interface_id = interface["id"] if isinstance(interface, dict) else interface
            services_by_port[(service["type"], interface_id)].append(service)

    def describe(services) -> str:
        return ", ".join(s["service_id"] for s in services)

    peering_ports = [
        *netbox.dcim.interfaces.filter(tag="peering_port"),
        *netbox.dcim.interfaces.filter(tag="encapsulated_peering_port"),
    ]
    for interface in peering_ports:
        # Missing participants are reported by check_peering_port_custom_field_participant
        if not (participant := interface.custom_fields.get("participant")):
            continue
        services = [
            s
            for s in services_by_port[("peering", interface.id)]
            if s["tenant"] == participant["id"]
        ]
        if len(services) != 1:
            print(
                f"Peering port {interface.name} on device {interface.device.name} has "
                f"{len(services) or 'no'} `peering` services for {participant['name']}"
                + (f": {describe(services)}" if services else ""),
                url_strip_api(interface.url),
            )

    device_statuses = {}
    for vlan in netbox.ipam.vlans.filter(group="exchange_fabric_vlans"):
        if not PVLAN_NAME_RE.match(vlan.name):
            continue
        for interface in netbox.dcim.interfaces.filter(vlan_id=vlan.id):
            device_id = interface.device.id
            if device_id not in device_statuses:
                device_statuses[device_id] = netbox.dcim.devices.get(device_id).status.value
            if device_statuses[device_id] not in LIVE_DEVICE_STATUSES:
                continue
            services = services_by_port[("l2vpn", interface.id)]
            if len(services) != 1:
                print(
                    f"{vlan.name} port {interface.name} on device {interface.device.name} has "
                    f"{len(services) or 'no'} `l2vpn` services"
                    + (f": {describe(services)}" if services else ""),
                    url_strip_api(interface.url),
                )
            elif not services[0]["tenant"]:
                print(
                    f"{vlan.name} port {interface.name} on device {interface.device.name}: "
                    f"service {services[0]['service_id']} has no billing tenant",
                    url_strip_api(interface.url),
                )


def netbox_client(operator_config) -> pynetbox.core.api.Api:
    return pynetbox.api(
        operator_config["netbox_api_endpoint"], token=operator_config["netbox_api_key"],
        strict_filters=True,
    )


def asn_to_n(asname: str) -> int:
    matches = re.match(r"as(\d+)", asname, re.IGNORECASE)
    if not matches:
        raise ValueError(f"AS Name: {asname!r} is un-parsable")
    return int(matches.group(1))


def check_participant_has_ports(netbox: pynetbox.core.api.Api) -> None:
    print("[!!] Check that each participant has some `peering_port` ports")
    for participant in netbox.tenancy.tenants.filter(tag="ixp_participant"):
        participant_interfaces = netbox.dcim.interfaces.filter(
            cf_participant=participant.id, tag="peering_port"
        )
        if not participant_interfaces:
            print(
                f"Participant {participant.name} has no `peering_port` tagged interfaces",
                url_strip_api(participant.url),
            )


def check_participant_has_voting_member(netbox: pynetbox.core.api.Api) -> None:
    # Empty means nobody has decided, and the portal will not open a vote until
    # someone does (design doc 023). False is an answer.
    print("[!!] Check that each participant is marked as a voting member or not")
    for participant in netbox.tenancy.tenants.filter(tag="ixp_participant"):
        if participant.custom_fields.get("voting_member") is None:
            print(
                f"Participant {participant.name} has no `voting_member` set (yes or no)",
                url_strip_api(participant.url),
            )


def check_participant_has_ips(netbox: pynetbox.core.api.Api) -> None:
    print("[!!] Check that each participant has some `peering_lan_ip` IPs")
    for participant in netbox.tenancy.tenants.filter(tag="ixp_participant"):
        participant_ips = netbox.ipam.ip_addresses.filter(tenant_id=participant.id)
        if not participant_ips:
            print(
                f"Participant {participant.name} has no IPs",
                url_strip_api(participant.url),
            )


def check_ixp_participant_ip_tenant(netbox: pynetbox.core.api.Api) -> None:
    print("[!!] Check that IXP participant IPs have correct Tenant set")
    for ip in netbox.ipam.ip_addresses.filter(tag="ixp_participant"):
        if not ip.tenant:
            print(
                f"IXP Participant IP {ip.address} is missing Tenant",
                url_strip_api(ip.url),
            )
            continue

        # Check if the tenant has the ixp_participant tag
        tenant_tag_slugs = [tag.slug for tag in ip.tenant.tags]
        if "ixp_participant" not in tenant_tag_slugs:
            print(
                f"IXP Participant IP {ip.address} has Tenant {ip.tenant.name} "
                f"but Tenant is missing `ixp_participant` tag",
                url_strip_api(ip.url),
            )


# Public site metadata the looking glass serves at /api/v1/sites and the website
# and map render (design doc 016). (label, getter on a NetBox site record/dict)
SITE_REQUIRED_FIELDS = [
    ("region (city)", lambda s: (s.get("region") or {}).get("name")),
    ("site group (metro)", lambda s: (s.get("group") or {}).get("name")),
    ("description (display name)", lambda s: s.get("description")),
    ("facility", lambda s: s.get("facility")),
    ("physical address", lambda s: s.get("physical_address")),
    ("latitude", lambda s: s.get("latitude")),
    ("longitude", lambda s: s.get("longitude")),
    ("peeringdb_facility", lambda s: (s.get("custom_fields") or {}).get("peeringdb_facility")),
    ("facility_operator", lambda s: (s.get("custom_fields") or {}).get("facility_operator")),
    ("mmr_portal_url", lambda s: (s.get("custom_fields") or {}).get("mmr_portal_url")),
]


def _status(obj) -> str:
    status = obj.get("status")
    return status.get("value") if isinstance(status, dict) else (status or "")


# Buildings SFMIX is reachable from without gear there (`sfmix_presence` =
# cross_connect): /locations/ names them and the map draws them.
REACH_REQUIRED_FIELDS = [
    (label, get) for label, get in SITE_REQUIRED_FIELDS
    if label not in ("peeringdb_facility", "mmr_portal_url")
]


def _choice(value):
    return value.get("value") if isinstance(value, dict) else value


def _linked_ids(value) -> list:
    """A multi-object custom field's site IDs (REST gives brief objects)."""
    return [v.get("id") if isinstance(v, dict) else v for v in (value or [])]


def site_metadata_problems(sites: list, peering_switches: list) -> list:
    """Problems with SFMIX site metadata, as (slug, message) pairs.

    `sfmix_presence` says what a site is to SFMIX. A `peering` site needs a
    unique `site_id` and every SITE_REQUIRED_FIELDS entry (else /locations/
    gets a blank cell or the map a stray one-site metro), and may link only
    `cross_connect` sites in `cross_connect_from`. A `cross_connect` site has
    no `site_id`, needs REACH_REQUIRED_FIELDS, and must be linked from some
    peering site. An active or numbered site must say which it is. Every
    active peering switch must sit at a numbered peering site (else its IX-F
    `colo` is empty). Inputs are NetBox REST dicts (pynetbox records via dict()).
    """
    problems = []
    by_site_id = defaultdict(list)
    numbered = set()
    by_pk = {site.get("id"): site for site in sites}
    linked = {pk for site in sites if _choice((site.get("custom_fields") or {}).get("sfmix_presence")) == "peering"
              for pk in _linked_ids(site["custom_fields"].get("cross_connect_from"))}
    for site in sites:
        cf = site.get("custom_fields") or {}
        site_id = cf.get("site_id")
        presence = _choice(cf.get("sfmix_presence"))
        if presence == "peering":
            if site_id is None:
                problems.append((site["slug"], "peering site has no `site_id`"))
            else:
                by_site_id[site_id].append(site["slug"])
                numbered.add(site["slug"])
            required = SITE_REQUIRED_FIELDS
            for pk in _linked_ids(cf.get("cross_connect_from")):
                target = by_pk.get(pk) or {}
                if _choice((target.get("custom_fields") or {}).get("sfmix_presence")) != "cross_connect":
                    problems.append((site["slug"], f"`cross_connect_from` links {target.get('slug', pk)}, "
                                                   "which isn't a cross_connect site"))
        elif presence == "cross_connect":
            if site_id is not None:
                problems.append((site["slug"], "cross_connect site has a `site_id`"))
            if site.get("id") not in linked:
                problems.append((site["slug"], "cross_connect site isn't in any peering site's `cross_connect_from`"))
            required = REACH_REQUIRED_FIELDS
        elif presence:
            problems.append((site["slug"], f"unknown `sfmix_presence` {presence!r}"))
            continue
        else:
            if site_id is not None or _status(site) == "active":
                problems.append((site["slug"], "site has no `sfmix_presence`"))
            continue
        missing = [label for label, get in required if get(site) in (None, "")]
        if missing:
            problems.append((site["slug"], "missing " + ", ".join(missing)))
    for site_id, slugs in sorted(by_site_id.items()):
        if len(slugs) > 1:
            for slug in slugs:
                problems.append((slug, f"`site_id` {site_id} is shared with {', '.join(s for s in slugs if s != slug)}"))
    for device in peering_switches:
        if _status(device) != "active":
            continue
        slug = (device.get("site") or {}).get("slug")
        if slug not in numbered:
            problems.append((slug, f"active peering switch {device['name']} is at a site without `site_id`"))
    return problems


def check_site_metadata(netbox: pynetbox.core.api.Api) -> None:
    print("[!!] Check that SFMIX sites have complete public metadata (doc 016)")
    sites = [dict(s) for s in netbox.dcim.sites.all()]
    switches = [dict(d) for d in netbox.dcim.devices.filter(role="peering_switch")]
    urls = {s["slug"]: s.get("url", "") for s in sites}
    for slug, message in site_metadata_problems(sites, switches):
        print(f"Site {slug}: {message}", url_strip_api(urls.get(slug, "")))


OSPF_REFERENCE_MBPS = 3_200_000  # auto-cost reference-bandwidth on every switch


def ospf_cost_problems(wanted: dict, ospf_interfaces: dict) -> list:
    """Where one switch's OSPF costs differ from NetBox, as (interface, message) pairs.

    `wanted` is {interface: ospf_cost} from NetBox. An interface not in it should have
    auto-cost for its speed. `ospf_interfaces` is EOS `show ip ospf interface`: {name: {cost,
    interfaceSpeed in Mbps, ...}}. Loopbacks are skipped unless NetBox sets a cost.
    """
    problems = []
    for name, live in sorted(ospf_interfaces.items()):
        if name in wanted:
            expected, source = wanted[name], "NetBox `ospf_cost`"
        elif name.startswith("Loopback") or not live.get("interfaceSpeed"):
            continue
        else:
            expected = max(1, OSPF_REFERENCE_MBPS // live["interfaceSpeed"])
            source = "auto-cost (NetBox `ospf_cost` is empty)"
        if live["cost"] != expected:
            problems.append((name, f"OSPF cost is {live['cost']}, but {source} is {expected}"))
    for name in sorted(wanted.keys() - ospf_interfaces.keys()):
        problems.append((name, f"NetBox `ospf_cost` is {wanted[name]}, but OSPF isn't running on it"))
    return problems


def fetch_ospf_interfaces(device_name: str) -> dict:
    """{interface: details} for every OSPF interface on an EOS switch, over eAPI."""
    switch = pyeapi.connect(host=device_name, timeout=20, **get_eapi_connection_parameters())
    vrfs = switch.enable("show ip ospf interface")[0]["result"]["vrfs"]
    return {
        name: details
        for vrf in vrfs.values()
        for instance in vrf["instList"].values()
        for name, details in instance["interfaces"].items()
    }


def check_ospf_costs(netbox: pynetbox.core.api.Api) -> None:
    # NetBox is where a cost is decided: the portal's failure model (design doc 021) and the EOS
    # template read it. A wrong cost on an idle link otherwise shows only when something fails.
    print("[!!] Check that OSPF costs on the switches match NetBox")
    switches = [
        d.name
        for d in netbox.dcim.devices.filter(role="peering_switch", status="active")
        if d.device_type.manufacturer.slug == "arista"
    ]
    wanted = defaultdict(dict)
    for interface in netbox.dcim.interfaces.filter(cf_ospf_cost__empty="false"):
        wanted[interface.device.name][interface.name] = interface.custom_fields["ospf_cost"]

    def problems(name):
        try:
            return ospf_cost_problems(wanted[name], fetch_ospf_interfaces(f"{name}.sfmix.org"))
        except Exception as e:
            return [("", f"not checked, couldn't read its OSPF interfaces: {e}")]

    with ThreadPoolExecutor(8) as pool:
        for name, found in zip(switches, pool.map(problems, switches)):
            for interface, message in found:
                print(f"{interface} on device {name}: {message}" if interface else f"{name}: {message}")


def netbox_lint(operator_config: Dict[str, str]) -> None:
    netbox = netbox_client(operator_config)
    check_peering_lan_ip_tags(netbox=netbox)
    check_peering_lan_ip_participant_lag(netbox=netbox)
    check_peering_vlan_ports(netbox=netbox)
    check_peering_port_custom_field_participant(netbox=netbox)
    check_peering_port_participant_matches_description_asn(netbox=netbox)
    check_lag_member_has_no_participant(netbox=netbox)
    check_peering_subinterface_parent_has_no_participant(netbox=netbox)
    check_participant_ports_have_services(netbox=netbox)
    check_participant_has_ports(netbox=netbox)
    check_participant_has_voting_member(netbox=netbox)
    check_participant_has_ips(netbox=netbox)
    check_ixp_participant_ip_tenant(netbox=netbox)
    check_site_metadata(netbox=netbox)
    check_ospf_costs(netbox=netbox)


if __name__ == "__main__":
    # Check for shared config
    if not (OPERATOR_CONFIG_FILE := os.environ.get("SFMIX_OPERATOR_CONFIG_FILE")):
        OPERATOR_CONFIG_FILE = "/opt/sfmix/operator_config.yaml"
    with open(OPERATOR_CONFIG_FILE) as f:
        operator_config = yaml.safe_load(f)
    for required_config in [
        "netbox_api_endpoint",
        "netbox_api_key",
    ]:
        if not operator_config.get(required_config):
            sys.exit(f"No {required_config} in {OPERATOR_CONFIG_FILE}")

    netbox_lint(operator_config=operator_config)
