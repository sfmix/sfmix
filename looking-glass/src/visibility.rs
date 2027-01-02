//! Per-caller visibility of device output: the PortMap allowlist (ports a
//! caller may see) and the public-VLAN rule for MAC tables.

use std::collections::HashSet;

use crate::identity::Identity;
use crate::participants::{PortClass, PortMap};
use crate::structured::CommandOutput;

/// Build the set of Port-Channel names (including base names without
/// .VLAN suffixes) that are visible to the given identity on this device.
fn visible_port_channels(
    device: &str,
    identity: &Identity,
    pmap: &PortMap,
    is_admin: bool,
) -> HashSet<String> {
    let mut visible = HashSet::new();
    for (key, class) in pmap.iter() {
        if key.0 == device
            && key.1.starts_with("Port-Channel")
            && match class {
                PortClass::Core => true,
                PortClass::AdminOnly => is_admin,
                PortClass::Participant { asn } => is_admin || identity.asns.contains(asn),
            }
        {
            visible.insert(key.1.clone());
            if let Some(base) = pmap.lag_base(device, &key.1) {
                visible.insert(base.to_string());
            }
        }
    }
    visible
}

/// Allowlist filter: only ports classified in the PortMap are visible.
///
/// - Loopback: always visible (safety net)
/// - Not in map: hidden
/// - Core: visible to everyone
/// - Participant(asn): visible to owning ASN or admin
pub fn filter_visible(
    output: CommandOutput,
    device: &str,
    identity: &Identity,
    pmap: &PortMap,
    admin_group: &str,
    public_vlans: &[String],
) -> CommandOutput {
    let is_admin = identity.is_admin(admin_group);
    // Ports and optics rows: visible if the port is, or if it is a member of
    // a visible Port-Channel.
    let lag_aware = || {
        let visible_pcs = visible_port_channels(device, identity, pmap, is_admin);
        move |name: &str, pc: Option<&String>| {
            port_visible(device, name, identity, pmap, is_admin) || pc.is_some_and(|pc| visible_pcs.contains(pc))
        }
    };
    match output {
        CommandOutput::InterfacesStatus(mut entries) => {
            let keep = lag_aware();
            entries.retain(|e| keep(&e.name, e.port_channel.as_ref()));
            CommandOutput::InterfacesStatus(entries)
        }
        CommandOutput::Optics(mut entries) => {
            let keep = lag_aware();
            entries.retain(|e| keep(&e.name, e.port_channel.as_ref()));
            CommandOutput::Optics(entries)
        }
        CommandOutput::OpticsDetail(mut entries) => {
            let keep = lag_aware();
            entries.retain(|e| keep(&e.name, e.port_channel.as_ref()));
            CommandOutput::OpticsDetail(entries)
        }
        CommandOutput::MacAddressTable(mut entries) => {
            // Filter out VXLAN-learned entries
            entries.retain(|e| !e.interface.eq_ignore_ascii_case("Vxlan1"));
            // VLAN visibility: public VLANs visible to all, private only to admins
            if !is_admin {
                entries.retain(|e| public_vlans.contains(&e.vlan));
            }
            CommandOutput::MacAddressTable(entries)
        }
        CommandOutput::LldpNeighbors(mut entries) => {
            entries.retain(|e| port_visible(device, &e.local_interface, identity, pmap, is_admin));
            CommandOutput::LldpNeighbors(entries)
        }
        CommandOutput::InterfaceDetail(detail) => {
            if port_visible(device, &detail.name, identity, pmap, is_admin) {
                CommandOutput::InterfaceDetail(detail)
            } else {
                CommandOutput::Error(format!("access denied for interface {}", detail.name))
            }
        }
        CommandOutput::OpticsInventory(mut entries) => {
            // Inventory is admin-only at the policy level; admins see all entries.
            // OpticsInventoryEntry has no port_channel field, so we can't apply the
            // same LAG-member fallback used for optics DOM — and since this endpoint
            // is unreachable by non-admins, skipping the per-port filter for admins
            // is the correct behaviour (LAG member interfaces appear in optics but
            // would otherwise be silently dropped here because they are not directly
            // in the PortMap, only their parent Port-Channel is).
            if !is_admin {
                entries.retain(|e| port_visible(device, &e.name, identity, pmap, is_admin));
            }
            CommandOutput::OpticsInventory(entries)
        }
        // ARP and IPv6 neighbor tables are public; the rest carry no ports.
        // Routing data is public, and a health report is built for its
        // caller. Listed rather than `_` so a new variant has to decide.
        out @ (CommandOutput::RouteLookup(_)
        | CommandOutput::BgpSessions(_)
        | CommandOutput::BgpRoutes(_)
        | CommandOutput::Health(_)
        | CommandOutput::Arp(_)
        | CommandOutput::IPv6Neighbors(_)
        | CommandOutput::Participants(_)
        | CommandOutput::NetboxStatus(_)
        | CommandOutput::DeviceCacheStatus(_)
        | CommandOutput::Error(_)) => out,
    }
}

/// Determine if a port is visible to the given identity under the allowlist model.
fn port_visible(
    device: &str,
    interface: &str,
    identity: &Identity,
    pmap: &PortMap,
    is_admin: bool,
) -> bool {
    // Loopback always visible (safety net)
    if interface.starts_with("Loopback") || interface.starts_with("Lo") {
        return true;
    }
    // Router-internal interfaces that can never be customer-facing. Everything
    // else on a Nokia/Juniper, including VPRN SAPs ("as64497-peering") and
    // physical connectors ("1/1/c1"), goes through the NetBox port map:
    // core_port, transit_peer (+participant) and admin_port tags, matched by
    // the bare service-interface name (see PortMap::classify).
    if interface == "system" || interface.starts_with("lag-") {
        return true;
    }
    match pmap.classify(device, interface) {
        None => false, // not in map → hidden
        Some(PortClass::Core) => true,
        Some(PortClass::AdminOnly) => is_admin,
        Some(PortClass::Participant { asn }) => {
            is_admin || identity.asns.contains(asn)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netbox::NetboxParticipant;
    use crate::structured::{
        InterfaceCounters, InterfaceDetail, InterfaceStatus,
        LldpNeighbor, MacEntry,
    };

    use crate::config::DEFAULT_ADMIN_GROUP as ADMIN_GROUP;
    const DEVICE: &str = "switch01.sfo02";
    const PUBLIC_VLANS: &[&str] = &["998", "999"];

    fn public_vlans() -> Vec<String> {
        PUBLIC_VLANS.iter().map(|s| s.to_string()).collect()
    }

    fn anonymous() -> Identity {
        Identity::anonymous()
    }

    fn user_with_asn(asn: u32) -> Identity {
        let mut asns = HashSet::new();
        asns.insert(asn);
        Identity {
            authenticated: true,
            email: Some("user@example.com".to_string()),
            asns,
            groups: HashSet::new(),
        }
    }

    fn admin() -> Identity {
        let mut groups = HashSet::new();
        groups.insert(ADMIN_GROUP.to_string());
        Identity {
            authenticated: true,
            email: Some("admin@example.com".to_string()),
            asns: HashSet::new(),
            groups,
        }
    }

    fn test_pmap() -> PortMap {
        let participants = vec![
            NetboxParticipant {
                asn: 64496,
                name: "Cloudfare Pantry".to_string(),
                participant_type: None,
                ixp_membership: None,
                ports: vec![(DEVICE.to_string(), "Ethernet3/1".to_string())],
                enriched_ports: Vec::new(),
                ip_addresses: Vec::new(),
            },
            NetboxParticipant {
                asn: 64497,
                name: "Gooble Fiber".to_string(),
                participant_type: None,
                ixp_membership: None,
                ports: vec![(DEVICE.to_string(), "Ethernet3/2".to_string())],
                enriched_ports: Vec::new(),
                ip_addresses: Vec::new(),
            },
        ];
        let core_ports = vec![
            (DEVICE.to_string(), "Ethernet49/1".to_string()),
            (DEVICE.to_string(), "Ethernet50/1".to_string()),
        ];
        PortMap::build(&participants, &core_ports, &[])
    }

    const ROUTER: &str = "cr1.scl02.transit";

    /// Nokia transit router as NetBox describes it: physical connectors tagged
    /// core, tenant SAPs "VPRN/as<N>-peering" with a participant, an admin SAP.
    fn router_pmap() -> PortMap {
        let participants = vec![NetboxParticipant {
            asn: 64497,
            name: "Gooble Fiber".to_string(),
            participant_type: None,
            ixp_membership: None,
            ports: vec![(ROUTER.to_string(), "FREE/as64497-peering".to_string())],
            enriched_ports: Vec::new(),
            ip_addresses: Vec::new(),
        }];
        let core_ports = vec![(ROUTER.to_string(), "1/1/c1".to_string())];
        let admin_ports = vec![(ROUTER.to_string(), "PAID/snappy".to_string())];
        PortMap::build(&participants, &core_ports, &admin_ports)
    }

    #[test]
    fn nokia_sap_hidden_from_anon_visible_to_owner_and_admin() {
        let pmap = router_pmap();
        let names = ["as64497-peering", "snappy", "1/1/c1", "1/1/c1/1", "system", "lag-core-1-10"];
        let run = |id: &Identity| -> Vec<String> {
            let entries = names.iter().map(|n| iface_status(n)).collect();
            match filter_visible(
                CommandOutput::InterfacesStatus(entries), ROUTER, id, &pmap, ADMIN_GROUP, &public_vlans(),
            ) {
                CommandOutput::InterfacesStatus(e) => e.into_iter().map(|x| x.name).collect(),
                _ => panic!("wrong variant"),
            }
        };
        assert_eq!(run(&anonymous()), vec!["1/1/c1", "1/1/c1/1", "system", "lag-core-1-10"]);
        assert_eq!(run(&user_with_asn(64497)), vec!["as64497-peering", "1/1/c1", "1/1/c1/1", "system", "lag-core-1-10"]);
        assert_eq!(run(&admin()), vec!["as64497-peering", "snappy", "1/1/c1", "1/1/c1/1", "system", "lag-core-1-10"]);
    }

    fn iface_status(name: &str) -> InterfaceStatus {
        InterfaceStatus {
            name: name.to_string(),
            description: String::new(),
            link_status: "up".to_string(),
            protocol_status: "up".to_string(),
            speed: "10G".to_string(),
            interface_type: "EthernetCsmacd".to_string(),
            vlan: String::new(),
            auto_negotiate: false,
            member_interfaces: vec![],
            port_channel: None,
        }
    }

    #[test]
    fn loopback_always_visible() {
        let pmap = test_pmap();
        let entries = vec![iface_status("Loopback0")];
        let out = filter_visible(
            CommandOutput::InterfacesStatus(entries), DEVICE, &anonymous(), &pmap, ADMIN_GROUP, &public_vlans(),
        );
        match out {
            CommandOutput::InterfacesStatus(e) => assert_eq!(e.len(), 1),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn unclassified_port_hidden() {
        let pmap = test_pmap();
        // Ethernet99 is not in pmap → hidden from everyone
        let entries = vec![iface_status("Ethernet99")];
        let out = filter_visible(
            CommandOutput::InterfacesStatus(entries), DEVICE, &anonymous(), &pmap, ADMIN_GROUP, &public_vlans(),
        );
        match out {
            CommandOutput::InterfacesStatus(e) => assert_eq!(e.len(), 0),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn unclassified_port_hidden_from_admin() {
        let pmap = test_pmap();
        let entries = vec![iface_status("Ethernet99")];
        let out = filter_visible(
            CommandOutput::InterfacesStatus(entries), DEVICE, &admin(), &pmap, ADMIN_GROUP, &public_vlans(),
        );
        match out {
            CommandOutput::InterfacesStatus(e) => assert_eq!(e.len(), 0),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn core_port_visible_to_all() {
        let pmap = test_pmap();
        let entries = vec![iface_status("Ethernet49/1")];
        let out = filter_visible(
            CommandOutput::InterfacesStatus(entries), DEVICE, &anonymous(), &pmap, ADMIN_GROUP, &public_vlans(),
        );
        match out {
            CommandOutput::InterfacesStatus(e) => assert_eq!(e.len(), 1),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn participant_port_hidden_from_anon() {
        let pmap = test_pmap();
        let entries = vec![iface_status("Ethernet3/1"), iface_status("Ethernet49/1")];
        let out = filter_visible(
            CommandOutput::InterfacesStatus(entries), DEVICE, &anonymous(), &pmap, ADMIN_GROUP, &public_vlans(),
        );
        match out {
            CommandOutput::InterfacesStatus(e) => {
                assert_eq!(e.len(), 1);
                assert_eq!(e[0].name, "Ethernet49/1");
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn participant_port_visible_to_owner() {
        let pmap = test_pmap();
        let id = user_with_asn(64496);
        let entries = vec![iface_status("Ethernet3/1"), iface_status("Ethernet3/2")];
        let out = filter_visible(
            CommandOutput::InterfacesStatus(entries), DEVICE, &id, &pmap, ADMIN_GROUP, &public_vlans(),
        );
        match out {
            CommandOutput::InterfacesStatus(e) => {
                assert_eq!(e.len(), 1);
                assert_eq!(e[0].name, "Ethernet3/1");
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn admin_sees_classified_ports_only() {
        let pmap = test_pmap();
        let id = admin();
        // Ethernet3/1 (participant), Ethernet49/1 (core), Ethernet99 (unclassified)
        let entries = vec![
            iface_status("Ethernet3/1"),
            iface_status("Ethernet49/1"),
            iface_status("Ethernet99"),
        ];
        let out = filter_visible(
            CommandOutput::InterfacesStatus(entries), DEVICE, &id, &pmap, ADMIN_GROUP, &public_vlans(),
        );
        match out {
            CommandOutput::InterfacesStatus(e) => {
                assert_eq!(e.len(), 2);
                let names: Vec<_> = e.iter().map(|i| i.name.as_str()).collect();
                assert!(names.contains(&"Ethernet3/1"));
                assert!(names.contains(&"Ethernet49/1"));
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn port_channel_members_included_when_pc_visible() {
        // Port-Channel1 is a core port → visible to everyone.
        // Its members (Ethernet3/1, Ethernet3/2) are NOT in the PortMap
        // but should be included because their parent PC is visible.
        let participants = vec![];
        let core_ports = vec![
            (DEVICE.to_string(), "Port-Channel1".to_string()),
            (DEVICE.to_string(), "Ethernet49/1".to_string()),
        ];
        let pmap = PortMap::build(&participants, &core_ports, &[]);

        let mut eth1 = iface_status("Ethernet3/1");
        eth1.port_channel = Some("Port-Channel1".to_string());
        let mut eth2 = iface_status("Ethernet3/2");
        eth2.port_channel = Some("Port-Channel1".to_string());
        let pc1 = InterfaceStatus {
            name: "Port-Channel1".to_string(),
            member_interfaces: vec!["Ethernet3/1".to_string(), "Ethernet3/2".to_string()],
            ..iface_status("Port-Channel1")
        };
        let unrelated = iface_status("Ethernet99"); // not in map, no PC

        let entries = vec![eth1, eth2, pc1, unrelated];
        let out = filter_visible(
            CommandOutput::InterfacesStatus(entries), DEVICE, &anonymous(), &pmap, ADMIN_GROUP, &public_vlans(),
        );
        match out {
            CommandOutput::InterfacesStatus(e) => {
                let names: Vec<_> = e.iter().map(|i| i.name.as_str()).collect();
                assert!(names.contains(&"Port-Channel1"), "PC itself should be visible");
                assert!(names.contains(&"Ethernet3/1"), "member should be visible");
                assert!(names.contains(&"Ethernet3/2"), "member should be visible");
                assert!(!names.contains(&"Ethernet99"), "unrelated should be hidden");
                assert_eq!(e.len(), 3);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn port_channel_members_hidden_when_pc_not_visible() {
        // Port-Channel1 is a participant port for AS 64496.
        // Anonymous user should not see it or its members.
        let participants = vec![
            NetboxParticipant {
                asn: 64496,
                name: "Cloudfare Pantry".to_string(),
                participant_type: None,
                ixp_membership: None,
                ports: vec![(DEVICE.to_string(), "Port-Channel1".to_string())],
                enriched_ports: Vec::new(),
                ip_addresses: Vec::new(),
            },
        ];
        let core_ports = vec![];
        let pmap = PortMap::build(&participants, &core_ports, &[]);

        let mut eth1 = iface_status("Ethernet3/1");
        eth1.port_channel = Some("Port-Channel1".to_string());
        let pc1 = InterfaceStatus {
            name: "Port-Channel1".to_string(),
            member_interfaces: vec!["Ethernet3/1".to_string()],
            ..iface_status("Port-Channel1")
        };

        let entries = vec![eth1, pc1];
        let out = filter_visible(
            CommandOutput::InterfacesStatus(entries), DEVICE, &anonymous(), &pmap, ADMIN_GROUP, &public_vlans(),
        );
        match out {
            CommandOutput::InterfacesStatus(e) => {
                assert_eq!(e.len(), 0, "anon should see neither PC nor members");
            }
            _ => panic!("wrong variant"),
        }

        // But the owning ASN should see both
        let mut eth1 = iface_status("Ethernet3/1");
        eth1.port_channel = Some("Port-Channel1".to_string());
        let pc1 = InterfaceStatus {
            name: "Port-Channel1".to_string(),
            member_interfaces: vec!["Ethernet3/1".to_string()],
            ..iface_status("Port-Channel1")
        };
        let entries = vec![eth1, pc1];
        let out = filter_visible(
            CommandOutput::InterfacesStatus(entries), DEVICE, &user_with_asn(64496), &pmap, ADMIN_GROUP, &public_vlans(),
        );
        match out {
            CommandOutput::InterfacesStatus(e) => {
                assert_eq!(e.len(), 2, "owner should see PC and member");
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn subinterface_port_channel_members_visible() {
        // Port-Channel114.998 is a participant port — member interfaces
        // reference "Port-Channel114" (base name without .VLAN suffix).
        // Members should still be included.
        let participants = vec![
            NetboxParticipant {
                asn: 64499,
                name: "Too Pea".to_string(),
                participant_type: None,
                ixp_membership: None,
                ports: vec![(DEVICE.to_string(), "Port-Channel114.998".to_string())],
                enriched_ports: Vec::new(),
                ip_addresses: Vec::new(),
            },
        ];
        let core_ports = vec![];
        let pmap = PortMap::build(&participants, &core_ports, &[]);

        let mut eth7 = iface_status("Ethernet7");
        eth7.port_channel = Some("Port-Channel114".to_string());
        let mut eth8 = iface_status("Ethernet8");
        eth8.port_channel = Some("Port-Channel114".to_string());
        let pc_sub = InterfaceStatus {
            name: "Port-Channel114.998".to_string(),
            member_interfaces: vec![],
            ..iface_status("Port-Channel114.998")
        };
        let unrelated = iface_status("Ethernet99");

        // Admin should see PC subinterface + its members
        let entries = vec![eth7.clone(), eth8.clone(), pc_sub.clone(), unrelated.clone()];
        let out = filter_visible(
            CommandOutput::InterfacesStatus(entries), DEVICE, &admin(), &pmap, ADMIN_GROUP, &public_vlans(),
        );
        match out {
            CommandOutput::InterfacesStatus(e) => {
                let names: Vec<_> = e.iter().map(|i| i.name.as_str()).collect();
                assert!(names.contains(&"Port-Channel114.998"), "subinterface PC should be visible");
                assert!(names.contains(&"Ethernet7"), "member should be visible via base PC name");
                assert!(names.contains(&"Ethernet8"), "member should be visible via base PC name");
                assert!(!names.contains(&"Ethernet99"), "unrelated should be hidden");
                assert_eq!(e.len(), 3);
            }
            _ => panic!("wrong variant"),
        }

        // Owner should also see them
        let entries = vec![eth7, eth8, pc_sub, unrelated];
        let out = filter_visible(
            CommandOutput::InterfacesStatus(entries), DEVICE, &user_with_asn(64499), &pmap, ADMIN_GROUP, &public_vlans(),
        );
        match out {
            CommandOutput::InterfacesStatus(e) => {
                assert_eq!(e.len(), 3, "owner should see PC subinterface and both members");
            }
            _ => panic!("wrong variant"),
        }

        // Anonymous should see neither
        let mut eth7 = iface_status("Ethernet7");
        eth7.port_channel = Some("Port-Channel114".to_string());
        let pc_sub = InterfaceStatus {
            name: "Port-Channel114.998".to_string(),
            ..iface_status("Port-Channel114.998")
        };
        let entries = vec![eth7, pc_sub];
        let out = filter_visible(
            CommandOutput::InterfacesStatus(entries), DEVICE, &anonymous(), &pmap, ADMIN_GROUP, &public_vlans(),
        );
        match out {
            CommandOutput::InterfacesStatus(e) => {
                assert_eq!(e.len(), 0, "anon should see nothing");
            }
            _ => panic!("wrong variant"),
        }
    }

    fn test_interface_detail(name: &str) -> InterfaceDetail {
        InterfaceDetail {
            name: name.to_string(),
            description: String::new(),
            link_status: "up".to_string(),
            protocol_status: "up".to_string(),
            hardware_type: String::new(),
            mac_address: String::new(),
            mtu: 9214,
            speed: "10G".to_string(),
            bandwidth: "10G".to_string(),
            counters: InterfaceCounters {
                in_octets: 0, in_unicast_packets: 0, in_multicast_packets: 0,
                in_broadcast_packets: 0, in_discards: 0, in_errors: 0,
                out_octets: 0, out_unicast_packets: 0, out_multicast_packets: 0,
                out_broadcast_packets: 0, out_discards: 0, out_errors: 0,
            },
            member_interfaces: vec![],
        }
    }

    #[test]
    fn lldp_filtered_by_port_ownership() {
        let pmap = test_pmap();
        let entries = vec![
            LldpNeighbor { local_interface: "Ethernet49/1".into(), neighbor_device: "spine01".into(), neighbor_port: "Ethernet1".into(), ttl: "120".into() },
            LldpNeighbor { local_interface: "Ethernet3/1".into(), neighbor_device: "customer-sw".into(), neighbor_port: "eth0".into(), ttl: "120".into() },
        ];
        let out = filter_visible(
            CommandOutput::LldpNeighbors(entries), DEVICE, &anonymous(), &pmap, ADMIN_GROUP, &public_vlans(),
        );
        match out {
            CommandOutput::LldpNeighbors(e) => {
                assert_eq!(e.len(), 1);
                assert_eq!(e[0].local_interface, "Ethernet49/1");
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn interface_detail_denied_for_others_port() {
        let pmap = test_pmap();
        let detail = test_interface_detail("Ethernet3/1"); // AS 64496's port
        // Anonymous should get Error
        let out = filter_visible(
            CommandOutput::InterfaceDetail(detail.clone()), DEVICE, &anonymous(), &pmap, ADMIN_GROUP, &public_vlans(),
        );
        assert!(matches!(out, CommandOutput::Error(_)));
        // Wrong ASN should get Error
        let out = filter_visible(
            CommandOutput::InterfaceDetail(detail.clone()), DEVICE, &user_with_asn(64497), &pmap, ADMIN_GROUP, &public_vlans(),
        );
        assert!(matches!(out, CommandOutput::Error(_)));
        // Owning ASN should see it
        let out = filter_visible(
            CommandOutput::InterfaceDetail(detail.clone()), DEVICE, &user_with_asn(64496), &pmap, ADMIN_GROUP, &public_vlans(),
        );
        assert!(matches!(out, CommandOutput::InterfaceDetail(_)));
        // Admin should see it
        let out = filter_visible(
            CommandOutput::InterfaceDetail(detail), DEVICE, &admin(), &pmap, ADMIN_GROUP, &public_vlans(),
        );
        assert!(matches!(out, CommandOutput::InterfaceDetail(_)));
    }

    #[test]
    fn interface_detail_core_visible_to_all() {
        let pmap = test_pmap();
        let detail = test_interface_detail("Ethernet49/1"); // core port
        let out = filter_visible(
            CommandOutput::InterfaceDetail(detail), DEVICE, &anonymous(), &pmap, ADMIN_GROUP, &public_vlans(),
        );
        assert!(matches!(out, CommandOutput::InterfaceDetail(_)));
    }

    #[test]
    fn mac_table_filtered_to_peering_vlans() {
        let pmap = test_pmap();
        let entries = vec![
            MacEntry { vlan: "998".to_string(), mac_address: "aa:bb:cc:dd:ee:01".to_string(), entry_type: "dynamic".to_string(), interface: "Ethernet3/1".to_string(), ..Default::default() },
            MacEntry { vlan: "999".to_string(), mac_address: "aa:bb:cc:dd:ee:02".to_string(), entry_type: "dynamic".to_string(), interface: "Ethernet3/2".to_string(), ..Default::default() },
            MacEntry { vlan: "100".to_string(), mac_address: "aa:bb:cc:dd:ee:03".to_string(), entry_type: "dynamic".to_string(), interface: "Ethernet1".to_string(), ..Default::default() },
            MacEntry { vlan: "998".to_string(), mac_address: "aa:bb:cc:dd:ee:04".to_string(), entry_type: "dynamic".to_string(), interface: "Vxlan1".to_string(), ..Default::default() },
        ];
        let out = filter_visible(
            CommandOutput::MacAddressTable(entries), DEVICE, &anonymous(), &pmap, ADMIN_GROUP, &public_vlans(),
        );
        match out {
            CommandOutput::MacAddressTable(e) => {
                assert_eq!(e.len(), 2);
                assert!(e.iter().all(|m| m.vlan == "998" || m.vlan == "999"));
                assert!(e.iter().all(|m| m.interface != "Vxlan1"));
            }
            _ => panic!("wrong variant"),
        }
    }
}
