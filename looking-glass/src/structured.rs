use std::time::Instant;

use crate::command::{Command, Resource};

pub use lg_types::structured::{
    AnomalyEvent, ArpEntry, CommandOutput, DiscoveredMac, DiscoveredNeighbor, EvidenceMeta,
    InterfaceCounters, InterfaceDetail, InterfaceOptics, InterfaceStatus, LldpNeighbor, MacEntry,
    OpticalLane, OpticsInventoryEntry,
};

/// What one device (or the looking-glass host) returned for a command:
/// structured data, or a live line stream (ping/traceroute) that lg-server
/// forwards as it arrives.
#[derive(Debug)]
// Transient per-request value, like CommandOutput itself; not worth boxing.
#[allow(clippy::large_enum_variant)]
pub enum DeviceOutput {
    Data(CommandOutput),
    Stream(tokio::sync::mpsc::Receiver<String>),
}

impl DeviceOutput {
    /// Apply `f` to structured data; streams pass through untouched.
    pub fn map(self, f: impl FnOnce(CommandOutput) -> CommandOutput) -> Self {
        match self {
            DeviceOutput::Data(o) => DeviceOutput::Data(f(o)),
            stream => stream,
        }
    }
}

/// A single device's contribution to a response.
#[derive(Debug)]
pub struct DeviceResult {
    pub device: String,
    pub success: bool,
    pub output: DeviceOutput,
}

/// Per-device snapshot of all cacheable state, populated by the background poller.
///
/// Each resource tracks its own update timestamp independently so partial poll
/// failures (one command times out) are reflected accurately in the status output.
#[derive(Clone, Default)]
pub struct DeviceStateCache {
    pub interfaces:          Vec<InterfaceStatus>,
    pub interfaces_at:       Option<Instant>,
    pub lldp_neighbors:      Vec<LldpNeighbor>,
    pub lldp_at:             Option<Instant>,
    pub mac_table:           Vec<MacEntry>,
    pub mac_at:              Option<Instant>,
    pub optics:              Vec<InterfaceOptics>,
    pub optics_at:           Option<Instant>,
    pub optics_inventory:    Vec<OpticsInventoryEntry>,
    pub optics_inventory_at: Option<Instant>,
    pub arp_table:           Vec<ArpEntry>,
    pub arp_at:              Option<Instant>,
    pub ipv6_neighbors:      Vec<ArpEntry>,
    pub ipv6_neighbors_at:   Option<Instant>,
    pub last_error:          Option<String>,
}


impl DeviceStateCache {
    /// Store one polled resource's output, stamped `at`. Outputs that are not
    /// a cached resource (errors, local text) are ignored.
    pub fn store(&mut self, output: CommandOutput, at: Instant) {
        match output {
            CommandOutput::InterfacesStatus(v) => (self.interfaces, self.interfaces_at) = (v, Some(at)),
            CommandOutput::LldpNeighbors(v) => (self.lldp_neighbors, self.lldp_at) = (v, Some(at)),
            CommandOutput::MacAddressTable(v) => (self.mac_table, self.mac_at) = (v, Some(at)),
            CommandOutput::Optics(v) => (self.optics, self.optics_at) = (v, Some(at)),
            CommandOutput::OpticsInventory(v) => (self.optics_inventory, self.optics_inventory_at) = (v, Some(at)),
            CommandOutput::Arp(v) => (self.arp_table, self.arp_at) = (v, Some(at)),
            CommandOutput::IPv6Neighbors(v) => (self.ipv6_neighbors, self.ipv6_neighbors_at) = (v, Some(at)),
            _ => {}
        }
    }

    /// The cached answer to `command`, or `None` if its resource isn't cached.
    pub fn output_for(&self, command: &Command) -> Option<CommandOutput> {
        Some(match command.resource {
            Resource::InterfacesStatus => CommandOutput::InterfacesStatus(self.interfaces.clone()),
            Resource::LldpNeighbors => CommandOutput::LldpNeighbors(self.lldp_neighbors.clone()),
            Resource::MacAddressTable => CommandOutput::MacAddressTable(self.mac_table.clone()),
            Resource::Optics => CommandOutput::Optics(self.optics.clone()),
            Resource::OpticsDetail => {
                let target = command.target.as_deref().unwrap_or("");
                CommandOutput::OpticsDetail(self.optics.iter().filter(|o| o.name == target).cloned().collect())
            }
            Resource::OpticsInventory => CommandOutput::OpticsInventory(self.optics_inventory.clone()),
            Resource::Arp => CommandOutput::Arp(self.arp_table.clone()),
            Resource::IPv6Neighbors => CommandOutput::IPv6Neighbors(self.ipv6_neighbors.clone()),
            _ => return None,
        })
    }
}

/// Whether the background poller caches `resource` (so it is served from the
/// cache once warm).
pub fn is_cached(resource: Resource) -> bool {
    DeviceStateCache::default().output_for(&Command::show(resource)).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn optic(name: &str) -> InterfaceOptics {
        InterfaceOptics { name: name.to_string(), ..Default::default() }
    }

    #[test]
    fn store_then_output_for_round_trips_each_resource() {
        let at = Instant::now();
        let mut c = DeviceStateCache::default();
        c.store(CommandOutput::Optics(vec![optic("Ethernet1/1"), optic("Ethernet2/1")]), at);
        c.store(CommandOutput::Arp(vec![ArpEntry::default()]), at);
        c.store(CommandOutput::Error("boom".into()), at);
        assert_eq!(c.optics_at, Some(at));
        assert_eq!(c.arp_at, Some(at));
        assert!(c.interfaces_at.is_none());

        let detail = Command { target: Some("Ethernet2/1".into()), ..Command::show(Resource::OpticsDetail) };
        match c.output_for(&detail) {
            Some(CommandOutput::OpticsDetail(v)) => assert_eq!(v.iter().map(|o| o.name.as_str()).collect::<Vec<_>>(), ["Ethernet2/1"]),
            other => panic!("{other:?}"),
        }
        assert!(matches!(c.output_for(&Command::show(Resource::Arp)), Some(CommandOutput::Arp(v)) if v.len() == 1));
        assert!(c.output_for(&Command::show(Resource::InterfaceDetail)).is_none());
    }

    #[test]
    fn cached_resources() {
        for r in [Resource::InterfacesStatus, Resource::LldpNeighbors, Resource::MacAddressTable, Resource::Optics,
                  Resource::OpticsDetail, Resource::OpticsInventory, Resource::Arp, Resource::IPv6Neighbors] {
            assert!(is_cached(r), "{r:?}");
        }
        for r in [Resource::InterfaceDetail, Resource::Participants, Resource::NetworkReachability, Resource::NdEvents] {
            assert!(!is_cached(r), "{r:?}");
        }
    }

    #[test]
    fn device_output_map_skips_streams() {
        let (_tx, rx) = tokio::sync::mpsc::channel(1);
        let mapped = DeviceOutput::Stream(rx).map(|_| CommandOutput::Error("touched".into()));
        assert!(matches!(mapped, DeviceOutput::Stream(_)));
        let mapped = DeviceOutput::Data(CommandOutput::Arp(vec![])).map(|_| CommandOutput::Error("x".into()));
        assert!(matches!(mapped, DeviceOutput::Data(CommandOutput::Error(_))));
    }
}
