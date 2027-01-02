use std::fmt;
use serde::{Deserialize, Serialize};

/// Structured command representation.
///
/// Commands are parsed from user input into this structured form before
/// policy evaluation and device dispatch. This prevents injection and
/// enables platform-independent policy checks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Command {
    pub verb: Verb,
    pub resource: Resource,
    pub target: Option<String>,
    pub device: Option<String>,
    pub address_family: AddressFamily,
    /// Filter output to ports belonging to this ASN (show interface/optics).
    pub filter_asn: Option<u32>,
    /// Filter output to this VLAN ID (show mac address-table).
    pub filter_vlan: Option<String>,
}

/// Parse an Autonomous System Number from user input.
///
/// Accepts a bare integer (`64496`) as well as the `AS<number>` and
/// `ASN<number>` forms (case-insensitive, e.g. `AS64496`, `asn64496`) so
/// values can be copy-pasted directly from peering portals and BGP output.
/// Returns `None` if the remaining text is not a valid `u32`.
pub fn parse_asn(input: &str) -> Option<u32> {
    let s = input.trim();
    let digits = match s.get(..3) {
        Some(p) if p.eq_ignore_ascii_case("asn") => &s[3..],
        _ => match s.get(..2) {
            Some(p) if p.eq_ignore_ascii_case("as") => &s[2..],
            _ => s,
        },
    };
    digits.parse::<u32>().ok()
}

/// Check if a string is a syntactically valid interface/port name before it is
/// interpolated into a device CLI command.
///
/// Accepts only the characters that appear in real Arista/Nokia interface names
/// (e.g. `Ethernet21/1`, `Port-Channel114.998`, `1/1/c1/1`, `lag-1`) and
/// rejects everything else — crucially every shell/CLI metacharacter (spaces,
/// quotes, `|`, `;`, `$`, backticks, newlines, `*`, parentheses) — so a target
/// cannot smuggle additional commands into the device session.
pub fn is_valid_interface_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'/' || b == b'.' || b == b'-' || b == b'_')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verb {
    Show,
    Ping,
    Traceroute,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Resource {
    InterfacesStatus,
    InterfaceDetail,
    MacAddressTable,
    LldpNeighbors,
    Optics,
    OpticsDetail,
    /// Transceiver hardware inventory (vendor/model/serial) — admin only
    OpticsInventory,
    Participants,
    /// Flat list of assigned IX IPs with their tenant/ASN
    IxIpAssignments,
    /// Discovered ARP/NDP neighbors heard on the IX fabric
    DiscoveredNeighbors,
    /// IXP peering LANs (NetBox `peering_lan` VLANs with their prefixes)
    PeeringVlans,
    /// Ping/traceroute destination (resource is the destination address)
    NetworkReachability,
    Help,
    /// Authenticate via OIDC device flow
    Login,
    /// Show current identity
    Whoami,
    /// Drop authentication (return to anonymous)
    Logout,
    /// Show NetBox cache status
    NetboxCache,
    /// Show device state cache status
    DeviceCache,
    /// Detail view for a single participant by ASN
    ParticipantDetail,
    /// ARP table (IPv4 neighbor-to-MAC mapping)
    Arp,
    /// IPv6 neighbor table (NDP)
    #[serde(rename = "ipv6_neighbors")]
    IPv6Neighbors,
    /// Durable ND-anomaly events (new MAC on an IP / MAC claiming many IPs).
    /// `filter_asn` narrows to one participant; `target` (when set) narrows to
    /// one IP.
    NdEvents,
    /// Full detail for a single ND-anomaly event (`target` = event UUID),
    /// including its captured-evidence metadata.
    NdEventDetail,
    /// Listing of captured evidence pcaps with metadata (no packet bytes).
    NdEvidence,
    /// Routes covering an address or prefix (`target`), from Alice.
    RouteLookup,
    /// The same, with communities and the other route attributes.
    RouteLookupDetail,
    /// Every BGP session of one network (`filter_asn`), on every source.
    BgpSessions,
    /// Route server sessions that are not up.
    BgpSessionsDown,
    /// Networks whose sessions differ between route servers.
    BgpSessionsMismatch,
    /// One network's (`filter_asn`) imported routes per route server.
    BgpRoutes,
    /// One network's filtered routes per route server, with the reasons.
    BgpRoutesFiltered,
    /// One network's (`filter_asn`) health: ports, LAN and routing.
    Health,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AddressFamily {
    #[default]
    #[serde(rename = "ipv4")]
    IPv4,
    #[serde(rename = "ipv6")]
    IPv6,
}

/// Whether a resource targets a specific participant port (and thus
/// requires ownership checks for non-admin authenticated users).
impl Resource {
    pub fn is_port_scoped(&self) -> bool {
        matches!(
            self,
            Resource::InterfaceDetail
                | Resource::OpticsDetail
                | Resource::MacAddressTable
        )
    }
}

impl Resource {
    /// Whether Alice answers this resource (wholly, or in part for health).
    /// Routing data is public for every ASN, so an ASN filter on these does
    /// not ask for ownership.
    pub fn is_routing(&self) -> bool {
        matches!(
            self,
            Resource::RouteLookup
                | Resource::RouteLookupDetail
                | Resource::BgpSessions
                | Resource::BgpSessionsDown
                | Resource::BgpSessionsMismatch
                | Resource::BgpRoutes
                | Resource::BgpRoutesFiltered
                | Resource::Health
        )
    }
}

impl Command {
    /// A command with no target, device or filters (IPv4).
    pub fn new(verb: Verb, resource: Resource) -> Self {
        Self {
            verb,
            resource,
            target: None,
            device: None,
            address_family: AddressFamily::IPv4,
            filter_asn: None,
            filter_vlan: None,
        }
    }

    /// `show <resource>`, the common case for the API frontends.
    pub fn show(resource: Resource) -> Self {
        Self::new(Verb::Show, resource)
    }

    /// Whether this command runs once on the looking-glass host instead of on
    /// devices. Ping and traceroute do, unless a specific `@device` was requested.
    pub fn runs_on_lg_host(&self) -> bool {
        matches!(self.verb, Verb::Ping | Verb::Traceroute)
            && self.resource == Resource::NetworkReachability
            && self.device.is_none()
    }
}

#[derive(Debug)]
pub enum ParseError {
    Empty,
    UnknownCommand(String),
    AmbiguousCommand(String, Vec<String>),
    MissingArgument(&'static str),
    /// A positional argument none of the node's argument slots accepts;
    /// carries the token and the slots' display names (`<asn> or <port>`).
    InvalidArgument(String, String),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::Empty => write!(f, ""),
            ParseError::UnknownCommand(cmd) => write!(f, "Unknown command: {cmd}"),
            ParseError::AmbiguousCommand(input, candidates) => {
                write!(f, "Ambiguous command '{}': could be {}", input, candidates.join(", "))
            }
            ParseError::MissingArgument(what) => write!(f, "Missing argument: {what}"),
            ParseError::InvalidArgument(token, expected) => {
                write!(f, "Invalid argument '{token}': expected {expected}")
            }
        }
    }
}

impl std::error::Error for ParseError {}

#[cfg(test)]
mod tests {
    use super::parse_asn;

    #[test]
    fn parses_bare_integer() {
        assert_eq!(parse_asn("64496"), Some(64496));
    }

    #[test]
    fn parses_as_prefix() {
        assert_eq!(parse_asn("AS64496"), Some(64496));
        assert_eq!(parse_asn("as64496"), Some(64496));
        assert_eq!(parse_asn("As64496"), Some(64496));
    }

    #[test]
    fn parses_asn_prefix() {
        assert_eq!(parse_asn("ASN64496"), Some(64496));
        assert_eq!(parse_asn("asn64496"), Some(64496));
    }

    #[test]
    fn trims_surrounding_whitespace() {
        assert_eq!(parse_asn("  AS64496 "), Some(64496));
    }

    #[test]
    fn rejects_non_numeric() {
        assert_eq!(parse_asn(""), None);
        assert_eq!(parse_asn("as"), None);
        assert_eq!(parse_asn("asn"), None);
        assert_eq!(parse_asn("AS"), None);
        assert_eq!(parse_asn("Ethernet1"), None);
        assert_eq!(parse_asn("64496x"), None);
        assert_eq!(parse_asn("AS64496x"), None);
        // No separator/space variants — only the bare prefix is stripped.
        assert_eq!(parse_asn("AS 64496"), None);
    }
}
