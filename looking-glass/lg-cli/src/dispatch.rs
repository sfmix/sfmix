//! Command dispatch for the telnet/SSH frontends: session-local commands are
//! answered here, everything else goes to lg-server over RPC.

use anyhow::Result;

use lg_client::client::{ExecuteEvent, RpcClient};
use lg_types::rpc::ServiceInfo;
use looking_glass::command::{ParseError, Resource};
use looking_glass::format::{self, ColorMode};
use looking_glass::grammar::{parse_builtin, parse_command};
use looking_glass::identity::Identity;
use looking_glass::ratelimit::ConnectionTracker;

use crate::pager::{PagedWriter, Pager};
use crate::session::SessionWriter;

pub const HELP_TEXT: &str = "\
Available commands:
  show interface status        Interface summary (name, status, speed)
  show interface <asn>         Filter interfaces by participant ASN
  show interface <port>        One port's link state and counters
  show optics                  Transceiver DOM levels (all ports)
  show optics <asn>            Filter optics by participant ASN
  show optics <port>           One port's transceiver levels, per lane
  show optics inventory        Transceiver inventory (vendor/model/serial) [admin]
  show mac address-table       MAC address table
  show mac vlan <id>           Filter MAC table by VLAN ID
  show arp                     ARP table (IPv4 neighbor-to-MAC mapping)
  show ipv6 neighbors          IPv6 neighbor table (NDP)
  show lldp neighbors          LLDP neighbor table
  show participants            IXP participant list
  show participants <asn>      Detail for a specific participant
  show route <prefix>          Routes covering an address or prefix, on the route servers
  show route <prefix> detail   The same, with communities in words
  show bgp sessions <asn>      One network's BGP sessions; do both route servers agree?
  show bgp sessions down       Route server sessions that are not up
  show bgp sessions mismatch   Networks whose sessions differ between route servers
  show bgp routes <asn>        One network's accepted routes per route server
  show bgp routes <asn> filtered  Its rejected routes, with the reasons
  show health <asn>            One participant at a glance: ports, LAN, BGP
  show netbox                  NetBox cache status
  ping <destination>           Ping from the looking glass host
  traceroute <destination>     Traceroute from the looking glass host
  login                        Authenticate via OIDC (opens browser)
  whoami                       Show current identity and permissions
  logout                       Drop authentication (return to public tier)
  terminal length <n|0|auto>   Pager page length (0 = no paging; auto = window size)
  help                         Show this help
  quit / exit                  Disconnect
Device targeting:
  @<device> anywhere in command   Target a specific device (e.g. show int @switch01.sfo02)
                                  Without @device, commands run on all devices
                                  (ping/traceroute run once, from the looking glass host)
  show route <prefix> @<source>   Search another Alice source, e.g. the route collector
";

/// Service metadata fetched from lg-server at startup, plus the RPC client.
pub struct ServiceContext {
    pub info: ServiceInfo,
    pub rpc: RpcClient,
    /// Telnet/SSH connection limits + idle timeout (shared across listeners).
    pub connections: ConnectionTracker,
}

impl ServiceContext {
    pub async fn connect(rpc_url: &str, secret_env: &str, connections: ConnectionTracker) -> Result<Self> {
        let (rpc, info) = RpcClient::connect(rpc_url, secret_env).await?;
        Ok(Self { info, rpc, connections })
    }

    /// User-idle timeout for interactive sessions (None = disabled).
    pub fn idle_timeout(&self) -> Option<std::time::Duration> {
        let idle = self.connections.idle_timeout;
        (!idle.is_zero()).then_some(idle)
    }
}

/// What the frontend should do after a command line.
pub enum CommandAction {
    /// Command handled, show prompt and continue.
    Continue,
    /// User requested quit/exit.
    Quit,
    /// User requested login — frontend handles this its own way.
    Login,
    /// User requested logout — frontend resets identity to anonymous.
    Logout,
}

/// Check if `line` is a quit/exit command (with IOS-style abbreviation).
pub fn is_quit(line: &str) -> bool {
    let lower = line.to_lowercase();
    ("quit".starts_with(&lower) && !lower.is_empty())
        || ("exit".starts_with(&lower) && lower.starts_with("ex"))
}

/// Per-session state a command line runs against.
pub struct Caller<'a> {
    pub identity: &'a Identity,
    pub rate_key: &'a str,
    pub color: ColorMode,
}

/// Run one command line with its output going through `pager`.
///
/// `terminal length` is handled here since it configures the pager itself.
/// `interactive` is false for SSH exec requests, whose output is never paged.
pub async fn run_paged<W: SessionWriter>(
    line: &str,
    ctx: &ServiceContext,
    caller: Caller<'_>,
    pager: &mut Pager,
    interactive: bool,
    writer: &mut W,
) -> Result<CommandAction> {
    if let Some(builtin) = parse_builtin(line) {
        if builtin.name == "terminal_length" {
            let msg = pager.set_length(builtin.arg.as_deref());
            writer.write_bytes(msg.as_bytes()).await?;
            return Ok(CommandAction::Continue);
        }
    }

    pager.begin(interactive);
    let result = {
        let mut paged = PagedWriter { pager: &mut *pager, inner: &mut *writer };
        dispatch_command(line, ctx, caller, &mut paged).await
    };
    let tail = pager.finish();
    writer.write_bytes(&tail).await?;
    result
}

/// Parse a command line and write its output.
async fn dispatch_command<W: SessionWriter>(
    line: &str,
    ctx: &ServiceContext,
    Caller { identity, rate_key, color }: Caller<'_>,
    writer: &mut W,
) -> Result<CommandAction> {
    let line = line.trim();
    if line.is_empty() {
        return Ok(CommandAction::Continue);
    }
    if is_quit(line) {
        writer.write_bytes(b"Goodbye.\n").await?;
        return Ok(CommandAction::Quit);
    }

    let command = match parse_command(line) {
        Ok(cmd) => cmd,
        Err(ParseError::Empty) => return Ok(CommandAction::Continue),
        Err(e) => {
            writer.write_bytes(format!("{e}\n").as_bytes()).await?;
            return Ok(CommandAction::Continue);
        }
    };

    match command.resource {
        Resource::Login => return Ok(CommandAction::Login),
        Resource::Logout => return Ok(CommandAction::Logout),
        Resource::Whoami => {
            if identity.authenticated {
                let banner = format::format_auth_banner(identity, None, &ctx.info.admin_group);
                writer.write_bytes(banner.as_bytes()).await?;
            } else {
                writer.write_bytes(b"Not authenticated. Use 'login' to authenticate.\n").await?;
            }
            return Ok(CommandAction::Continue);
        }
        Resource::Help => {
            writer.write_bytes(HELP_TEXT.as_bytes()).await?;
            return Ok(CommandAction::Continue);
        }
        _ => {}
    }

    let multi_device =
        command.device.is_none() && !command.runs_on_lg_host() && ctx.info.device_count > 1;
    let has_filter = command.filter_asn.is_some() || command.filter_vlan.is_some();

    let mut rx = ctx.rpc.execute(command, identity.clone(), rate_key.to_string()).await?;

    // Device whose stream lines are currently printing (for headers).
    let mut current_stream_device: Option<String> = None;

    while let Some(event) = rx.recv().await {
        match event {
            ExecuteEvent::Result(r) => {
                let output = r.output;
                if has_filter && output.is_empty() {
                    continue;
                }
                // Answers from lg-server itself ("local") need no device header.
                if multi_device && r.device != "local" {
                    writer.write_bytes(format::format_device_header(&r.device, color).as_bytes()).await?;
                }
                let text = format::render(&output, color);
                if text.trim().is_empty() {
                    writer.write_bytes(b"  [No data]\n").await?;
                } else {
                    writer.write_bytes(text.as_bytes()).await?;
                    if !text.ends_with('\n') {
                        writer.write_bytes(b"\n").await?;
                    }
                }
            }
            ExecuteEvent::StreamLine(sl) => {
                if multi_device && current_stream_device.as_deref() != Some(&sl.device) {
                    writer.write_bytes(format::format_device_header(&sl.device, color).as_bytes()).await?;
                    current_stream_device = Some(sl.device.clone());
                }
                writer.write_bytes(sl.line.as_bytes()).await?;
                writer.write_bytes(b"\n").await?;
            }
            ExecuteEvent::StreamEnd(_) => current_stream_device = None,
            ExecuteEvent::Error(e) => {
                let msg = match e.code.as_str() {
                    "policy_denied" => format!("Denied: {}\n", e.message),
                    "rate_limited" => format!("Rate limited: {}\n", e.message),
                    _ => format!("Error: {}\n", e.message),
                };
                writer.write_bytes(msg.as_bytes()).await?;
            }
        }
    }

    Ok(CommandAction::Continue)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quit_abbreviations() {
        for yes in ["q", "qu", "quit", "QUIT", "ex", "exi", "exit"] {
            assert!(is_quit(yes), "{yes}");
        }
        for no in ["", "e", "quits", "exits", "show"] {
            assert!(!is_quit(no), "{no}");
        }
    }
}
