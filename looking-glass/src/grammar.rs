use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::Deserialize;

use crate::command::{is_valid_interface_name, parse_asn, AddressFamily, Command, ParseError, Resource, Verb};

const GRAMMAR_YAML: &str = include_str!("../config/grammar.yml");

static GRAMMAR: OnceLock<GrammarFile> = OnceLock::new();

fn grammar() -> &'static GrammarFile {
    GRAMMAR.get_or_init(|| {
        serde_yaml::from_str(GRAMMAR_YAML)
            .expect("grammar.yml is invalid (should have been caught by build.rs)")
    })
}

// --- YAML schema types ---

#[derive(Debug, Deserialize)]
pub struct GrammarFile {
    pub commands: BTreeMap<String, GrammarNode>,
}

#[derive(Debug, Deserialize)]
pub struct GrammarNode {
    pub help: Option<String>,
    #[serde(default)]
    pub children: Option<BTreeMap<String, GrammarNode>>,
    pub command: Option<CommandTemplate>,
    pub builtin: Option<String>,
    #[serde(default)]
    #[allow(dead_code)] // documentation-only field; not used by the tree walker
    pub optional: bool,
    /// Display name for argument nodes (e.g. "<name>", "<address>")
    pub name: Option<String>,
    /// What an argument node accepts; `None` accepts any token.
    pub accepts: Option<ArgKind>,
}

/// The kind of value an argument node accepts. A node with several argument
/// children (keys starting with `_`) gives each one a kind; a token goes to the
/// most specific kind that accepts it, so `64496` is an ASN even though it is
/// also a well-formed port name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArgKind {
    /// `64496`, `AS64496`, `asn64496`. Declared first: most specific.
    Asn,
    /// A port name such as `Ethernet5/1` or `1/1/c1/1`.
    Interface,
}

impl ArgKind {
    fn accepts(self, token: &str) -> bool {
        match self {
            ArgKind::Asn => parse_asn(token).is_some(),
            ArgKind::Interface => is_valid_interface_name(token),
        }
    }
}

/// Argument children are keyed `_arg`, `_asn`, `_port`, ...; keywords are not.
fn is_arg_key(key: &str) -> bool {
    key.starts_with('_')
}

/// The argument child of `children` that takes `token`: the most specific
/// kind that accepts it (an untyped slot takes anything, last).
fn arg_child<'a>(children: &'a BTreeMap<String, GrammarNode>, token: &str) -> Option<&'a GrammarNode> {
    children
        .iter()
        .filter(|(k, _)| is_arg_key(k))
        .map(|(_, n)| n)
        .filter(|n| n.accepts.is_none_or(|kind| kind.accepts(token)))
        .min_by_key(|n| n.accepts.map_or(u8::MAX, |kind| kind as u8))
}

/// Display names of `children`'s argument slots, for error messages.
fn arg_names(children: &BTreeMap<String, GrammarNode>) -> Vec<String> {
    children
        .iter()
        .filter(|(k, _)| is_arg_key(k))
        .map(|(_, n)| n.name.clone().unwrap_or_else(|| "<value>".to_string()))
        .collect()
}

#[derive(Debug, Deserialize)]
pub struct CommandTemplate {
    pub verb: Verb,
    pub resource: Resource,
    pub target: Option<String>,
    #[serde(default)]
    pub address_family: Option<AddressFamily>,
    #[serde(default)]
    pub filter_asn: Option<String>,
    #[serde(default)]
    pub filter_vlan: Option<String>,
}

// --- Completion ---

#[derive(Debug, Clone)]
pub struct Completion {
    pub keyword: String,
    pub help: String,
}

/// Get completions for the current input state.
///
/// `tokens` — fully entered words (followed by a space).
/// `partial` — the incomplete word being typed (empty if cursor follows a space).
pub fn get_completions(tokens: &[&str], partial: &str) -> Vec<Completion> {
    let g = grammar();
    let candidates = resolve_completions(&g.commands, tokens, false);
    filter_candidates(&candidates, partial)
}

/// Attempt tab-completion. Returns the suffix to append, or None if ambiguous.
pub fn tab_complete(tokens: &[&str], partial: &str) -> Option<String> {
    let candidates = get_completions(tokens, partial);
    let real: Vec<&Completion> = candidates
        .iter()
        .filter(|c| !c.keyword.starts_with('<'))
        .collect();
    if real.len() == 1 {
        let full = &real[0].keyword;
        if full.len() > partial.len() {
            Some(format!("{} ", &full[partial.len()..]))
        } else {
            Some(" ".to_string())
        }
    } else {
        None
    }
}

fn filter_candidates(candidates: &[(String, String)], partial: &str) -> Vec<Completion> {
    let lower = partial.to_lowercase();
    candidates
        .iter()
        .filter(|(k, _)| partial.is_empty() || k.starts_with('<') || k.starts_with(&lower))
        .map(|(k, h)| Completion {
            keyword: k.clone(),
            help: h.clone(),
        })
        .collect()
}

/// Walk `tokens` through the grammar tree and return completions at the landing position.
fn resolve_completions(
    children: &BTreeMap<String, GrammarNode>,
    tokens: &[&str],
    parent_has_command: bool,
) -> Vec<(String, String)> {
    if tokens.is_empty() {
        let mut result = node_completion_list(children);
        if parent_has_command {
            result.push(("<cr>".to_string(), "Execute command".to_string()));
        }
        return result;
    }

    let keywords: Vec<&str> = children
        .keys()
        .filter(|k| !is_arg_key(k))
        .map(|k| k.as_str())
        .collect();

    // A keyword first, else the argument slot that takes the word, as in walk_parse.
    let node = match try_abbrev(tokens[0], &keywords) {
        Some(matched) => &children[matched],
        None => match arg_child(children, tokens[0]) {
            Some(node) => node,
            None => return vec![],
        },
    };
    match node.children {
        Some(ref ch) => resolve_completions(ch, &tokens[1..], node.command.is_some()),
        None => vec![("<cr>".to_string(), "Execute command".to_string())],
    }
}

/// Build the list of completion candidates from a children map.
fn node_completion_list(children: &BTreeMap<String, GrammarNode>) -> Vec<(String, String)> {
    let mut result = Vec::new();
    for (key, node) in children {
        if is_arg_key(key) {
            let display = node.name.as_deref().unwrap_or("<value>");
            let help = node.help.as_deref().unwrap_or("");
            result.push((display.to_string(), help.to_string()));
        } else {
            let help = node.help.as_deref().unwrap_or("");
            result.push((key.clone(), help.to_string()));
        }
    }
    result
}

// --- Parsing ---

/// Parse user input into a structured Command using the grammar tree.
///
/// Device targeting: Use `@device` anywhere in the command to target a specific
/// device (e.g., `show interface @cr1.sjc01.transit`). Without `@device`, the
/// command fans out to all configured devices.
pub fn parse_command(input: &str) -> Result<Command, ParseError> {
    let input = input.trim();
    if input.is_empty() {
        return Err(ParseError::Empty);
    }
    if input == "?" {
        return Ok(Command {
            verb: Verb::Show,
            resource: Resource::Help,
            target: None,
            device: None,
            address_family: AddressFamily::IPv4,
            filter_asn: None,
            filter_vlan: None,
        });
    }

    // Extract @device targeting (can appear anywhere in the command)
    let (clean_input, device) = extract_device_target(input);

    let g = grammar();
    let tokens: Vec<&str> = clean_input.split_whitespace().collect();
    let mut command = walk_parse(&g.commands, &tokens, None)?;
    command.device = device;
    Ok(command)
}

/// A grammar `builtin:` node matched by [`parse_builtin`]: a command the
/// frontend implements itself (quit, terminal settings) rather than one that
/// becomes a [`Command`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Builtin {
    pub name: String,
    /// The `_arg` value captured on the way to the builtin, if any.
    pub arg: Option<String>,
}

/// Resolve `input` (with IOS-style abbreviations) to a `builtin:` grammar
/// node. Returns `None` for anything that is not a builtin, including inputs
/// that fail to parse, so callers can fall through to [`parse_command`] and
/// its error reporting.
pub fn parse_builtin(input: &str) -> Option<Builtin> {
    let tokens: Vec<&str> = input.split_whitespace().collect();
    let mut children = &grammar().commands;
    let mut arg: Option<&str> = None;
    for (i, token) in tokens.iter().enumerate() {
        let keywords: Vec<&str> = children
            .keys()
            .map(String::as_str)
            .filter(|k| !is_arg_key(k))
            .collect();
        let node = match try_abbrev(token, &keywords) {
            Some(k) => &children[k],
            None => {
                arg = Some(token);
                arg_child(children, token)?
            }
        };
        if i + 1 == tokens.len() {
            return node.builtin.as_ref().map(|name| Builtin {
                name: name.clone(),
                arg: arg.map(str::to_string),
            });
        }
        children = node.children.as_ref()?;
    }
    None
}

/// Extract `@device` from input, returning (remaining_input, Option<device_name>).
///
/// Examples:
/// - `show interfaces @cr1.sjc01.transit` → (`show interfaces`, Some("cr1.sjc01.transit"))
/// - `@switch01 show bgp summary` → (`show bgp summary`, Some("switch01"))
/// - `show interfaces` → (`show interfaces`, None)
fn extract_device_target(input: &str) -> (String, Option<String>) {
    let mut device: Option<String> = None;
    let mut remaining = Vec::new();

    for token in input.split_whitespace() {
        if let Some(dev) = token.strip_prefix('@') {
            if !dev.is_empty() && device.is_none() {
                device = Some(dev.to_string());
            }
            // Skip this token from the remaining input
        } else {
            remaining.push(token);
        }
    }

    (remaining.join(" "), device)
}

fn walk_parse(
    children: &BTreeMap<String, GrammarNode>,
    tokens: &[&str],
    captured_arg: Option<&str>,
) -> Result<Command, ParseError> {
    if tokens.is_empty() {
        return Err(ParseError::MissingArgument("command"));
    }

    let token = tokens[0];
    let rest = &tokens[1..];

    // Collect keyword children (everything except argument slots)
    let keyword_entries: Vec<(&str, &GrammarNode)> = children
        .iter()
        .filter(|(k, _)| !is_arg_key(k))
        .map(|(k, v)| (k.as_str(), v))
        .collect();
    let keywords: Vec<&str> = keyword_entries.iter().map(|(k, _)| *k).collect();

    match abbrev(token, &keywords) {
        Ok(matched) => {
            let node = keyword_entries
                .iter()
                .find(|(k, _)| *k == matched)
                .unwrap()
                .1;
            resolve_node(node, rest, captured_arg)
        }
        Err(e) => {
            // No keyword match — try the argument slots
            if let Some(arg_node) = arg_child(children, token) {
                resolve_node(arg_node, rest, Some(token))
            } else if matches!(e, ParseError::UnknownCommand(_)) && !arg_names(children).is_empty() {
                Err(ParseError::InvalidArgument(token.to_string(), arg_names(children).join(" or ")))
            } else {
                Err(e)
            }
        }
    }
}

/// After matching a node, either return its command or descend into children.
fn resolve_node(
    node: &GrammarNode,
    rest: &[&str],
    captured_arg: Option<&str>,
) -> Result<Command, ParseError> {
    if rest.is_empty() {
        // All tokens consumed — try to produce a command from this node
        if let Some(ref tpl) = node.command {
            build_command(tpl, captured_arg)
        } else if node.builtin.is_some() {
            Err(ParseError::UnknownCommand(
                node.builtin.as_deref().unwrap_or("builtin").to_string(),
            ))
        } else {
            Err(ParseError::MissingArgument("subcommand"))
        }
    } else if let Some(ref ch) = node.children {
        walk_parse(ch, rest, captured_arg)
    } else {
        // Leaf node but extra tokens remain
        Err(ParseError::UnknownCommand(rest[0].to_string()))
    }
}

fn build_command(tpl: &CommandTemplate, captured_arg: Option<&str>) -> Result<Command, ParseError> {
    let target = match tpl.target.as_deref() {
        Some("$arg") => captured_arg.map(|s| s.to_string()),
        Some(other) => Some(other.to_string()),
        None => None,
    };

    let filter_asn = match tpl.filter_asn.as_deref() {
        Some("$arg") => captured_arg.and_then(parse_asn),
        _ => None,
    };

    let filter_vlan = match tpl.filter_vlan.as_deref() {
        Some("$arg") => captured_arg.map(|s| s.to_string()),
        _ => None,
    };

    Ok(Command {
        verb: tpl.verb,
        resource: tpl.resource,
        target,
        device: None,
        address_family: tpl.address_family.unwrap_or_default(),
        filter_asn,
        filter_vlan,
    })
}

// --- Abbreviation helpers ---

fn try_abbrev<'a>(input: &str, candidates: &[&'a str]) -> Option<&'a str> {
    let lower = input.to_lowercase();
    for &c in candidates {
        if c == lower {
            return Some(c);
        }
    }
    let matches: Vec<&str> = candidates
        .iter()
        .copied()
        .filter(|c| c.starts_with(&lower) || lower.starts_with(c))
        .collect();
    if matches.len() == 1 {
        Some(matches[0])
    } else {
        None
    }
}

fn abbrev<'a>(input: &str, candidates: &[&'a str]) -> Result<&'a str, ParseError> {
    let lower = input.to_lowercase();
    for &c in candidates {
        if c == lower {
            return Ok(c);
        }
    }
    let matches: Vec<&str> = candidates
        .iter()
        .copied()
        .filter(|c| c.starts_with(&lower) || lower.starts_with(c))
        .collect();
    match matches.len() {
        1 => Ok(matches[0]),
        0 => Err(ParseError::UnknownCommand(input.to_string())),
        _ => Err(ParseError::AmbiguousCommand(
            input.to_string(),
            matches.iter().map(|s| s.to_string()).collect(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_builtin_terminal_length() {
        for input in ["terminal length 0", "term len 40", "te l auto"] {
            let b = parse_builtin(input).unwrap_or_else(|| panic!("no builtin for {input}"));
            assert_eq!(b.name, "terminal_length", "input: {input}");
        }
        assert_eq!(parse_builtin("term len 40").unwrap().arg.as_deref(), Some("40"));
        assert_eq!(parse_builtin("quit").unwrap().name, "quit");
        // Incomplete builtins and ordinary commands are not builtins.
        assert_eq!(parse_builtin("terminal length"), None);
        assert_eq!(parse_builtin("show interfaces"), None);
        assert_eq!(parse_builtin(""), None);
    }

    #[test]
    fn test_grammar_loads() {
        let g = grammar();
        assert!(g.commands.contains_key("show"));
        assert!(g.commands.contains_key("ping"));
    }

    // --- Parser tests (same as command.rs had) ---

    #[test]
    fn test_parse_show_interfaces_status() {
        let command = parse_command("show interfaces status").unwrap();
        assert_eq!(command.verb, Verb::Show);
        assert_eq!(command.resource, Resource::InterfacesStatus);
        assert!(command.target.is_none());
    }

    #[test]
    fn test_parse_show_interfaces_filter_asn() {
        let command = parse_command("show interfaces 64496").unwrap();
        assert_eq!(command.resource, Resource::InterfacesStatus);
        assert_eq!(command.filter_asn, Some(64496));
        assert!(command.target.is_none());
    }

    #[test]
    fn test_parse_show_interfaces_filter_asn_prefixed() {
        for input in ["show interfaces AS64496", "show interfaces asn64496"] {
            let command = parse_command(input).unwrap();
            assert_eq!(command.resource, Resource::InterfacesStatus);
            assert_eq!(command.filter_asn, Some(64496), "input: {input}");
        }
    }

    #[test]
    fn test_parse_show_participant_detail_prefixed() {
        for input in ["show participants 64496", "show participants AS64496", "show participants asn64496"] {
            let command = parse_command(input).unwrap();
            assert_eq!(command.resource, Resource::ParticipantDetail, "input: {input}");
        }
    }

    #[test]
    fn test_parse_show_vlans() {
        assert_eq!(parse_command("show vlans").unwrap().resource, Resource::PeeringVlans);
        assert_eq!(parse_command("sh vlan").unwrap().resource, Resource::PeeringVlans);
    }

    #[test]
    fn test_parse_show_ix_ip_assignments() {
        let command = parse_command("show ix-ip-assignments").unwrap();
        assert_eq!(command.resource, Resource::IxIpAssignments);
        assert_eq!(command.filter_asn, None);

        let command = parse_command("show ix-ip-assignments 64496").unwrap();
        assert_eq!(command.resource, Resource::IxIpAssignments);
        assert_eq!(command.filter_asn, Some(64496));
    }

    #[test]
    fn test_parse_show_discovered_neighbors() {
        let command = parse_command("show discovered-neighbors").unwrap();
        assert_eq!(command.resource, Resource::DiscoveredNeighbors);

        let command = parse_command("show discovered-neighbors AS64496").unwrap();
        assert_eq!(command.resource, Resource::DiscoveredNeighbors);
        assert_eq!(command.filter_asn, Some(64496));
    }

    #[test]
    fn test_parse_show_lan_events() {
        // Bare list.
        let c = parse_command("show lan-events").unwrap();
        assert_eq!(c.resource, Resource::NdEvents);
        assert_eq!(c.filter_asn, None);
        assert!(c.target.is_none());

        // ASN filter (bare positional, like discovered-neighbors).
        let c = parse_command("show lan-events AS64496").unwrap();
        assert_eq!(c.resource, Resource::NdEvents);
        assert_eq!(c.filter_asn, Some(64496));

        // IP filter.
        let c = parse_command("show lan-events ip 198.51.100.1").unwrap();
        assert_eq!(c.resource, Resource::NdEvents);
        assert_eq!(c.target.as_deref(), Some("198.51.100.1"));

        // Detail by id.
        let c = parse_command("show lan-events detail 550e8400-e29b-41d4-a716-446655440000").unwrap();
        assert_eq!(c.resource, Resource::NdEventDetail);
        assert_eq!(c.target.as_deref(), Some("550e8400-e29b-41d4-a716-446655440000"));

        // Evidence listing.
        let c = parse_command("show lan-events evidence").unwrap();
        assert_eq!(c.resource, Resource::NdEvidence);
    }

    #[test]
    fn test_parse_show_optics() {
        let command = parse_command("show optics").unwrap();
        assert_eq!(command.resource, Resource::Optics);

        let command = parse_command("show optics 64496").unwrap();
        assert_eq!(command.resource, Resource::Optics);
        assert_eq!(command.filter_asn, Some(64496));
    }

    #[test]
    fn test_parse_ping() {
        let command = parse_command("ping 192.0.2.1").unwrap();
        assert_eq!(command.verb, Verb::Ping);
        assert_eq!(command.target.as_deref(), Some("192.0.2.1"));
    }

    #[test]
    fn test_parse_help() {
        let command = parse_command("help").unwrap();
        assert_eq!(command.resource, Resource::Help);
    }

    #[test]
    fn test_parse_empty() {
        assert!(matches!(parse_command(""), Err(ParseError::Empty)));
        assert!(matches!(parse_command("   "), Err(ParseError::Empty)));
    }

    #[test]
    fn test_parse_unknown() {
        assert!(matches!(
            parse_command("configure terminal"),
            Err(ParseError::UnknownCommand(_))
        ));
    }

    #[test]
    fn test_parse_lldp_neighbors() {
        for input in ["show lldp", "show lldp neighbors", "sh lldp nei", "show lldp neighbors @switch02.sfo02"] {
            assert_eq!(parse_command(input).unwrap().resource, Resource::LldpNeighbors, "{input}");
        }
    }

    #[test]
    fn interface_takes_an_asn_or_a_port() {
        for input in ["show interface", "show interface status", "show interfaces status", "sh int st"] {
            let c = parse_command(input).unwrap();
            assert_eq!((c.resource, c.filter_asn, c.target), (Resource::InterfacesStatus, None, None), "{input}");
        }
        for input in ["show interface 64496", "show interface AS64496", "sh int asn64496"] {
            let c = parse_command(input).unwrap();
            assert_eq!((c.resource, c.filter_asn), (Resource::InterfacesStatus, Some(64496)), "{input}");
        }
        for (input, port) in [("show interface Ethernet5/1", "Ethernet5/1"), ("sh int 1/1/c1/1 @cr1.sjc01", "1/1/c1/1")] {
            let c = parse_command(input).unwrap();
            assert_eq!((c.resource, c.target.as_deref()), (Resource::InterfaceDetail, Some(port)), "{input}");
        }
        assert_eq!(parse_command("sh int 1/1/c1/1 @cr1.sjc01").unwrap().device.as_deref(), Some("cr1.sjc01"));
    }

    #[test]
    fn optics_takes_an_asn_or_a_port() {
        let c = parse_command("show optics 64496").unwrap();
        assert_eq!((c.resource, c.filter_asn), (Resource::Optics, Some(64496)));
        let c = parse_command("show optics Et5/1").unwrap();
        assert_eq!((c.resource, c.target.as_deref()), (Resource::OpticsDetail, Some("Et5/1")));
        assert_eq!(parse_command("show optics inventory").unwrap().resource, Resource::OpticsInventory);
    }

    #[test]
    fn an_argument_no_slot_accepts_is_an_error_not_ignored() {
        for (input, expected) in [
            ("show interface Et5/1;reload", "<asn> or <port>"),
            ("show participants example", "<asn>"),
            ("show discovered-neighbors nope", "<asn>"),
        ] {
            match parse_command(input) {
                Err(ParseError::InvalidArgument(_, e)) => assert_eq!(e, expected, "{input}"),
                other => panic!("{input}: expected InvalidArgument, got {other:?}"),
            }
        }
    }

    #[test]
    fn completions_list_every_argument_slot() {
        let c: Vec<String> = get_completions(&["show", "interface"], "").into_iter().map(|c| c.keyword).collect();
        for want in ["status", "<asn>", "<port>", "<cr>"] {
            assert!(c.iter().any(|k| k == want), "missing {want} in {c:?}");
        }
    }

    #[test]
    fn completions_continue_past_an_argument() {
        let keywords = |tokens: &[&str], partial| -> Vec<String> {
            get_completions(tokens, partial).into_iter().map(|c| c.keyword).collect()
        };
        assert_eq!(keywords(&["show", "bgp", "routes", "64496"], ""), ["filtered", "<cr>"]);
        assert_eq!(keywords(&["sh", "bgp", "ro", "AS64496"], "f"), ["filtered", "<cr>"]);
        assert_eq!(keywords(&["show", "route", "192.0.2.0/24"], ""), ["detail", "<cr>"]);
        assert_eq!(keywords(&["show", "health", "64496"], ""), ["<cr>"]);
        assert!(keywords(&["show", "bgp", "routes", "not-an-asn"], "").is_empty());
        assert_eq!(tab_complete(&["show", "bgp", "routes", "64496"], "fil").as_deref(), Some("tered "));
    }

    // --- Abbreviation tests ---

    #[test]
    fn test_abbrev_sh_int_st() {
        let command = parse_command("sh int st").unwrap();
        assert_eq!(command.resource, Resource::InterfacesStatus);
    }

    #[test]
    fn test_abbrev_sh_int() {
        let command = parse_command("sh int").unwrap();
        assert_eq!(command.resource, Resource::InterfacesStatus);
    }

    #[test]
    fn test_abbrev_sh_int_asn() {
        let command = parse_command("sh int 64496").unwrap();
        assert_eq!(command.resource, Resource::InterfacesStatus);
        assert_eq!(command.filter_asn, Some(64496));
    }

    #[test]
    fn test_abbrev_sh_l() {
        // "sh l" alone is ambiguous now (lldp vs lan-events); two letters suffice.
        let command = parse_command("sh ll").unwrap();
        assert_eq!(command.resource, Resource::LldpNeighbors);
    }

    #[test]
    fn test_abbrev_pi() {
        let command = parse_command("pi 192.0.2.1").unwrap();
        assert_eq!(command.verb, Verb::Ping);
    }

    #[test]
    fn test_abbrev_tr() {
        let command = parse_command("tr 192.0.2.1").unwrap();
        assert_eq!(command.verb, Verb::Traceroute);
    }

    #[test]
    fn probes_run_on_lg_host_unless_device_targeted() {
        assert!(parse_command("traceroute 192.0.2.1").unwrap().runs_on_lg_host());
        assert!(parse_command("ping 192.0.2.1").unwrap().runs_on_lg_host());
        assert!(!parse_command("traceroute 192.0.2.1 @switch01").unwrap().runs_on_lg_host());
        assert!(!parse_command("ping 192.0.2.1 @switch01").unwrap().runs_on_lg_host());
        assert!(!parse_command("show lldp").unwrap().runs_on_lg_host());
    }

    #[test]
    fn test_abbrev_ambiguous_lo() {
        // "lo" is ambiguous between login and logout.
        assert!(matches!(
            parse_command("lo"),
            Err(ParseError::AmbiguousCommand(_, _))
        ));
    }

    // --- Completion tests ---

    #[test]
    fn test_empty_input_shows_verbs() {
        let c = get_completions(&[], "");
        assert!(c.iter().any(|x| x.keyword == "show"));
        assert!(c.iter().any(|x| x.keyword == "ping"));
        assert!(c.iter().any(|x| x.keyword == "quit"));
    }

    #[test]
    fn test_partial_verb() {
        let c = get_completions(&[], "sh");
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].keyword, "show");
    }

    #[test]
    fn test_show_completions() {
        let c = get_completions(&["show"], "");
        assert!(c.iter().any(|x| x.keyword == "interface"));
        assert!(c.iter().any(|x| x.keyword == "lldp"));
    }

    #[test]
    fn test_show_int_completions() {
        let c = get_completions(&["show"], "int");
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].keyword, "interface");
    }

    #[test]
    fn test_show_interface_completions() {
        let c = get_completions(&["show", "interface"], "");
        assert!(c.iter().any(|x| x.keyword == "status"));
        assert!(c.iter().any(|x| x.keyword == "<cr>"));
    }

    #[test]
    fn test_tab_complete_unambiguous() {
        let result = tab_complete(&["show"], "int");
        assert_eq!(result, Some("erface ".to_string()));
    }

    #[test]
    fn test_tab_complete_ambiguous() {
        // "lo" is ambiguous between login and logout, so no unique completion.
        let result = tab_complete(&[], "lo");
        assert!(result.is_none());
    }

    // --- Device targeting tests ---

    #[test]
    fn test_device_target_suffix() {
        let command = parse_command("show interfaces @cr1.sjc01.transit").unwrap();
        assert_eq!(command.resource, Resource::InterfacesStatus);
        assert_eq!(command.device.as_deref(), Some("cr1.sjc01.transit"));
    }

    #[test]
    fn test_device_target_prefix() {
        let command = parse_command("@switch01 show lldp").unwrap();
        assert_eq!(command.resource, Resource::LldpNeighbors);
        assert_eq!(command.device.as_deref(), Some("switch01"));
    }

    #[test]
    fn test_device_target_middle() {
        let command = parse_command("show @mydevice interfaces").unwrap();
        assert_eq!(command.resource, Resource::InterfacesStatus);
        assert_eq!(command.device.as_deref(), Some("mydevice"));
    }

    #[test]
    fn test_no_device_target() {
        let command = parse_command("show interfaces").unwrap();
        assert_eq!(command.resource, Resource::InterfacesStatus);
        assert!(command.device.is_none());
    }

    #[test]
    fn test_device_target_with_filter() {
        let command = parse_command("show interfaces 64496 @switch01").unwrap();
        assert_eq!(command.resource, Resource::InterfacesStatus);
        assert_eq!(command.filter_asn, Some(64496));
        assert_eq!(command.device.as_deref(), Some("switch01"));
    }

    #[test]
    fn test_extract_device_target() {
        let (rest, dev) = extract_device_target("show interfaces @foo");
        assert_eq!(rest, "show interfaces");
        assert_eq!(dev.as_deref(), Some("foo"));

        let (rest, dev) = extract_device_target("@bar ping 192.0.2.1");
        assert_eq!(rest, "ping 192.0.2.1");
        assert_eq!(dev.as_deref(), Some("bar"));

        let (rest, dev) = extract_device_target("show interfaces");
        assert_eq!(rest, "show interfaces");
        assert!(dev.is_none());

        // Empty @ is ignored
        let (rest, dev) = extract_device_target("show @ interfaces");
        assert_eq!(rest, "show interfaces");
        assert!(dev.is_none());
    }
}
