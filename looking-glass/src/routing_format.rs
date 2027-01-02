//! Text rendering of routing answers and health reports. Communities are
//! shown by their meaning here, with the number as an aside; the structured
//! answers (REST, RPC) keep them numeric.

use std::fmt::Write;

use chrono::{DateTime, Utc};
use owo_colors::OwoColorize;

use lg_types::routing::{
    BgpRoutes, BgpSession, BgpSessions, CheckStatus, HealthReport, ParityStatus, Route, RouteLookup, RouteState,
    SessionView, SourceStatus,
};

use crate::format::{table, ColorMode};

fn paint(s: &str, mode: ColorMode, f: impl Fn(&str) -> String) -> String {
    if mode == ColorMode::Plain {
        s.to_string()
    } else {
        f(s)
    }
}

fn red(s: &str, mode: ColorMode) -> String {
    paint(s, mode, |s| s.red().to_string())
}

fn yellow(s: &str, mode: ColorMode) -> String {
    paint(s, mode, |s| s.yellow().to_string())
}

fn green(s: &str, mode: ColorMode) -> String {
    paint(s, mode, |s| s.green().to_string())
}

fn dim(s: &str, mode: ColorMode) -> String {
    paint(s, mode, |s| s.dimmed().to_string())
}

/// "3d4h", "5h12m", "42s".
pub fn human_duration(secs: u64) -> String {
    let (d, h, m) = (secs / 86400, secs % 86400 / 3600, secs % 3600 / 60);
    match (d, h, m) {
        (0, 0, 0) => format!("{secs}s"),
        (0, 0, m) => format!("{m}m"),
        (0, h, m) => format!("{h}h{m}m"),
        (d, h, _) => format!("{d}d{h}h"),
    }
}

/// The freshness footer: each source's last refresh, and a warning for any
/// source that is missing or failed (R2).
pub fn render_sources(sources: &[SourceStatus], now: DateTime<Utc>, mode: ColorMode) -> String {
    if sources.is_empty() {
        return String::new();
    }
    let mut fresh = Vec::new();
    let mut out = String::new();
    for s in sources {
        match (s.ok, s.last_refresh) {
            (true, Some(t)) => {
                let age = (now - t).num_seconds().max(0) as u64;
                fresh.push(format!("{} {} ({} ago)", s.id, t.format("%H:%M:%S UTC"), human_duration(age)));
            }
            _ => {
                let why = match s.state.as_str() {
                    "MISSING" => "not in Alice".to_string(),
                    "ERROR" => "its last refresh failed".to_string(),
                    _ if s.last_refresh.is_none() => "no data loaded yet".to_string(),
                    state => format!("data incomplete or not loaded ({state})"),
                };
                let when = s.last_refresh.map(|t| format!("; last refresh {}", t.format("%H:%M:%S UTC"))).unwrap_or_default();
                let _ = writeln!(out, "{}", yellow(&format!("Warning: {}: {why}{when}.", s.id), mode));
            }
        }
    }
    if !fresh.is_empty() {
        let _ = writeln!(out, "{}", dim(&format!("Data as of: {}", fresh.join(", ")), mode));
    }
    out
}

fn ids(sources: &[SourceStatus]) -> String {
    sources.iter().map(|s| s.id.as_str()).collect::<Vec<_>>().join(", ")
}

fn as_path(r: &Route) -> String {
    r.as_path.iter().map(u32::to_string).collect::<Vec<_>>().join(" ")
}

fn peer(r: &Route) -> String {
    if r.neighbor_description.is_empty() {
        format!("AS{}", r.neighbor_asn)
    } else {
        format!("AS{} {}", r.neighbor_asn, r.neighbor_description)
    }
}

fn state_cell(r: &Route, mode: ColorMode) -> String {
    match r.state {
        RouteState::Imported => green("accepted", mode),
        RouteState::Filtered if r.reject_reasons.is_empty() => red("filtered", mode),
        RouteState::Filtered => red(&format!("filtered: {}", r.reject_reasons.join("; ")), mode),
    }
}

fn rpki_cell(r: &Route, mode: ColorMode) -> String {
    match r.rpki.as_deref() {
        Some("valid") => green("valid", mode),
        Some("invalid") => red("invalid", mode),
        Some(other) => other.to_string(),
        None => "-".to_string(),
    }
}

fn community_lines(
    label: &str,
    communities: &[String],
    names: &std::collections::BTreeMap<String, String>,
    out: &mut String,
) {
    if communities.is_empty() {
        return;
    }
    let _ = writeln!(out, "  {label}:");
    for c in communities {
        match names.get(c) {
            Some(name) => {
                let _ = writeln!(out, "    {name} ({c})");
            }
            None => {
                let _ = writeln!(out, "    {c}");
            }
        }
    }
}

fn route_detail(r: &Route, names: &std::collections::BTreeMap<String, String>, mode: ColorMode, out: &mut String) {
    let _ = writeln!(out, "{} via {} ({}) on {} — {}", r.network, peer(r), r.neighbor_address, r.source, state_cell(r, mode));
    let _ = writeln!(out, "  AS path:    {}", as_path(r));
    let _ = writeln!(out, "  Next hop:   {}", r.next_hop);
    let _ = writeln!(out, "  Origin:     {}   Local pref: {}   MED: {}", r.origin, r.local_pref, r.med);
    let _ = writeln!(out, "  RPKI:       {}", rpki_cell(r, mode));
    community_lines("Communities", &r.communities, names, out);
    community_lines("Large communities", &r.large_communities, names, out);
    if !r.ext_communities.is_empty() {
        let _ = writeln!(out, "  Extended communities: {}", r.ext_communities.join(" "));
    }
    out.push('\n');
}

pub fn render_route_lookup(l: &RouteLookup, mode: ColorMode) -> String {
    let mut out = String::new();
    if l.routes.is_empty() {
        let _ = writeln!(out, "No route covers {} on {}.", l.query, ids(&l.sources));
    } else if l.detail {
        for r in &l.routes {
            route_detail(r, &l.community_names, mode, &mut out);
        }
    } else {
        let _ = writeln!(out, "Routes covering {}, most specific first:", l.query);
        let rows = l.routes.iter().map(|r| {
            vec![r.network.clone(), r.source.clone(), peer(r), as_path(r), r.next_hop.clone(), rpki_cell(r, mode), state_cell(r, mode)]
        });
        out.push_str(&table(&["Prefix", "Source", "Peer", "AS path", "Next hop", "RPKI", "State"], rows, mode));
    }
    if l.total > l.routes.len() {
        let _ = writeln!(out, "Showing {} of {} routes.", l.routes.len(), l.total);
    }
    out.push_str(&render_sources(&l.sources, Utc::now(), mode));
    out
}

fn session_state(s: &BgpSession, mode: ColorMode) -> String {
    if s.up {
        green(&s.state, mode)
    } else {
        red(&s.state, mode)
    }
}

fn sessions_table(sessions: &[BgpSession], with_asn: bool, mode: ColorMode) -> String {
    let mut headers = vec!["Source"];
    if with_asn {
        headers.push("ASN");
    }
    headers.extend(["Neighbor", "State", "Uptime", "Received", "Accepted", "Filtered", "Description"]);
    let rows = sessions.iter().map(|s| {
        let mut row = vec![s.source.clone()];
        if with_asn {
            row.push(format!("AS{}", s.asn));
        }
        row.extend([
            s.address.clone(),
            session_state(s, mode),
            if s.up { human_duration(s.uptime_secs) } else { "-".into() },
            s.received.to_string(),
            s.accepted.to_string(),
            s.filtered.to_string(),
            if s.last_error.is_empty() { s.description.clone() } else { format!("{} ({})", s.description, s.last_error) },
        ]);
        row
    });
    table(&headers, rows, mode)
}

fn parity_label(status: ParityStatus, mode: ColorMode) -> String {
    match status {
        ParityStatus::Ok => green("both route servers agree", mode),
        ParityStatus::PrefixMismatch => yellow("received counts differ between route servers", mode),
        ParityStatus::RedundancyBroken => red("sessions differ between route servers", mode),
        ParityStatus::NotPeered => yellow("not peered with any route server", mode),
    }
}

pub fn render_bgp_sessions(s: &BgpSessions, mode: ColorMode) -> String {
    let mut out = String::new();
    match s.view {
        SessionView::Asn => {
            if let Some(p) = s.parity.first() {
                let who = if p.name.is_empty() { format!("AS{}", p.asn) } else { format!("AS{} {}", p.asn, p.name) };
                let _ = writeln!(out, "{who}: {}", parity_label(p.parity.status, mode));
                for issue in &p.parity.issues {
                    let _ = writeln!(out, "  ! {issue}");
                }
            }
            if s.sessions.is_empty() {
                let _ = writeln!(out, "No BGP sessions on {}.", ids(&s.sources));
            } else {
                out.push_str(&sessions_table(&s.sessions, false, mode));
            }
        }
        SessionView::Down => {
            if s.sessions.is_empty() {
                let _ = writeln!(out, "All route server sessions are up.");
            } else {
                let _ = writeln!(out, "{} route server session(s) not up:", s.sessions.len());
                out.push_str(&sessions_table(&s.sessions, true, mode));
            }
        }
        SessionView::Mismatch => {
            if s.sources.iter().any(|x| !x.ok) {
                let _ = writeln!(out, "Cannot compare the route servers: not all of them have data.");
            } else if s.parity.is_empty() {
                let _ = writeln!(out, "Every participant's sessions agree between the route servers.");
            } else {
                let _ = writeln!(out, "{} network(s) differ between route servers:", s.parity.len());
                for p in &s.parity {
                    let _ = writeln!(out, "AS{} {}: {}", p.asn, p.name, parity_label(p.parity.status, mode));
                    for issue in &p.parity.issues {
                        let _ = writeln!(out, "  ! {issue}");
                    }
                }
                out.push_str(&sessions_table(&s.sessions, true, mode));
            }
        }
    }
    out.push_str(&render_sources(&s.sources, Utc::now(), mode));
    out
}

pub fn render_bgp_routes(r: &BgpRoutes, mode: ColorMode) -> String {
    let mut out = String::new();
    let what = match r.state {
        RouteState::Imported => "accepted",
        RouteState::Filtered => "filtered",
    };
    for s in &r.by_source {
        let _ = writeln!(out, "{}: {} {what} route(s) from AS{}", s.source, s.total, r.asn);
        if s.routes.is_empty() {
            continue;
        }
        let rows = s.routes.iter().map(|x| {
            let mut row = vec![x.network.clone(), x.neighbor_address.clone(), as_path(x), rpki_cell(x, mode)];
            if r.state == RouteState::Filtered {
                row.push(if x.reject_reasons.is_empty() { "-".into() } else { x.reject_reasons.join("; ") });
            }
            row
        });
        let headers: &[&str] = match r.state {
            RouteState::Imported => &["Prefix", "Neighbor", "AS path", "RPKI"],
            RouteState::Filtered => &["Prefix", "Neighbor", "AS path", "RPKI", "Reason"],
        };
        out.push_str(&table(headers, rows, mode));
        if s.total > s.routes.len() {
            let _ = writeln!(out, "Showing the first {} of {}.", s.routes.len(), s.total);
        }
    }
    out.push_str(&render_sources(&r.sources, Utc::now(), mode));
    out
}

fn check_label(status: CheckStatus, mode: ColorMode) -> String {
    match status {
        CheckStatus::Crit => red("CRIT", mode),
        CheckStatus::Warn => yellow("WARN", mode),
        CheckStatus::Ok => green(" OK ", mode),
        CheckStatus::Info => "INFO".to_string(),
        CheckStatus::Hidden => dim(" -- ", mode),
    }
}

pub fn render_health(h: &HealthReport, mode: ColorMode) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Health of AS{} {}", h.asn, h.name);
    for c in &h.checks {
        let _ = writeln!(out, "{}  {:<9} {}", check_label(c.status, mode), c.area, c.summary);
        // Details explain a problem; an OK check keeps to its summary.
        if c.status <= CheckStatus::Warn {
            for d in &c.details {
                let _ = writeln!(out, "                {d}");
            }
        }
    }
    out.push_str(&render_sources(&h.sources, Utc::now(), mode));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn route(network: &str, state: RouteState) -> Route {
        Route {
            network: network.into(),
            source: "rs-a".into(),
            state,
            neighbor_asn: 64501,
            neighbor_address: "203.0.113.10".into(),
            neighbor_description: "Example Peer".into(),
            as_path: vec![64501, 64511],
            next_hop: "203.0.113.10".into(),
            origin: "IGP".into(),
            local_pref: 100,
            med: 0,
            communities: vec!["0:64497".into(), "64511:7".into()],
            large_communities: vec![],
            ext_communities: vec![],
            rpki: Some("valid".into()),
            reject_reasons: if state == RouteState::Filtered { vec!["RPKI Invalid route".into()] } else { vec![] },
        }
    }

    fn src(id: &str, ok: bool, state: &str) -> SourceStatus {
        SourceStatus {
            id: id.into(),
            name: id.into(),
            last_refresh: ok.then(|| "2027-01-01T00:00:00Z".parse().unwrap()),
            state: state.into(),
            ok,
        }
    }

    #[test]
    fn freshness_names_each_source_and_flags_failures() {
        let now: DateTime<Utc> = "2027-01-01T00:03:00Z".parse().unwrap();
        let text = render_sources(&[src("rs-a", true, "READY"), src("rs-b", false, "MISSING")], now, ColorMode::Plain);
        assert!(text.contains("Warning: rs-b: not in Alice."), "{text}");
        assert!(text.contains("Data as of: rs-a 00:00:00 UTC (3m ago)"), "{text}");
    }

    #[test]
    fn no_route_names_the_searched_sources() {
        let l = RouteLookup {
            query: "192.0.2.77".into(),
            routes: vec![],
            total: 0,
            detail: false,
            sources: vec![src("rs-a", true, "READY"), src("rs-b", true, "READY")],
            community_names: BTreeMap::new(),
        };
        assert!(render_route_lookup(&l, ColorMode::Plain).starts_with("No route covers 192.0.2.77 on rs-a, rs-b."));
    }

    #[test]
    fn detail_shows_communities_in_words_with_the_number() {
        let names = BTreeMap::from([("0:64497".to_string(), "Do not announce to AS64497".to_string())]);
        let l = RouteLookup {
            query: "192.0.2.77".into(),
            routes: vec![route("192.0.2.0/24", RouteState::Filtered)],
            total: 1,
            detail: true,
            sources: vec![],
            community_names: names,
        };
        let text = render_route_lookup(&l, ColorMode::Plain);
        assert!(text.contains("    Do not announce to AS64497 (0:64497)\n"), "{text}");
        assert!(text.contains("    64511:7\n"), "unknown communities stay numbers: {text}");
        assert!(text.contains("filtered: RPKI Invalid route"), "{text}");
    }

    #[test]
    fn durations() {
        assert_eq!(human_duration(42), "42s");
        assert_eq!(human_duration(3 * 60), "3m");
        assert_eq!(human_duration(5 * 3600 + 12 * 60), "5h12m");
        assert_eq!(human_duration(3 * 86400 + 4 * 3600), "3d4h");
    }
}
