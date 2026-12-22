//! The demand table, the switch map and the collector's own health.
//!
//! Memory is set at start: the table holds at most `max_entries` (source
//! switch, destination switch, VNI) counters and `max_switches` switch names,
//! both allocated once. A sample that would need a new entry past the cap is
//! dropped and counted. Nothing here keeps a participant's address or MAC.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::Path;

use serde::Deserialize;

use crate::decode::{self, Addr, Skip, Vxlan};

/// The switch map file, written from NetBox by a cron job on the metrics host.
#[derive(Debug, Deserialize)]
pub struct MapFile {
    pub switches: Vec<MapSwitch>,
}

#[derive(Debug, Deserialize)]
pub struct MapSwitch {
    pub name: String,
    /// sFlow agent addresses this switch sends from.
    #[serde(default)]
    pub agents: Vec<String>,
    /// VXLAN tunnel source addresses (VTEPs) this switch owns.
    #[serde(default)]
    pub vteps: Vec<String>,
}

impl MapFile {
    pub fn load(path: &Path) -> Result<MapFile, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        serde_json::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))
    }
}

#[derive(Default, Clone, Copy)]
struct Health {
    datagrams: u64,
    samples: u64,
    counted: u64,
    sequence_gaps: u64,
    sequence_resets: u64,
}

pub struct State {
    max_entries: usize,
    max_switches: usize,
    names: Vec<String>,
    name_index: HashMap<String, u16>,
    health: Vec<Health>,
    agents: HashMap<Addr, u16>,
    vteps: HashMap<[u8; 4], u16>,
    demand: HashMap<(u16, u16, u32), u64>,
    last_sequence: HashMap<(u16, u32), u32>,
    // totals
    datagrams_unknown_agent: u64,
    decode_errors: u64,
    skipped: [u64; Skip::ALL.len()],
    unknown_dst: u64,
    transit: u64,
    unknown_src: u64,
    table_drops: u64,
    map_switches: usize,
    map_loaded_at: f64,
    map_errors: u64,
}

impl State {
    pub fn new(max_entries: usize, max_switches: usize) -> State {
        let max_switches = max_switches.min(u16::MAX as usize);
        State {
            max_entries,
            max_switches,
            names: Vec::with_capacity(max_switches),
            name_index: HashMap::with_capacity(max_switches),
            health: Vec::with_capacity(max_switches),
            agents: HashMap::new(),
            vteps: HashMap::new(),
            demand: HashMap::with_capacity(max_entries),
            last_sequence: HashMap::with_capacity(max_switches * 2),
            datagrams_unknown_agent: 0,
            decode_errors: 0,
            skipped: [0; Skip::ALL.len()],
            unknown_dst: 0,
            transit: 0,
            unknown_src: 0,
            table_drops: 0,
            map_switches: 0,
            map_loaded_at: 0.0,
            map_errors: 0,
        }
    }

    /// A switch name's index. Names are never forgotten, so counters keep
    /// counting across map reloads; past `max_switches`, None.
    fn intern(&mut self, name: &str) -> Option<u16> {
        if let Some(&i) = self.name_index.get(name) {
            return Some(i);
        }
        if self.names.len() >= self.max_switches {
            return None;
        }
        let i = self.names.len() as u16;
        self.names.push(name.to_string());
        self.name_index.insert(name.to_string(), i);
        self.health.push(Health::default());
        Some(i)
    }

    /// Replace the switch map. Bad addresses or too many switches are errors,
    /// and the old map stays.
    pub fn apply_map(&mut self, map: &MapFile, now: f64) -> Result<(), String> {
        let mut agents = HashMap::new();
        let mut vteps = HashMap::new();
        let new_names = map.switches.iter().filter(|s| !self.name_index.contains_key(&s.name)).count();
        if self.names.len() + new_names > self.max_switches {
            return Err(format!("more than {} switches", self.max_switches));
        }
        let mut parsed = Vec::new();
        for s in &map.switches {
            let mut a = Vec::new();
            for addr in &s.agents {
                a.push(addr.parse::<Addr>().map_err(|e| format!("{}: agent {addr}: {e}", s.name))?);
            }
            let mut v = Vec::new();
            for addr in &s.vteps {
                match addr.parse::<Addr>() {
                    Ok(Addr::V4(x)) => v.push(x),
                    _ => return Err(format!("{}: VTEP {addr} is not IPv4", s.name)),
                }
            }
            parsed.push((s.name.as_str(), a, v));
        }
        for (name, a, v) in parsed {
            let i = self.intern(name).expect("checked above");
            for x in a {
                agents.insert(x, i);
            }
            for x in v {
                vteps.insert(x, i);
            }
        }
        self.agents = agents;
        self.vteps = vteps;
        self.map_switches = map.switches.len();
        self.map_loaded_at = now;
        Ok(())
    }

    pub fn map_error(&mut self) {
        self.map_errors += 1;
    }

    /// Count one datagram from the tee.
    pub fn datagram(&mut self, buf: &[u8]) {
        let dg = match decode::datagram(buf) {
            Ok(d) => d,
            Err(_) => {
                self.decode_errors += 1;
                return;
            }
        };
        let Some(&switch) = self.agents.get(&dg.agent) else {
            self.datagrams_unknown_agent += 1;
            return;
        };
        let h = &mut self.health[switch as usize];
        h.datagrams += 1;
        // Datagram sequence numbers run per agent and sub-agent: a jump is
        // datagrams lost anywhere between the switch and here, tee included.
        match self.last_sequence.get_mut(&(switch, dg.sub_agent)) {
            Some(last) => {
                let expected = last.wrapping_add(1);
                if dg.sequence == expected {
                } else if dg.sequence.wrapping_sub(expected) < 1 << 30 {
                    h.sequence_gaps += dg.sequence.wrapping_sub(expected) as u64;
                } else {
                    h.sequence_resets += 1; // restarted, or arrived out of order
                }
                *last = dg.sequence;
            }
            None => {
                if self.last_sequence.len() < self.last_sequence.capacity() {
                    self.last_sequence.insert((switch, dg.sub_agent), dg.sequence);
                }
            }
        }
        dg.for_each_sample(|s| match s {
            Err(_) => self.decode_errors += 1,
            Ok(Err(skip)) => {
                self.health[switch as usize].samples += 1;
                self.skipped[skip.index()] += 1;
            }
            Ok(Ok(v)) => {
                self.health[switch as usize].samples += 1;
                self.count(switch, v);
            }
        });
    }

    fn count(&mut self, switch: u16, v: Vxlan) {
        // Count a frame only where it leaves the backbone: on the switch that
        // owns the outer destination. Each frame then counts once.
        let Some(&dst) = self.vteps.get(&v.outer_dst) else {
            self.unknown_dst += 1;
            return;
        };
        if dst != switch {
            self.transit += 1;
            return;
        }
        let Some(&src) = self.vteps.get(&v.outer_src) else {
            self.unknown_src += 1;
            return;
        };
        let bytes = v.frame_length as u64 * v.sampling_rate as u64;
        let key = (src, dst, v.vni);
        if let Some(c) = self.demand.get_mut(&key) {
            *c = c.wrapping_add(bytes);
        } else if self.demand.len() < self.max_entries {
            self.demand.insert(key, bytes);
        } else {
            self.table_drops += 1;
            return;
        }
        self.health[switch as usize].counted += 1;
    }

    /// Prometheus text exposition.
    pub fn render(&self) -> String {
        let mut o = String::with_capacity(256 + self.demand.len() * 110 + self.names.len() * 400);
        let name = |i: u16| self.names[i as usize].as_str();
        head(&mut o, "sfmix_backbone_demand_bytes_total", "counter",
             "Bytes (frame length x sampling rate) entering the backbone at src and leaving at dst, per VNI");
        let mut rows: Vec<_> = self.demand.iter().collect();
        rows.sort_by(|a, b| (name(a.0 .0), name(a.0 .1), a.0 .2).cmp(&(name(b.0 .0), name(b.0 .1), b.0 .2)));
        for ((s, d, vni), v) in rows {
            let _ = writeln!(o, "sfmix_backbone_demand_bytes_total{{src=\"{}\",dst=\"{}\",vni=\"{}\"}} {}",
                             esc(name(*s)), esc(name(*d)), vni, v);
        }
        type Field = fn(&Health) -> u64;
        let per_switch: [(&str, &str, Field); 5] = [
            ("sfmix_sflow_demand_datagrams_total", "sFlow datagrams received, by agent switch", |h| h.datagrams),
            ("sfmix_sflow_demand_samples_total", "Samples decoded, by agent switch", |h| h.samples),
            ("sfmix_sflow_demand_samples_counted_total", "Samples added to the demand table, by agent switch", |h| h.counted),
            ("sfmix_sflow_demand_sequence_gaps_total", "Datagrams missing by sequence number, by agent switch", |h| h.sequence_gaps),
            ("sfmix_sflow_demand_sequence_resets_total", "Sequence numbers that went backwards (restart or reorder)", |h| h.sequence_resets),
        ];
        for (metric, help, field) in per_switch {
            head(&mut o, metric, "counter", help);
            for (i, h) in self.health.iter().enumerate() {
                let _ = writeln!(o, "{metric}{{switch=\"{}\"}} {}", esc(&self.names[i]), field(h));
            }
        }
        head(&mut o, "sfmix_sflow_demand_samples_skipped_total", "counter", "Samples not counted, by reason");
        for s in Skip::ALL {
            let _ = writeln!(o, "sfmix_sflow_demand_samples_skipped_total{{reason=\"{}\"}} {}", s.label(), self.skipped[s.index()]);
        }
        for (reason, v) in [("transit", self.transit), ("unknown_dst", self.unknown_dst), ("unknown_src", self.unknown_src)] {
            let _ = writeln!(o, "sfmix_sflow_demand_samples_skipped_total{{reason=\"{reason}\"}} {v}");
        }
        let scalars: [(&str, &str, &str, f64); 9] = [
            ("sfmix_sflow_demand_datagrams_unknown_agent_total", "counter", "Datagrams from agents not in the switch map", self.datagrams_unknown_agent as f64),
            ("sfmix_sflow_demand_decode_errors_total", "counter", "Datagrams or samples that did not decode", self.decode_errors as f64),
            ("sfmix_sflow_demand_table_drops_total", "counter", "Samples dropped because the demand table was full", self.table_drops as f64),
            ("sfmix_sflow_demand_table_entries", "gauge", "Entries in the demand table", self.demand.len() as f64),
            ("sfmix_sflow_demand_table_capacity", "gauge", "Most entries the demand table holds", self.max_entries as f64),
            ("sfmix_sflow_demand_switch_map_switches", "gauge", "Switches in the loaded switch map", self.map_switches as f64),
            ("sfmix_sflow_demand_switch_map_loaded_timestamp_seconds", "gauge", "When the switch map was last loaded", self.map_loaded_at),
            ("sfmix_sflow_demand_switch_map_errors_total", "counter", "Switch map loads that failed (the old map stays)", self.map_errors as f64),
            ("sfmix_sflow_demand_switches_known", "gauge", "Switch names held (never forgotten, at most the cap)", self.names.len() as f64),
        ];
        for (metric, kind, help, v) in scalars {
            head(&mut o, metric, kind, help);
            let _ = writeln!(o, "{metric} {v}");
        }
        o
    }

    #[cfg(test)]
    pub fn demand(&self, src: &str, dst: &str, vni: u32) -> Option<u64> {
        let s = *self.name_index.get(src)?;
        let d = *self.name_index.get(dst)?;
        self.demand.get(&(s, d, vni)).copied()
    }
}

fn head(o: &mut String, metric: &str, kind: &str, help: &str) {
    let _ = writeln!(o, "# HELP {metric} {help}\n# TYPE {metric} {kind}");
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}
