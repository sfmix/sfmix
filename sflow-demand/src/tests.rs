//! Tests with made-up datagrams (synth.rs): the matrix we put in is the
//! matrix we get out, and nothing unexpected panics or grows.

use crate::decode::{self, Addr, Skip};
use crate::state::{MapFile, MapSwitch, State};
use crate::synth::{datagram, Frame, Sample};

const A1: Addr = Addr::V4([10, 1, 1, 15]);
const A2: Addr = Addr::V4([10, 2, 1, 15]);
const A3: Addr = Addr::V4([10, 3, 1, 15]);
const V1: [u8; 4] = [100, 64, 100, 1];
const V2: [u8; 4] = [100, 64, 100, 2];
const V3: [u8; 4] = [100, 64, 100, 3];

fn map() -> MapFile {
    let sw = |name: &str, agent: &str, vtep: &str| MapSwitch {
        name: name.into(),
        agents: vec![agent.into()],
        vteps: vec![vtep.into()],
    };
    MapFile {
        switches: vec![
            sw("switch01.pop1", "10.1.1.15", "100.64.100.1"),
            sw("switch01.pop2", "10.2.1.15", "100.64.100.2"),
            sw("switch01.pop3", "10.3.1.15", "100.64.100.3"),
        ],
    }
}

fn state() -> State {
    let mut s = State::new(64, 16);
    s.apply_map(&map(), 1.0).unwrap();
    s
}

fn vx(src: [u8; 4], dst: [u8; 4], vni: u32, len: u32) -> Sample {
    Sample::Flow { rate: 50_000, frame: Frame::Vxlan { src, dst, vni, frame_length: len, vlan: None }, expanded: false }
}

#[test]
fn decodes_a_vxlan_sample() {
    let d = datagram(A1, 0, 1, &[vx(V1, V2, 998, 1514)]);
    let dg = decode::datagram(&d).unwrap();
    assert_eq!((dg.agent, dg.sequence, dg.num_samples), (A1, 1, 1));
    let mut got = vec![];
    dg.for_each_sample(|s| got.push(s));
    let v = got[0].unwrap().unwrap();
    assert_eq!((v.sampling_rate, v.frame_length, v.outer_src, v.outer_dst, v.vni), (50_000, 1514, V1, V2, 998));
}

#[test]
fn the_matrix_in_is_the_matrix_out() {
    let mut s = state();
    // Each frame is sampled on every switch it crosses; only the switch that
    // owns the outer destination counts it.
    let want = [(V1, V2, 998, 3u64), (V2, V1, 998, 5), (V1, V3, 998, 2), (V3, V2, 1428, 7)];
    let mut seq = [0u32; 3];
    for (src, dst, vni, n) in want {
        for _ in 0..n {
            for agent in [A1, A2, A3] {
                let i = match agent { Addr::V4(a) => a[1] as usize - 1, _ => unreachable!() };
                seq[i] += 1;
                s.datagram(&datagram(agent, 0, seq[i], &[vx(src, dst, vni, 1000)]));
            }
        }
    }
    let name = |v: [u8; 4]| format!("switch01.pop{}", v[3]);
    for (src, dst, vni, n) in want {
        assert_eq!(s.demand(&name(src), &name(dst), vni), Some(n * 1000 * 50_000), "{src:?} {dst:?} {vni}");
    }
    assert_eq!(s.demand("switch01.pop2", "switch01.pop3", 998), None);
    let text = s.render();
    assert!(text.contains("sfmix_backbone_demand_bytes_total{src=\"switch01.pop3\",dst=\"switch01.pop2\",vni=\"1428\"} 350000000\n"));
    assert!(text.contains("sfmix_sflow_demand_samples_skipped_total{reason=\"transit\"} 34\n"));
    assert!(text.contains("sfmix_sflow_demand_sequence_gaps_total{switch=\"switch01.pop1\"} 0\n"));
}

#[test]
fn tagged_and_expanded_samples_count_too() {
    let mut s = state();
    let tagged = Sample::Flow {
        rate: 1000,
        frame: Frame::Vxlan { src: V1, dst: V2, vni: 998, frame_length: 200, vlan: Some(31) },
        expanded: true,
    };
    s.datagram(&datagram(A2, 0, 1, &[tagged]));
    assert_eq!(s.demand("switch01.pop1", "switch01.pop2", 998), Some(200_000));
}

#[test]
fn skips_what_is_not_backbone_vxlan() {
    let mut s = state();
    let plain = Sample::Flow { rate: 10, frame: Frame::Plain { frame_length: 100 }, expanded: false };
    s.datagram(&datagram(A2, 0, 1, &[plain, Sample::Counters, vx(V1, [192, 0, 2, 9], 998, 100), vx([192, 0, 2, 9], V2, 998, 100)]));
    let text = s.render();
    for (reason, n) in [("not_vxlan", 1), ("counter_sample", 1), ("unknown_dst", 1), ("unknown_src", 1)] {
        assert!(text.contains(&format!("skipped_total{{reason=\"{reason}\"}} {n}\n")), "{reason}\n{text}");
    }
    assert!(text.contains("sfmix_sflow_demand_samples_total{switch=\"switch01.pop2\"} 4\n"));
    // an agent not in the map: counted as such, nothing else kept
    s.datagram(&datagram(Addr::V4([192, 0, 2, 1]), 0, 1, &[vx(V1, V2, 998, 100)]));
    assert!(s.render().contains("sfmix_sflow_demand_datagrams_unknown_agent_total 1\n"));
}

#[test]
fn ipv6_agents() {
    let mut s = State::new(8, 4);
    let m = MapFile { switches: vec![MapSwitch { name: "sw".into(), agents: vec!["2001:db8::1".into()], vteps: vec!["100.64.100.1".into()] }] };
    s.apply_map(&m, 1.0).unwrap();
    s.datagram(&datagram("2001:db8::1".parse().unwrap(), 0, 1, &[vx(V1, V1, 5, 10)]));
    assert_eq!(s.demand("sw", "sw", 5), Some(500_000));
}

#[test]
fn sequence_gaps_and_resets() {
    let mut s = state();
    for seq in [1, 2, 3, 7, 8, 2, 3] {
        s.datagram(&datagram(A1, 0, seq, &[]));
    }
    s.datagram(&datagram(A1, 1, 100, &[])); // another sub-agent: its own sequence
    let text = s.render();
    assert!(text.contains("sfmix_sflow_demand_sequence_gaps_total{switch=\"switch01.pop1\"} 3\n"), "{text}");
    assert!(text.contains("sfmix_sflow_demand_sequence_resets_total{switch=\"switch01.pop1\"} 1\n"));
}

#[test]
fn the_table_never_grows_past_its_cap() {
    let mut s = State::new(4, 4);
    s.apply_map(&map(), 1.0).unwrap();
    for vni in 0..10 {
        s.datagram(&datagram(A2, 0, vni + 1, &[vx(V1, V2, vni, 100)]));
    }
    let text = s.render();
    assert!(text.contains("sfmix_sflow_demand_table_entries 4\n"));
    assert!(text.contains("sfmix_sflow_demand_table_drops_total 6\n"));
    // existing entries keep counting when full
    s.datagram(&datagram(A2, 0, 11, &[vx(V1, V2, 0, 100)]));
    assert_eq!(s.demand("switch01.pop1", "switch01.pop2", 0), Some(2 * 100 * 50_000));
}

#[test]
fn map_reloads_keep_counters_and_refuse_bad_maps() {
    let mut s = state();
    s.datagram(&datagram(A2, 0, 1, &[vx(V1, V2, 998, 100)]));
    let mut m = map();
    m.switches[1].vteps = vec!["100.64.100.22".into()];
    s.apply_map(&m, 2.0).unwrap();
    assert_eq!(s.demand("switch01.pop1", "switch01.pop2", 998), Some(5_000_000));
    s.datagram(&datagram(A2, 0, 2, &[vx(V1, [100, 64, 100, 22], 998, 100)]));
    assert_eq!(s.demand("switch01.pop1", "switch01.pop2", 998), Some(10_000_000));
    m.switches[0].agents = vec!["not an address".into()];
    assert!(s.apply_map(&m, 3.0).is_err());
    let mut big = State::new(4, 2);
    assert!(big.apply_map(&map(), 1.0).is_err());
}

#[test]
fn map_file_format() {
    let m: MapFile = serde_json::from_str(r#"{"switches": [{"name": "switch01.pop1", "agents": ["10.1.1.15"], "vteps": ["100.64.100.1"]}]}"#).unwrap();
    assert_eq!(m.switches[0].vteps, vec!["100.64.100.1"]);
}

#[test]
fn garbage_never_panics() {
    let mut s = state();
    let good = datagram(A1, 0, 1, &[vx(V1, V1, 998, 100), Sample::Counters]);
    // every truncation of a good datagram, and bytes flipped one at a time
    for n in 0..good.len() {
        s.datagram(&good[..n]);
    }
    let mut x: u32 = 2463534242;
    for i in 0..good.len() {
        for _ in 0..8 {
            let mut d = good.clone();
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            d[i] = x as u8;
            s.datagram(&d);
        }
    }
    // random datagrams that start like sFlow v5
    for _ in 0..2000 {
        let mut d = vec![0, 0, 0, 5, 0, 0, 0, 1, 10, 1, 1, 15];
        for _ in 0..(x % 300) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            d.push(x as u8);
        }
        s.datagram(&d);
    }
    assert!(s.render().contains("sfmix_sflow_demand_decode_errors_total"));
}

#[test]
fn skip_labels_are_unique() {
    let mut labels: Vec<_> = Skip::ALL.iter().map(|s| s.label()).collect();
    labels.sort();
    labels.dedup();
    assert_eq!(labels.len(), Skip::ALL.len());
}
