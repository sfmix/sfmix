//! Send made-up sFlow to a collector, for local testing (doc 021 rollout step
//! 1). Three switches send every frame of a fixed demand matrix, as the real
//! fabric would sample it on each switch it crosses.
//!
//!   cargo run --example replay -- 127.0.0.1:6343 [datagrams per second] [seconds]
use std::net::UdpSocket;
use std::time::{Duration, Instant};

use sflow_demand::decode::Addr;
use sflow_demand::synth::{datagram, Frame, Sample};

fn main() {
    let mut a = std::env::args().skip(1);
    let target = a.next().unwrap_or_else(|| "127.0.0.1:6343".into());
    let rate: u64 = a.next().map(|s| s.parse().unwrap()).unwrap_or(600);
    let secs: u64 = a.next().map(|s| s.parse().unwrap()).unwrap_or(10);
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let agents = [Addr::V4([10, 1, 1, 15]), Addr::V4([10, 2, 1, 15]), Addr::V4([10, 3, 1, 15])];
    let vtep = |i: u8| [100, 64, 100, i];
    // (src, dst, vni): one sample of each per round, on all three agents
    let matrix = [(1u8, 2u8, 998u32), (2, 1, 998), (1, 3, 998), (3, 2, 1428)];
    let mut seq = [0u32; 3];
    let start = Instant::now();
    let mut sent = 0u64;
    while start.elapsed() < Duration::from_secs(secs) {
        for &(s, d, vni) in &matrix {
            for (i, agent) in agents.iter().enumerate() {
                seq[i] += 1;
                let sample = Sample::Flow {
                    rate: 50_000,
                    frame: Frame::Vxlan { src: vtep(s), dst: vtep(d), vni, frame_length: 1000, vlan: None },
                    expanded: false,
                };
                sock.send_to(&datagram(*agent, 0, seq[i], &[sample, Sample::Counters]), &target).unwrap();
                sent += 1;
                let due = Duration::from_secs_f64(sent as f64 / rate as f64);
                if let Some(wait) = due.checked_sub(start.elapsed()) {
                    std::thread::sleep(wait);
                }
            }
        }
    }
    println!("sent {sent} datagrams; per agent {:?}", seq);
}
