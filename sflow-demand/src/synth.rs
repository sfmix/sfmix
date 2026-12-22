//! Made-up sFlow datagrams, for the tests and the replay tool. Built from
//! scratch here, never captured from the network (doc 021).

use crate::decode::Addr;

/// One sampled frame to put in a datagram.
#[derive(Clone, Debug)]
pub enum Frame {
    /// VXLAN between two VTEPs, with an 802.1Q tag on the outer frame if `vlan`.
    Vxlan { src: [u8; 4], dst: [u8; 4], vni: u32, frame_length: u32, vlan: Option<u16> },
    /// Plain IPv4 UDP, not VXLAN.
    Plain { frame_length: u32 },
}

#[derive(Clone, Debug)]
pub enum Sample {
    Flow { rate: u32, frame: Frame, expanded: bool },
    Counters,
}

pub fn datagram(agent: Addr, sub_agent: u32, sequence: u32, samples: &[Sample]) -> Vec<u8> {
    let mut b = Vec::new();
    put(&mut b, 5);
    match agent {
        Addr::V4(a) => {
            put(&mut b, 1);
            b.extend_from_slice(&a);
        }
        Addr::V6(a) => {
            put(&mut b, 2);
            b.extend_from_slice(&a);
        }
    }
    put(&mut b, sub_agent);
    put(&mut b, sequence);
    put(&mut b, 123_456); // uptime
    put(&mut b, samples.len() as u32);
    for (i, s) in samples.iter().enumerate() {
        let (format, body) = match s {
            Sample::Flow { rate, frame, expanded } => {
                let mut body = Vec::new();
                put(&mut body, sequence.wrapping_mul(8).wrapping_add(i as u32)); // sample sequence, rising
                if *expanded {
                    put(&mut body, 0);
                    put(&mut body, 7); // source id type, index
                } else {
                    put(&mut body, 7);
                }
                put(&mut body, *rate);
                put(&mut body, rate.wrapping_mul(10)); // pool
                put(&mut body, 0); // drops
                if *expanded {
                    for v in [0, 7, 0, 9] {
                        put(&mut body, v);
                    }
                } else {
                    put(&mut body, 7);
                    put(&mut body, 9);
                }
                put(&mut body, 2); // records: an extended switch record, then the header
                put(&mut body, 1001);
                put(&mut body, 16);
                for v in [998, 0, 998, 0] {
                    put(&mut body, v);
                }
                let (frame_length, header) = frame_bytes(frame);
                let mut rec = Vec::new();
                put(&mut rec, 1); // Ethernet
                put(&mut rec, frame_length);
                put(&mut rec, 4); // stripped (FCS)
                put(&mut rec, header.len() as u32);
                opaque(&mut rec, &header);
                put(&mut body, 1);
                put(&mut body, rec.len() as u32);
                body.extend_from_slice(&rec);
                (if *expanded { 3 } else { 1 }, body)
            }
            Sample::Counters => {
                let mut body = Vec::new();
                put(&mut body, sequence.wrapping_mul(8).wrapping_add(i as u32));
                put(&mut body, 7);
                put(&mut body, 0); // no records
                (2, body)
            }
        };
        put(&mut b, format);
        put(&mut b, body.len() as u32);
        b.extend_from_slice(&body);
    }
    b
}

/// (frame length, the first 128 bytes of the frame as a switch samples them).
fn frame_bytes(frame: &Frame) -> (u32, Vec<u8>) {
    let mut f = Vec::new();
    f.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x01, 0x02, 0, 0, 0, 0, 0x02]); // dst, src MAC
    match frame {
        Frame::Vxlan { src, dst, vni, frame_length, vlan } => {
            if let Some(v) = vlan {
                f.extend_from_slice(&0x8100u16.to_be_bytes());
                f.extend_from_slice(&v.to_be_bytes());
            }
            f.extend_from_slice(&0x0800u16.to_be_bytes());
            ipv4_udp(&mut f, *src, *dst, 4789, (*frame_length).saturating_sub(18) as u16);
            f.extend_from_slice(&[0x08, 0, 0, 0]);
            f.extend_from_slice(&vni.to_be_bytes()[1..]);
            f.push(0);
            // the inner frame: participant MACs and addresses would be here
            f.extend_from_slice(&[0xaa; 14]);
            f.extend_from_slice(&[0x45, 0, 0, 40]);
            f.truncate(128);
            (*frame_length, f)
        }
        Frame::Plain { frame_length } => {
            f.extend_from_slice(&0x0800u16.to_be_bytes());
            ipv4_udp(&mut f, [192, 0, 2, 1], [192, 0, 2, 2], 53, (*frame_length).saturating_sub(18) as u16);
            (*frame_length, f)
        }
    }
}

fn ipv4_udp(f: &mut Vec<u8>, src: [u8; 4], dst: [u8; 4], dport: u16, total: u16) {
    f.extend_from_slice(&[0x45, 0]);
    f.extend_from_slice(&total.to_be_bytes());
    f.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0]);
    f.extend_from_slice(&src);
    f.extend_from_slice(&dst);
    f.extend_from_slice(&49152u16.to_be_bytes());
    f.extend_from_slice(&dport.to_be_bytes());
    f.extend_from_slice(&total.saturating_sub(20).to_be_bytes());
    f.extend_from_slice(&[0, 0]);
}

fn put(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_be_bytes());
}

fn opaque(b: &mut Vec<u8>, data: &[u8]) {
    b.extend_from_slice(data);
    b.resize(b.len() + (4 - data.len() % 4) % 4, 0);
}
