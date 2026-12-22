//! sFlow version 5 decoding: just enough to find VXLAN outer headers in flow
//! samples (sflow.org/sflow_version_5.txt). Nothing here allocates: every
//! value is read in place from the datagram, and anything unexpected is an
//! error or a skip, never a panic.

/// An address as sFlow carries it: the agent's, IPv4 or IPv6.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Addr {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl std::fmt::Display for Addr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Addr::V4(a) => write!(f, "{}", std::net::Ipv4Addr::from(*a)),
            Addr::V6(a) => write!(f, "{}", std::net::Ipv6Addr::from(*a)),
        }
    }
}

impl std::str::FromStr for Addr {
    type Err = std::net::AddrParseError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s.parse::<std::net::IpAddr>()? {
            std::net::IpAddr::V4(a) => Addr::V4(a.octets()),
            std::net::IpAddr::V6(a) => Addr::V6(a.octets()),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The datagram or a sample ends before its fields do.
    Truncated,
    /// Not sFlow version 5.
    Version,
    /// An address type other than IPv4 or IPv6.
    AddressType,
}

/// Why a sample was not counted. The order is the metric label order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Skip {
    /// A counter sample (interface counters): sFlow-RT's business, not ours.
    Counters,
    /// Some other sample type.
    OtherSample,
    /// A flow sample without a raw packet header record.
    NoHeader,
    /// The header is not Ethernet, or not IPv4 inside it.
    NotIpv4,
    /// IPv4 but not UDP to port 4789 with a valid VXLAN header.
    NotVxlan,
}

impl Skip {
    pub const ALL: [Skip; 5] = [Skip::Counters, Skip::OtherSample, Skip::NoHeader, Skip::NotIpv4, Skip::NotVxlan];
    pub fn label(self) -> &'static str {
        match self {
            Skip::Counters => "counter_sample",
            Skip::OtherSample => "other_sample",
            Skip::NoHeader => "no_raw_header",
            Skip::NotIpv4 => "not_ipv4",
            Skip::NotVxlan => "not_vxlan",
        }
    }
    pub fn index(self) -> usize {
        self as usize
    }
}

/// A sampled frame that crossed the backbone in VXLAN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vxlan {
    pub sampling_rate: u32,
    /// The frame's original length, outer headers included.
    pub frame_length: u32,
    pub outer_src: [u8; 4],
    pub outer_dst: [u8; 4],
    pub vni: u32,
}

pub const VXLAN_PORT: u16 = 4789;

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }
    fn u32(&mut self) -> Result<u32, Error> {
        let b = self.bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.pos.checked_add(n).ok_or(Error::Truncated)?;
        let b = self.buf.get(self.pos..end).ok_or(Error::Truncated)?;
        self.pos = end;
        Ok(b)
    }
    /// An opaque field padded to a multiple of four bytes.
    fn opaque(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let b = self.bytes(n)?;
        let pad = (4 - n % 4) % 4;
        self.bytes(pad)?;
        Ok(b)
    }
    fn addr(&mut self) -> Result<Addr, Error> {
        match self.u32()? {
            1 => {
                let b = self.bytes(4)?;
                Ok(Addr::V4([b[0], b[1], b[2], b[3]]))
            }
            2 => {
                let b = self.bytes(16)?;
                let mut a = [0u8; 16];
                a.copy_from_slice(b);
                Ok(Addr::V6(a))
            }
            _ => Err(Error::AddressType),
        }
    }
}

/// A datagram's header, and its samples still undecoded.
pub struct Datagram<'a> {
    pub agent: Addr,
    pub sub_agent: u32,
    pub sequence: u32,
    pub num_samples: u32,
    samples: &'a [u8],
}

pub fn datagram(buf: &[u8]) -> Result<Datagram<'_>, Error> {
    let mut r = Reader::new(buf);
    if r.u32()? != 5 {
        return Err(Error::Version);
    }
    let agent = r.addr()?;
    let sub_agent = r.u32()?;
    let sequence = r.u32()?;
    let _uptime = r.u32()?;
    let num_samples = r.u32()?;
    Ok(Datagram { agent, sub_agent, sequence, num_samples, samples: &buf[r.pos..] })
}

impl<'a> Datagram<'a> {
    /// Call `f` once per sample with what it holds. Stops at the first
    /// truncated sample (the rest of the datagram cannot be trusted).
    pub fn for_each_sample(&self, mut f: impl FnMut(Result<Result<Vxlan, Skip>, Error>)) {
        let mut r = Reader::new(self.samples);
        for _ in 0..self.num_samples {
            let sample = (|| {
                let format = r.u32()?;
                let len = r.u32()? as usize;
                Ok::<_, Error>((format, r.opaque(len)?))
            })();
            match sample {
                Ok((format, body)) => f(sample_body(format, body)),
                Err(e) => {
                    f(Err(e));
                    return;
                }
            }
        }
    }
}

fn sample_body(format: u32, body: &[u8]) -> Result<Result<Vxlan, Skip>, Error> {
    let (enterprise, kind) = (format >> 12, format & 0xfff);
    if enterprise != 0 {
        return Ok(Err(Skip::OtherSample));
    }
    let mut r = Reader::new(body);
    let sampling_rate = match kind {
        1 => {
            // flow_sample: sequence, source_id, rate, pool, drops, input, output
            let _seq = r.u32()?;
            let _source = r.u32()?;
            let rate = r.u32()?;
            r.bytes(16)?;
            rate
        }
        3 => {
            // flow_sample_expanded: sequence, source type, source index, rate,
            // pool, drops, input format/value, output format/value
            let _seq = r.u32()?;
            r.bytes(8)?;
            let rate = r.u32()?;
            r.bytes(24)?;
            rate
        }
        2 | 4 => return Ok(Err(Skip::Counters)),
        _ => return Ok(Err(Skip::OtherSample)),
    };
    let records = r.u32()?;
    for _ in 0..records {
        let format = r.u32()?;
        let len = r.u32()? as usize;
        let rec = r.opaque(len)?;
        if format == 1 {
            // sampled_header: protocol, frame_length, stripped, header
            let mut h = Reader::new(rec);
            let protocol = h.u32()?;
            let frame_length = h.u32()?;
            let _stripped = h.u32()?;
            let hlen = h.u32()? as usize;
            let header = h.bytes(hlen)?;
            if protocol != 1 {
                return Ok(Err(Skip::NotIpv4)); // not Ethernet
            }
            return Ok(vxlan(header).map(|(outer_src, outer_dst, vni)| Vxlan {
                sampling_rate,
                frame_length,
                outer_src,
                outer_dst,
                vni,
            }));
        }
    }
    Ok(Err(Skip::NoHeader))
}

/// (outer source, outer destination, VNI) from an Ethernet frame's first
/// bytes: Ethernet, optional 802.1Q or 802.1ad tags, IPv4, UDP 4789, VXLAN.
fn vxlan(frame: &[u8]) -> Result<([u8; 4], [u8; 4], u32), Skip> {
    let mut off = 12;
    let mut ethertype = be16(frame, off).ok_or(Skip::NotIpv4)?;
    off += 2;
    let mut tags = 0;
    while (ethertype == 0x8100 || ethertype == 0x88a8) && tags < 2 {
        ethertype = be16(frame, off + 2).ok_or(Skip::NotIpv4)?;
        off += 4;
        tags += 1;
    }
    if ethertype != 0x0800 {
        return Err(Skip::NotIpv4);
    }
    let ip = frame.get(off..).ok_or(Skip::NotIpv4)?;
    if ip.len() < 20 || ip[0] >> 4 != 4 {
        return Err(Skip::NotIpv4);
    }
    let ihl = (ip[0] & 0x0f) as usize * 4;
    if ihl < 20 || ip[9] != 17 {
        return Err(Skip::NotVxlan);
    }
    // A later fragment has no UDP header.
    if u16::from_be_bytes([ip[6], ip[7]]) & 0x1fff != 0 {
        return Err(Skip::NotVxlan);
    }
    let src = [ip[12], ip[13], ip[14], ip[15]];
    let dst = [ip[16], ip[17], ip[18], ip[19]];
    let udp = ip.get(ihl..).ok_or(Skip::NotVxlan)?;
    if be16(udp, 2) != Some(VXLAN_PORT) {
        return Err(Skip::NotVxlan);
    }
    let vx = udp.get(8..16).ok_or(Skip::NotVxlan)?;
    if vx[0] & 0x08 == 0 {
        return Err(Skip::NotVxlan); // the VNI flag must be set
    }
    let vni = u32::from_be_bytes([0, vx[4], vx[5], vx[6]]);
    Ok((src, dst, vni))
}

fn be16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(off)?, *b.get(off + 1)?]))
}
