//! Rolling on-disk pcap ring buffer of raw ARP/NDP frames.
//!
//! The capture threads tee every ARP/NDP frame here (bytes + capture timestamp).
//! Frames are appended to size/age-rotated classic-pcap chunk files; chunks older
//! than `retain_secs` (by mtime) or beyond a byte cap are pruned. On an anomaly,
//! [`crate::evidence`] scans these chunks for a time window and extracts a small
//! filtered pcap.
//!
//! We write classic libpcap (not pcapng): a 24-byte global header per file then
//! 16-byte record headers, link type `LINKTYPE_ETHERNET`. Readers tolerate a
//! truncated trailing record (the current chunk may be mid-append).

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use tracing::{debug, warn};

/// libpcap classic magic (microsecond, host byte order — we always emit LE).
const PCAP_MAGIC: u32 = 0xa1b2_c3d4;
const LINKTYPE_ETHERNET: u32 = 1;
const SNAPLEN: u32 = 65535;
const GLOBAL_HEADER_LEN: usize = 24;
const RECORD_HEADER_LEN: usize = 16;

/// One captured frame: capture time (split for the pcap record header) + bytes.
pub struct CapturedFrame {
    pub ts_sec: u32,
    pub ts_usec: u32,
    pub data: Vec<u8>,
}

/// Tuning for the ring buffer.
#[derive(Clone)]
pub struct RingConfig {
    pub dir: PathBuf,
    pub retain_secs: u64,
    pub max_bytes: u64,
    /// Rotate the current chunk once it reaches this size.
    pub chunk_max_bytes: u64,
}

impl RingConfig {
    pub fn new(dir: PathBuf, retain_secs: u64, max_bytes: u64) -> Self {
        // Keep chunks small enough that pruning is granular, but not so small that
        // we churn files: a quarter of the byte budget, capped at 8 MiB.
        let chunk_max_bytes = (max_bytes / 4).clamp(1 << 20, 8 << 20);
        Self { dir, retain_secs, max_bytes, chunk_max_bytes }
    }
}

/// Write the 24-byte classic-pcap global header.
fn write_global_header(w: &mut impl Write) -> std::io::Result<()> {
    w.write_all(&PCAP_MAGIC.to_le_bytes())?;
    w.write_all(&2u16.to_le_bytes())?; // version major
    w.write_all(&4u16.to_le_bytes())?; // version minor
    w.write_all(&0i32.to_le_bytes())?; // thiszone
    w.write_all(&0u32.to_le_bytes())?; // sigfigs
    w.write_all(&SNAPLEN.to_le_bytes())?;
    w.write_all(&LINKTYPE_ETHERNET.to_le_bytes())?;
    Ok(())
}

/// Append one packet record (16-byte header + bytes).
fn write_record(w: &mut impl Write, ts_sec: u32, ts_usec: u32, data: &[u8]) -> std::io::Result<()> {
    let len = data.len() as u32;
    w.write_all(&ts_sec.to_le_bytes())?;
    w.write_all(&ts_usec.to_le_bytes())?;
    w.write_all(&len.to_le_bytes())?; // incl_len
    w.write_all(&len.to_le_bytes())?; // orig_len
    w.write_all(data)?;
    Ok(())
}

/// A pcap writer for one output file (used by evidence extraction).
pub struct PcapWriter<W: Write> {
    inner: W,
    pub frames: u64,
    pub bytes: u64,
}

impl<W: Write> PcapWriter<W> {
    pub fn new(mut inner: W) -> std::io::Result<Self> {
        write_global_header(&mut inner)?;
        Ok(Self { inner, frames: 0, bytes: GLOBAL_HEADER_LEN as u64 })
    }

    pub fn write_frame(&mut self, ts_sec: u32, ts_usec: u32, data: &[u8]) -> std::io::Result<()> {
        write_record(&mut self.inner, ts_sec, ts_usec, data)?;
        self.frames += 1;
        self.bytes += (RECORD_HEADER_LEN + data.len()) as u64;
        Ok(())
    }

    /// Finish writing and hand back the underlying writer (e.g. a `Vec<u8>`).
    pub fn into_inner(mut self) -> W {
        let _ = self.inner.flush();
        self.inner
    }

    pub fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Invoke `visit(ts_sec, ts_usec, frame_bytes)` for each record in a pcap file
/// (ring chunk or evidence). Stops cleanly on a truncated trailing record (a
/// chunk may be mid-append); an error from `visit` ends the scan and is returned.
pub fn scan_pcap(path: &Path, visit: &mut impl FnMut(u32, u32, &[u8]) -> io::Result<()>) -> io::Result<()> {
    scan_records(path, File::open(path)?, visit)
}

fn scan_records(
    path: &Path,
    file: File,
    visit: &mut impl FnMut(u32, u32, &[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let mut f = BufReader::new(file);
    let mut header = [0u8; GLOBAL_HEADER_LEN];
    if f.read_exact(&mut header).is_err() {
        return Ok(()); // empty/short file
    }
    if u32::from_le_bytes([header[0], header[1], header[2], header[3]]) != PCAP_MAGIC {
        warn!("ring chunk {} has unexpected magic; skipping", path.display());
        return Ok(());
    }
    loop {
        let mut rec = [0u8; RECORD_HEADER_LEN];
        if f.read_exact(&mut rec).is_err() {
            break; // EOF or truncated header
        }
        let ts_sec = u32::from_le_bytes([rec[0], rec[1], rec[2], rec[3]]);
        let ts_usec = u32::from_le_bytes([rec[4], rec[5], rec[6], rec[7]]);
        let incl_len = u32::from_le_bytes([rec[8], rec[9], rec[10], rec[11]]) as usize;
        if incl_len > SNAPLEN as usize {
            warn!("ring chunk {} record len {incl_len} exceeds snaplen; stopping", path.display());
            break;
        }
        let mut buf = vec![0u8; incl_len];
        if f.read_exact(&mut buf).is_err() {
            break; // truncated trailing record
        }
        visit(ts_sec, ts_usec, &buf)?;
    }
    Ok(())
}

/// Chunk files in the ring directory, sorted oldest-first by (mtime, name).
fn chunk_paths(dir: &Path) -> Vec<PathBuf> {
    let mut chunks: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else { return Vec::new() };
    for e in entries.flatten() {
        let p = e.path();
        if p.extension().and_then(|s| s.to_str()) == Some("pcap")
            && p.file_name().and_then(|s| s.to_str()).is_some_and(|n| n.starts_with("chunk-"))
        {
            let mtime = e.metadata().and_then(|m| m.modified()).unwrap_or(std::time::UNIX_EPOCH);
            chunks.push((mtime, p));
        }
    }
    chunks.sort();
    chunks.into_iter().map(|(_, p)| p).collect()
}

/// Scan all ring chunks for frames in `[start_sec, end_sec]`, oldest-first.
/// Unreadable chunks are skipped. The scan stops with the first error from
/// `visit`, or with `TimedOut` once `deadline` passes (checked per chunk and per
/// record, so an over-long scan gives up on its own).
pub fn scan_window(
    dir: &Path,
    start_sec: u32,
    end_sec: u32,
    deadline: Instant,
    mut visit: impl FnMut(u32, u32, &[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let check_deadline = || {
        if Instant::now() >= deadline {
            Err(io::Error::new(io::ErrorKind::TimedOut, "ring scan deadline exceeded"))
        } else {
            Ok(())
        }
    };
    let mut in_window = |ts_sec: u32, ts_usec: u32, data: &[u8]| {
        check_deadline()?;
        if (start_sec..=end_sec).contains(&ts_sec) {
            visit(ts_sec, ts_usec, data)?;
        }
        Ok(())
    };
    for chunk in chunk_paths(dir) {
        check_deadline()?;
        match File::open(&chunk) {
            Ok(file) => scan_records(&chunk, file, &mut in_window)?,
            Err(e) => warn!("scanning ring chunk {}: {e}", chunk.display()),
        }
    }
    Ok(())
}

/// The active chunk being appended to.
struct CurrentChunk {
    writer: BufWriter<File>,
    path: PathBuf,
    bytes: u64,
}

/// Drain captured frames onto the rolling ring buffer until the channel closes.
/// Runs on a dedicated OS thread (blocking file I/O).
pub fn run_ring_writer(rx: std::sync::mpsc::Receiver<CapturedFrame>, cfg: RingConfig) {
    if let Err(e) = fs::create_dir_all(&cfg.dir) {
        warn!("cannot create ring buffer dir {}: {e}; evidence capture disabled", cfg.dir.display());
        return;
    }
    let mut seq: u64 = 0;
    let mut current: Option<CurrentChunk> = None;

    for frame in rx {
        // (Re)open a chunk if needed.
        if current.is_none() {
            match open_chunk(&cfg.dir, &mut seq, frame.ts_sec) {
                Ok(c) => current = Some(c),
                Err(e) => {
                    warn!("opening ring chunk: {e}");
                    continue;
                }
            }
        }
        let chunk = current.as_mut().unwrap();
        if write_record(&mut chunk.writer, frame.ts_sec, frame.ts_usec, &frame.data).is_ok() {
            chunk.bytes += (RECORD_HEADER_LEN + frame.data.len()) as u64;
            // Flush so extraction sees frames promptly and reads aren't torn.
            let _ = chunk.writer.flush();
        }
        // Rotate on size, then prune the ring to its limits.
        if chunk.bytes >= cfg.chunk_max_bytes {
            debug!("rotating ring chunk {} ({} bytes)", chunk.path.display(), chunk.bytes);
            current = None;
            prune(&cfg);
        }
    }
}

fn open_chunk(dir: &Path, seq: &mut u64, ts_sec: u32) -> std::io::Result<CurrentChunk> {
    *seq += 1;
    let path = dir.join(format!("chunk-{ts_sec:010}-{seq:06}.pcap"));
    let file = OpenOptions::new().create(true).write(true).truncate(true).open(&path)?;
    let mut writer = BufWriter::new(file);
    write_global_header(&mut writer)?;
    writer.flush()?;
    Ok(CurrentChunk { writer, path, bytes: GLOBAL_HEADER_LEN as u64 })
}

/// Drop chunks older than `retain_secs` (by mtime), then oldest-first until the
/// total is under `max_bytes`.
fn prune(cfg: &RingConfig) {
    let now = std::time::SystemTime::now();
    let chunks = chunk_paths(&cfg.dir);

    // Age-based pruning.
    for chunk in &chunks {
        if let Ok(mtime) = chunk.metadata().and_then(|m| m.modified()) {
            if let Ok(age) = now.duration_since(mtime) {
                if age.as_secs() > cfg.retain_secs {
                    let _ = fs::remove_file(chunk);
                }
            }
        }
    }

    // Byte-cap pruning (oldest-first).
    let remaining = chunk_paths(&cfg.dir);
    let mut total: u64 = remaining
        .iter()
        .map(|p| fs::metadata(p).map(|m| m.len()).unwrap_or(0))
        .sum();
    let mut idx = 0;
    while total > cfg.max_bytes && idx < remaining.len() {
        let size = fs::metadata(&remaining[idx]).map(|m| m.len()).unwrap_or(0);
        if fs::remove_file(&remaining[idx]).is_ok() {
            total = total.saturating_sub(size);
        }
        idx += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    fn chunk(dir: &Path, name: &str, len: usize, age_secs: u64) -> PathBuf {
        let p = dir.join(name);
        let f = File::create(&p).unwrap();
        f.set_len(len as u64).unwrap();
        f.set_modified(SystemTime::now() - Duration::from_secs(age_secs)).unwrap();
        p
    }

    #[test]
    fn prune_drops_expired_then_oldest_over_the_byte_cap() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        chunk(dir, "chunk-0000000001-000001.pcap", 1000, 7200); // past retain_secs
        chunk(dir, "chunk-0000000002-000002.pcap", 1000, 40);
        chunk(dir, "chunk-0000000003-000003.pcap", 1000, 30);
        let c4 = chunk(dir, "chunk-0000000004-000004.pcap", 1000, 20);
        let c5 = chunk(dir, "chunk-0000000005-000005.pcap", 1000, 10);
        let other = chunk(dir, "evidence.pcap", 1000, 7200); // not a ring chunk
        let cfg = RingConfig { dir: dir.to_path_buf(), retain_secs: 3600, max_bytes: 2500, chunk_max_bytes: 1 << 20 };
        prune(&cfg);
        assert_eq!(chunk_paths(dir), vec![c4, c5]);
        assert!(other.exists(), "non-chunk files are left alone");
    }

    #[test]
    fn scan_window_filters_by_time_and_stops_at_a_torn_record() {
        let tmp = tempfile::tempdir().unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel::<CapturedFrame>(8);
        for (s, b) in [(100u32, 1u8), (200, 2), (300, 3)] {
            tx.send(CapturedFrame { ts_sec: s, ts_usec: 7, data: vec![b; 20] }).unwrap();
        }
        drop(tx);
        run_ring_writer(rx, RingConfig::new(tmp.path().to_path_buf(), 3600, 100 << 20));
        let chunk = chunk_paths(tmp.path()).pop().unwrap();
        let mut f = OpenOptions::new().append(true).open(&chunk).unwrap();
        f.write_all(&[0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0, 20, 0, 0, 0, 9, 9]).unwrap();

        let mut seen = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(60);
        scan_window(tmp.path(), 150, 300, deadline, |s, us, data| {
            seen.push((s, us, data.to_vec()));
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, vec![(200, 7, vec![2; 20]), (300, 7, vec![3; 20])]);
    }
}
