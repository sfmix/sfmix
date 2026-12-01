//! Filtered evidence extraction from the ring buffer.
//!
//! On an anomaly, lg-server POSTs the conflicting MACs + a time window. We scan
//! the ring buffer ([`crate::ringbuf`]) for that window and write a small pcap
//! containing only the relevant frames: anything to/from a conflicting MAC, plus
//! all L2 broadcast (ARP requests) and all IPv6 multicast (NDP) so the "who was
//! asking" context is preserved — and nothing else.
//!
//! Extraction is expensive (scans the whole ring), so it is guarded: idempotent
//! by `event_id`, in-flight de-duplicated, globally concurrency-limited, and
//! deadline-bounded. The in-flight marker and concurrency permit travel with the
//! blocking scan, so they stay taken until the scan really ends even when the
//! caller stops waiting for it.

use std::collections::HashSet;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::sync::Semaphore;
use tracing::warn;

use crate::afpacket::parse_mac;
use crate::ringbuf::{scan_pcap, scan_window, PcapWriter};

/// At most this many extractions run at once (disk I/O is the bottleneck).
const MAX_CONCURRENT_EXTRACTIONS: usize = 1;
/// Per-extraction deadline: the caller stops waiting and the scan aborts itself;
/// partial output is discarded.
const EXTRACTION_DEADLINE: Duration = Duration::from_secs(90);

/// Metadata for one saved evidence pcap.
#[derive(Debug, Clone, Serialize)]
pub struct EvidenceMeta {
    pub evidence_id: String,
    pub frame_count: u64,
    pub size_bytes: u64,
    /// RFC3339 modified time of the pcap file.
    pub created_at: String,
}

/// Result of a snapshot request, mapped to HTTP status by the handler.
pub enum SnapshotOutcome {
    /// Freshly extracted (200).
    Done(EvidenceMeta),
    /// Already existed; returned without re-extracting (200, idempotent).
    Existing(EvidenceMeta),
    /// An extraction for this event_id is already running (409).
    InProgress,
    /// Concurrency limit reached; retry later (503 + Retry-After).
    Busy,
}

/// Manages the ring buffer's evidence-extraction side: filtered extraction,
/// idempotency, concurrency control, and bounded on-disk storage.
pub struct EvidenceStore {
    dir: PathBuf,
    ring_dir: PathBuf,
    max_bytes: u64,
    deadline: Duration,
    sem: Arc<Semaphore>,
    inflight: Arc<Mutex<HashSet<String>>>,
}

/// An event_id's entry in the in-flight set, removed on drop.
struct InflightMarker {
    inflight: Arc<Mutex<HashSet<String>>>,
    event_id: String,
}

impl Drop for InflightMarker {
    fn drop(&mut self) {
        if let Ok(mut inflight) = self.inflight.lock() {
            inflight.remove(&self.event_id);
        }
    }
}

impl EvidenceStore {
    pub fn new(dir: PathBuf, ring_dir: PathBuf, max_bytes: u64) -> std::io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        remove_stale_temps(&dir);
        Ok(Self {
            dir,
            ring_dir,
            max_bytes,
            deadline: EXTRACTION_DEADLINE,
            sem: Arc::new(Semaphore::new(MAX_CONCURRENT_EXTRACTIONS)),
            inflight: Arc::new(Mutex::new(HashSet::new())),
        })
    }

    fn pcap_path(&self, evidence_id: &str) -> PathBuf {
        self.dir.join(format!("{evidence_id}.pcap"))
    }

    /// Extract a filtered pcap for `event_id` over `[start_sec, end_sec]`,
    /// keeping only frames touching `macs` plus broadcast/IPv6-multicast.
    pub async fn snapshot(
        &self,
        event_id: &str,
        macs: &[String],
        start_sec: u32,
        end_sec: u32,
    ) -> SnapshotOutcome {
        let path = self.pcap_path(event_id);

        // Idempotency + in-flight de-dup under one lock, so concurrent requests
        // for the same event_id resolve deterministically.
        let marker = {
            let mut inflight = self.inflight.lock().unwrap();
            if let Some(meta) = meta_for(&path) {
                return SnapshotOutcome::Existing(meta);
            }
            if !inflight.insert(event_id.to_string()) {
                return SnapshotOutcome::InProgress;
            }
            InflightMarker { inflight: self.inflight.clone(), event_id: event_id.to_string() }
        };
        let Ok(permit) = self.sem.clone().try_acquire_owned() else {
            return SnapshotOutcome::Busy;
        };

        let mac_set: HashSet<[u8; 6]> = macs.iter().filter_map(|m| parse_mac(m)).collect();
        let (ring_dir, dir, max_bytes) = (self.ring_dir.clone(), self.dir.clone(), self.max_bytes);
        let deadline = Instant::now() + self.deadline;
        let job = tokio::task::spawn_blocking(move || {
            // Both slots live as long as the scan, not as long as the caller waits.
            let _slots = (marker, permit);
            let counts = extract(&ring_dir, &mac_set, start_sec, end_sec, deadline, &path)?;
            prune(&dir, max_bytes, &path);
            Ok::<_, io::Error>(counts)
        });

        // Every failure is treated as transient: the caller may retry.
        let (frames, bytes) = match tokio::time::timeout(self.deadline, job).await {
            Ok(Ok(Ok(counts))) => counts,
            Ok(Ok(Err(e))) => {
                warn!("extracting evidence {event_id}: {e}");
                return SnapshotOutcome::Busy;
            }
            Ok(Err(e)) => {
                warn!("evidence extraction task for {event_id} panicked: {e}");
                return SnapshotOutcome::Busy;
            }
            Err(_) => {
                warn!("evidence extraction for {event_id} exceeded {:?}; abandoning", self.deadline);
                return SnapshotOutcome::Busy;
            }
        };
        SnapshotOutcome::Done(EvidenceMeta {
            evidence_id: event_id.to_string(),
            frame_count: frames,
            size_bytes: bytes,
            created_at: Utc::now().to_rfc3339(),
        })
    }

    /// Path to a saved evidence pcap, if it exists (for streaming download).
    pub fn evidence_path(&self, evidence_id: &str) -> Option<PathBuf> {
        // Guard against path traversal: evidence_id must be a bare token.
        if !is_safe_id(evidence_id) {
            return None;
        }
        let p = self.pcap_path(evidence_id);
        p.is_file().then_some(p)
    }

    /// List saved evidence with metadata, newest-first.
    pub fn list(&self) -> Vec<EvidenceMeta> {
        let mut metas: Vec<EvidenceMeta> = Vec::new();
        let Ok(entries) = std::fs::read_dir(&self.dir) else { return metas };
        for e in entries.flatten() {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) == Some("pcap") {
                if let Some(m) = meta_for(&p) {
                    metas.push(m);
                }
            }
        }
        metas.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        metas
    }
}

/// Remove temp files a crashed or killed extraction left behind.
fn remove_stale_temps(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        if e.file_name().to_string_lossy().ends_with(".pcap.tmp") {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// Prune the oldest evidence pcaps in `dir` until under `max_bytes`, never
/// deleting `keep` (the pcap just written, which alone may exceed the budget).
fn prune(dir: &Path, max_bytes: u64, keep: &Path) {
    let mut files: Vec<(std::time::SystemTime, u64, PathBuf)> = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let p = e.path();
        if p.extension().and_then(|s| s.to_str()) == Some("pcap") {
            if let Ok(meta) = e.metadata() {
                let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
                files.push((mtime, meta.len(), p));
            }
        }
    }
    files.sort(); // oldest-first
    let mut total: u64 = files.iter().map(|(_, len, _)| len).sum();
    for (_, len, p) in &files {
        if total <= max_bytes {
            break;
        }
        if p != keep && std::fs::remove_file(p).is_ok() {
            total = total.saturating_sub(*len);
        }
    }
}

/// Build metadata for a saved pcap by reading its size + counting records.
fn meta_for(path: &Path) -> Option<EvidenceMeta> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let evidence_id = path.file_stem()?.to_str()?.to_string();
    let created_at: DateTime<Utc> = meta.modified().ok()?.into();
    Some(EvidenceMeta {
        evidence_id,
        frame_count: count_frames(path),
        size_bytes: meta.len(),
        created_at: created_at.to_rfc3339(),
    })
}

/// Count complete records in a pcap (over the whole file).
fn count_frames(path: &Path) -> u64 {
    let mut n = 0u64;
    let _ = scan_pcap(path, &mut |_, _, _| {
        n += 1;
        Ok(())
    });
    n
}

/// A temp file that is removed on drop unless persisted, so an error or a panic
/// mid-extraction leaves nothing behind.
struct TempFile(Option<PathBuf>);

impl TempFile {
    fn persist(mut self, to: &Path) -> io::Result<()> {
        std::fs::rename(self.0.as_ref().expect("not yet persisted"), to)?;
        self.0 = None;
        Ok(())
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Run the filtered extraction synchronously into `out`, via a temp file that is
/// renamed into place only on success; returns (frame_count, byte_count).
fn extract(
    ring_dir: &Path,
    macs: &HashSet<[u8; 6]>,
    start_sec: u32,
    end_sec: u32,
    deadline: Instant,
    out: &Path,
) -> io::Result<(u64, u64)> {
    let path = out.with_extension("pcap.tmp");
    let file = std::fs::File::create(&path)?;
    let tmp = TempFile(Some(path));
    let counts = write_filtered(BufWriter::new(file), ring_dir, macs, start_sec, end_sec, deadline)?;
    tmp.persist(out)?;
    Ok(counts)
}

/// Write the window's kept frames as a pcap to `out`; any write error fails it.
fn write_filtered(
    out: impl Write,
    ring_dir: &Path,
    macs: &HashSet<[u8; 6]>,
    start_sec: u32,
    end_sec: u32,
    deadline: Instant,
) -> io::Result<(u64, u64)> {
    let mut writer = PcapWriter::new(out)?;
    scan_window(ring_dir, start_sec, end_sec, deadline, |ts_sec, ts_usec, frame| {
        if keep_frame(frame, macs) {
            writer.write_frame(ts_sec, ts_usec, frame)?;
        }
        Ok(())
    })?;
    writer.flush()?;
    Ok((writer.frames, writer.bytes))
}

/// Keep a frame if it touches a conflicting MAC, is L2 broadcast, or is IPv6
/// multicast (33:33:*). Frames shorter than an Ethernet header are dropped.
fn keep_frame(frame: &[u8], macs: &HashSet<[u8; 6]>) -> bool {
    if frame.len() < 14 {
        return false;
    }
    let dst: [u8; 6] = frame[0..6].try_into().unwrap();
    let src: [u8; 6] = frame[6..12].try_into().unwrap();
    if dst == [0xff; 6] {
        return true; // L2 broadcast (ARP requests)
    }
    if dst[0] == 0x33 && dst[1] == 0x33 {
        return true; // IPv6 multicast (NDP)
    }
    macs.contains(&src) || macs.contains(&dst)
}

/// Evidence ids are UUIDs from lg-server; allow only token chars to block path
/// traversal in the download handler.
fn is_safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_broadcast_multicast_and_matching_macs() {
        let mac = [0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x01];
        let macs: HashSet<[u8; 6]> = [mac].into_iter().collect();
        let mut bcast = vec![0xff; 6];
        bcast.extend_from_slice(&[0x0a, 0, 0, 0, 0, 0x02]);
        bcast.extend_from_slice(&[0x08, 0x06]); // ARP ethertype
        assert!(keep_frame(&bcast, &macs));

        let mut mcast = vec![0x33, 0x33, 0, 0, 0, 0x01];
        mcast.extend_from_slice(&[0x0a, 0, 0, 0, 0, 0x03]);
        mcast.extend_from_slice(&[0x86, 0xdd]);
        assert!(keep_frame(&mcast, &macs));

        // Unicast to/from our MAC.
        let mut hit = vec![0x0a, 0, 0, 0, 0, 0x04];
        hit.extend_from_slice(&mac); // src = conflicting MAC
        hit.extend_from_slice(&[0x08, 0x06]);
        assert!(keep_frame(&hit, &macs));

        // Unrelated unicast between two other hosts → dropped.
        let mut miss = vec![0x0a, 0, 0, 0, 0, 0x05];
        miss.extend_from_slice(&[0x0a, 0, 0, 0, 0, 0x06]);
        miss.extend_from_slice(&[0x08, 0x06]);
        assert!(!keep_frame(&miss, &macs));
    }

    #[test]
    fn counts_complete_pcap_records_only() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("x.pcap");
        assert_eq!(count_frames(&p), 0, "missing file");

        let mut w = PcapWriter::new(Vec::new()).unwrap();
        for i in 0..3 {
            w.write_frame(i, 0, &[0xab; 60]).unwrap();
        }
        let mut bytes = w.into_inner();
        std::fs::write(&p, &bytes[..24]).unwrap();
        assert_eq!(count_frames(&p), 0, "header only");
        std::fs::write(&p, &bytes).unwrap();
        assert_eq!(count_frames(&p), 3);

        // A trailing record header claiming 60 bytes with only 10 present.
        bytes.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 60, 0, 0, 0, 60, 0, 0, 0]);
        bytes.extend_from_slice(&[0; 10]);
        std::fs::write(&p, &bytes).unwrap();
        assert_eq!(count_frames(&p), 3, "truncated trailing record ignored");
    }

    #[test]
    fn rejects_unsafe_ids() {
        assert!(is_safe_id("3b9b0e2e-1c2d-4f5a-9e6b-7a8c9d0e1f23"));
        assert!(!is_safe_id("../etc/passwd"));
        assert!(!is_safe_id("a/b"));
        assert!(!is_safe_id(""));
    }

    // Build a minimal Ethernet frame: dst(6) + src(6) + ethertype(2) + 2 pad.
    fn frame(dst: [u8; 6], src: [u8; 6], ethertype: [u8; 2]) -> Vec<u8> {
        let mut f = Vec::with_capacity(16);
        f.extend_from_slice(&dst);
        f.extend_from_slice(&src);
        f.extend_from_slice(&ethertype);
        f.extend_from_slice(&[0xde, 0xad]);
        f
    }

    #[tokio::test]
    async fn ring_to_filtered_extraction_round_trip() {
        use crate::ringbuf::{run_ring_writer, CapturedFrame, RingConfig};

        let tmp = tempfile::tempdir().unwrap();
        let ring_dir = tmp.path().join("ring");
        let snap_dir = tmp.path().join("snap");

        let rogue = [0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x01];
        let other_a = [0x0a, 0, 0, 0, 0, 0x10];
        let other_b = [0x0a, 0, 0, 0, 0, 0x11];
        let arp = [0x08, 0x06];
        let v6 = [0x86, 0xdd];

        // Feed frames through the ring writer, then close the channel so it drains.
        let (tx, rx) = std::sync::mpsc::sync_channel::<CapturedFrame>(64);
        // In window (ts 1000), kept: rogue unicast, broadcast, IPv6 multicast.
        tx.send(CapturedFrame { ts_sec: 1000, ts_usec: 0, data: frame(other_a, rogue, arp) }).unwrap();
        tx.send(CapturedFrame { ts_sec: 1000, ts_usec: 1, data: frame([0xff; 6], other_a, arp) }).unwrap();
        tx.send(CapturedFrame { ts_sec: 1000, ts_usec: 2, data: frame([0x33, 0x33, 0, 0, 0, 1], other_a, v6) }).unwrap();
        // In window but unrelated unicast → dropped by filter.
        tx.send(CapturedFrame { ts_sec: 1000, ts_usec: 3, data: frame(other_a, other_b, arp) }).unwrap();
        // Matches the MAC but OUTSIDE the window → dropped by time.
        tx.send(CapturedFrame { ts_sec: 5000, ts_usec: 0, data: frame(other_a, rogue, arp) }).unwrap();
        drop(tx);
        run_ring_writer(rx, RingConfig::new(ring_dir.clone(), 3600, 100 << 20));

        let store = EvidenceStore::new(snap_dir, ring_dir, 500 << 20).unwrap();
        let macs = vec!["aa:bb:cc:00:00:01".to_string()];
        match store.snapshot("evt-1", &macs, 900, 1100).await {
            SnapshotOutcome::Done(meta) => {
                assert_eq!(meta.frame_count, 3, "rogue-unicast + broadcast + multicast kept; rest filtered");
                assert_eq!(meta.evidence_id, "evt-1");
            }
            _ => panic!("expected a fresh extraction"),
        }

        // Idempotent: a second request returns the existing snapshot, no re-extract.
        match store.snapshot("evt-1", &macs, 900, 1100).await {
            SnapshotOutcome::Existing(meta) => assert_eq!(meta.frame_count, 3),
            _ => panic!("expected the existing snapshot"),
        }

        // The pcap is retrievable and listed.
        assert!(store.evidence_path("evt-1").is_some());
        assert_eq!(store.list().len(), 1);
        assert!(store.evidence_path("../escape").is_none(), "path traversal blocked");
    }

    /// Write `frames` (all at ts 1000) into a fresh ring under `dir`.
    fn ring_with(dir: &Path, frames: Vec<Vec<u8>>) {
        use crate::ringbuf::{run_ring_writer, CapturedFrame, RingConfig};
        let (tx, rx) = std::sync::mpsc::sync_channel::<CapturedFrame>(frames.len().max(1));
        for (i, data) in frames.into_iter().enumerate() {
            tx.send(CapturedFrame { ts_sec: 1000, ts_usec: i as u32, data }).unwrap();
        }
        drop(tx);
        run_ring_writer(rx, RingConfig::new(dir.to_path_buf(), 3600, 100 << 20));
    }

    fn far_deadline() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    /// Accepts `budget` bytes, then fails every write.
    struct FailAfter {
        budget: usize,
    }

    impl Write for FailAfter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.budget == 0 {
                return Err(io::Error::other("disk full"));
            }
            let n = buf.len().min(self.budget);
            self.budget -= n;
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_failed_frame_write_fails_the_extraction() {
        let tmp = tempfile::tempdir().unwrap();
        ring_with(tmp.path(), vec![frame([0xff; 6], [0x0a, 0, 0, 0, 0, 1], [0x08, 0x06])]);
        let macs = HashSet::new();

        // The global header fits; the first kept record does not.
        let out = FailAfter { budget: 24 };
        let err = write_filtered(out, tmp.path(), &macs, 900, 1100, far_deadline()).unwrap_err();
        assert_eq!(err.to_string(), "disk full");

        // Sanity: with a working writer the same scan succeeds.
        let (frames, _) = write_filtered(Vec::new(), tmp.path(), &macs, 900, 1100, far_deadline()).unwrap();
        assert_eq!(frames, 1);
    }

    #[test]
    fn an_expired_deadline_aborts_the_scan_and_leaves_no_file() {
        let tmp = tempfile::tempdir().unwrap();
        let ring = tmp.path().join("ring");
        ring_with(&ring, vec![frame([0xff; 6], [0x0a, 0, 0, 0, 0, 1], [0x08, 0x06])]);
        let out = tmp.path().join("evt.pcap");

        let err = extract(&ring, &HashSet::new(), 900, 1100, Instant::now(), &out).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(!out.exists(), "no evidence on timeout");
        assert!(!out.with_extension("pcap.tmp").exists(), "temp file cleaned up");
    }

    #[test]
    fn a_panicking_extraction_leaves_no_temp_file() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("evt.pcap.tmp");
        std::fs::write(&path, b"partial").unwrap();
        let result = std::panic::catch_unwind(|| {
            let _tmp = TempFile(Some(path.clone()));
            panic!("mid-extraction");
        });
        assert!(result.is_err());
        assert!(!path.exists());
    }

    #[test]
    fn startup_removes_temps_left_by_a_crash() {
        let tmp = tempfile::tempdir().unwrap();
        let snaps = tmp.path().join("snap");
        std::fs::create_dir_all(&snaps).unwrap();
        std::fs::write(snaps.join("evt-a.pcap.tmp"), b"partial").unwrap();
        std::fs::write(snaps.join("evt-b.pcap"), b"kept").unwrap();
        EvidenceStore::new(snaps.clone(), tmp.path().join("ring"), 500 << 20).unwrap();
        assert!(!snaps.join("evt-a.pcap.tmp").exists());
        assert!(snaps.join("evt-b.pcap").exists());
    }

    #[test]
    fn prune_never_deletes_the_pcap_just_written() {
        let tmp = tempfile::tempdir().unwrap();
        let (old, new) = (tmp.path().join("old.pcap"), tmp.path().join("new.pcap"));
        std::fs::write(&old, [0u8; 100]).unwrap();
        std::fs::write(&new, [0u8; 300]).unwrap();
        // Make `new` the older file, so oldest-first order alone would delete it.
        let t = std::time::SystemTime::now() - Duration::from_secs(60);
        std::fs::File::options().write(true).open(&new).unwrap().set_modified(t).unwrap();

        prune(tmp.path(), 200, &new);
        assert!(new.exists(), "the fresh pcap survives even over budget");
        assert!(!old.exists(), "older evidence makes room");
    }

    #[test]
    fn an_abandoned_scan_holds_its_slot_until_it_ends() {
        // Dropping a runtime waits for blocking tasks; a failed assertion would
        // then hang on the scan stuck in the FIFO, so shut down without waiting.
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            rt.block_on(abandoned_scan_holds_its_slot())
        }));
        rt.shutdown_background();
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    async fn abandoned_scan_holds_its_slot() {
        use std::os::unix::ffi::OsStrExt;

        let tmp = tempfile::tempdir().unwrap();
        let ring = tmp.path().join("ring");
        let snaps = tmp.path().join("snap");
        std::fs::create_dir_all(&ring).unwrap();
        // A FIFO "chunk": opening it blocks until a writer appears, standing in
        // for a scan stuck in blocking I/O that no cooperative check can interrupt.
        let fifo = ring.join("chunk-0000001000-000001.pcap");
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);

        let deadline = Duration::from_millis(100);
        let store = EvidenceStore { deadline, ..EvidenceStore::new(snaps, ring, 500 << 20).unwrap() };
        let macs = vec!["aa:bb:cc:00:00:01".to_string()];

        // The caller gives up at the deadline...
        assert!(matches!(store.snapshot("evt-a", &macs, 0, u32::MAX).await, SnapshotOutcome::Busy));
        // ...but the scan is still running, so its slots stay taken.
        assert_eq!(store.sem.available_permits(), 0, "permit held by the running scan");
        let t0 = Instant::now();
        assert!(matches!(store.snapshot("evt-b", &macs, 0, u32::MAX).await, SnapshotOutcome::Busy));
        assert!(t0.elapsed() < deadline, "refused at once; no second scan was started");
        assert!(matches!(store.snapshot("evt-a", &macs, 0, u32::MAX).await, SnapshotOutcome::InProgress));

        // Unblock the scan with one record; it sees the expired deadline and stops.
        let mut w = PcapWriter::new(Vec::new()).unwrap();
        w.write_frame(1000, 0, &frame([0xff; 6], [0x0a, 0, 0, 0, 0, 1], [0x08, 0x06])).unwrap();
        let (fifo_w, bytes) = (fifo.clone(), w.into_inner());
        tokio::task::spawn_blocking(move || std::fs::write(fifo_w, bytes)).await.unwrap().unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            while store.sem.available_permits() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("scan released its slot once it ended");
        assert!(store.evidence_path("evt-a").is_none(), "timed-out scan wrote no evidence");
        assert!(!store.pcap_path("evt-a").with_extension("pcap.tmp").exists());

        // With the slot free, a new extraction runs.
        std::fs::remove_file(&fifo).unwrap();
        assert!(matches!(store.snapshot("evt-b", &macs, 0, u32::MAX).await, SnapshotOutcome::Done(_)));
    }
}
