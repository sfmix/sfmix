use std::collections::{HashMap, HashSet};
use std::path::Path;

use anyhow::{Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::jsonfile;

const PEERINGDB_API_BASE: &str = "https://www.peeringdb.com/api/net";
const BATCH_SIZE: usize = 150;
const INTER_BATCH_DELAY_SECS: u64 = 2;
const USER_AGENT: &str = "sfmix-looking-glass/0.1";

/// Cached PeeringDB network record (subset of /api/net fields). The API
/// response deserializes straight into this type: every field defaults when
/// absent (PeeringDB omits or nulls some), and `fetched_at` is stamped on fetch.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PeeringdbNetwork {
    pub asn: u32,
    pub name: String,
    pub website: String,
    pub irr_as_set: String,
    pub info_type: String,
    pub policy_general: String,
    #[serde(deserialize_with = "null_as_zero")]
    pub info_prefixes4: u32,
    #[serde(deserialize_with = "null_as_zero")]
    pub info_prefixes6: u32,
    /// True if the network declares it never peers via route servers. Older
    /// on-disk caches without the field read back as `false`.
    pub info_never_via_route_servers: bool,
    /// When this entry was fetched (RFC 3339).
    pub fetched_at: String,
}

/// The full cache: ASN → PeeringdbNetwork, with metadata.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PeeringdbCache {
    /// When the cache was last successfully refreshed (RFC 3339).
    pub last_refresh: Option<String>,
    pub networks: HashMap<u32, PeeringdbNetwork>,
}

const LABEL: &str = "PeeringDB cache";

/// Load a PeeringDB cache from a JSON file. Returns empty cache if the file is
/// missing or unreadable.
pub fn load_cache(path: &Path) -> PeeringdbCache {
    let Some(cache) = jsonfile::load::<PeeringdbCache>(path, LABEL) else {
        return PeeringdbCache::default();
    };
    info!("Loaded PeeringDB cache from {} ({} entries)", path.display(), cache.networks.len());
    cache
}

/// Save the cache, logging (not returning) a failure.
fn save_cache(cache: &PeeringdbCache, path: &Path) {
    if let Err(e) = jsonfile::save_atomic(path, cache, LABEL) {
        warn!("Failed to save PeeringDB cache: {e}");
    }
}

/// Refresh the PeeringDB cache: fetch missing/stale entries, prune departed ASNs.
///
/// Batches are fetched independently; a failed batch is logged and its ASNs
/// keep their previous cached entries (see `merge_batches`). The merged cache
/// is persisted. If every batch fails, the current cache is returned unchanged
/// and nothing is written.
pub async fn refresh_cache(
    current: &PeeringdbCache,
    participant_asns: &[u32],
    ttl_secs: u64,
    cache_file: &Path,
) -> PeeringdbCache {
    let now = Utc::now();
    let cutoff = now - chrono::Duration::seconds(ttl_secs as i64);

    // Collect ASNs needing refresh
    let stale_asns: Vec<u32> = participant_asns
        .iter()
        .filter(|&&asn| {
            match current.networks.get(&asn) {
                None => true,
                Some(entry) => {
                    chrono::DateTime::parse_from_rfc3339(&entry.fetched_at)
                        .map(|t| t < cutoff)
                        .unwrap_or(true)
                }
            }
        })
        .copied()
        .collect();

    if !stale_asns.is_empty() {
        info!("PeeringDB: refreshing {} ASNs ({} total participants)",
            stale_asns.len(), participant_asns.len());
    }

    let client = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .unwrap_or_default();

    let mut batches = Vec::new();
    for (i, chunk) in stale_asns.chunks(BATCH_SIZE).enumerate() {
        if i > 0 {
            tokio::time::sleep(std::time::Duration::from_secs(INTER_BATCH_DELAY_SECS)).await;
        }

        let csv: String = chunk.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(",");
        let url = format!("{}?asn__in={}", PEERINGDB_API_BASE, csv);
        let result = fetch_batch(&client, &url).await;
        if let Err(e) = &result {
            warn!("PeeringDB batch {} ({} ASNs) failed, keeping cached entries: {e:#}", i + 1, chunk.len());
        }
        batches.push((chunk.to_vec(), result));
    }

    match merge_batches(current, participant_asns, batches, &now.to_rfc3339()) {
        Ok(merged) => {
            save_cache(&merged, cache_file);
            merged
        }
        Err(e) => {
            warn!("{e}; keeping cached data");
            current.clone()
        }
    }
}

/// One fetched batch: the ASNs requested and what PeeringDB returned.
type Batch = (Vec<u32>, Result<Vec<PeeringdbNetwork>>);

/// Merge fetched batches into `current`, stamping new entries with `now`.
///
/// Successful batches replace their entries; ASNs a successful batch asked for
/// but PeeringDB did not return become fresh tombstones, so they are not asked
/// for again until the TTL expires. ASNs in failed batches keep whatever was
/// cached. Departed ASNs are pruned.
/// Errors only when there were batches and every one failed.
fn merge_batches(
    current: &PeeringdbCache,
    participant_asns: &[u32],
    batches: Vec<Batch>,
    now: &str,
) -> Result<PeeringdbCache> {
    let total = batches.len();
    let mut merged = current.clone();
    let mut ok_batches = 0;
    let mut fetched = 0;

    for (requested, result) in batches {
        let Ok(networks) = result else { continue };
        ok_batches += 1;
        let mut returned = HashSet::new();
        for net in networks {
            returned.insert(net.asn);
            merged.networks.insert(net.asn, PeeringdbNetwork { fetched_at: now.to_string(), ..net });
        }
        fetched += returned.len();
        // Tombstones for ASNs PeeringDB has no record of (never had, or deleted)
        for asn in requested {
            if !returned.contains(&asn) {
                merged.networks.insert(asn, PeeringdbNetwork { asn, fetched_at: now.to_string(), ..Default::default() });
            }
        }
    }

    if total > 0 && ok_batches == 0 {
        anyhow::bail!("PeeringDB: all {total} batches failed");
    }

    // Prune ASNs no longer in participant list
    let asn_set: HashSet<u32> = participant_asns.iter().copied().collect();
    let before = merged.networks.len();
    merged.networks.retain(|asn, _| asn_set.contains(asn));
    let pruned = before - merged.networks.len();

    if ok_batches > 0 {
        merged.last_refresh = Some(now.to_string());
    }
    if total > 0 || pruned > 0 {
        info!("PeeringDB: cache now has {} entries (fetched {fetched}, {}/{total} batches ok, pruned {pruned}, {} participants)",
            merged.networks.len(), ok_batches, participant_asns.len());
    }
    Ok(merged)
}

/// PeeringDB API response wrapper.
#[derive(Debug, Deserialize)]
struct PeeringdbApiResponse {
    data: Vec<PeeringdbNetwork>,
}

fn null_as_zero<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    Option::<u32>::deserialize(d).map(|o| o.unwrap_or(0))
}

async fn fetch_batch(client: &reqwest::Client, url: &str) -> Result<Vec<PeeringdbNetwork>> {
    let resp = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;

    if !resp.status().is_success() {
        anyhow::bail!("PeeringDB returned HTTP {}", resp.status());
    }

    let body: PeeringdbApiResponse = resp
        .json()
        .await
        .context("parsing PeeringDB response")?;

    Ok(body.data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_cache_roundtrip() {
        let cache = PeeringdbCache::default();
        let json = serde_json::to_string(&cache).unwrap();
        let parsed: PeeringdbCache = serde_json::from_str(&json).unwrap();
        assert!(parsed.networks.is_empty());
        assert!(parsed.last_refresh.is_none());
    }

    #[test]
    fn legacy_cache_without_flag_loads_as_false() {
        // An on-disk entry written before info_never_via_route_servers existed
        // must still deserialize, defaulting the missing flag to false.
        let json = r#"{
            "last_refresh": null,
            "networks": {
                "64496": {
                    "asn": 64496, "name": "Example Net", "website": "", "irr_as_set": "",
                    "info_type": "", "policy_general": "",
                    "info_prefixes4": 0, "info_prefixes6": 0,
                    "fetched_at": "2026-06-08T00:00:00+00:00"
                }
            }
        }"#;
        let parsed: PeeringdbCache = serde_json::from_str(json).unwrap();
        assert!(!parsed.networks[&64496].info_never_via_route_servers);
    }

    #[test]
    fn on_disk_format_is_stable() {
        let mut cache = PeeringdbCache::default();
        cache.networks.insert(64496, PeeringdbNetwork {
            asn: 64496,
            name: "Example Net".to_string(),
            website: "https://example.net".to_string(),
            irr_as_set: "AS-EXAMPLE".to_string(),
            info_type: "NSP".to_string(),
            policy_general: "Open".to_string(),
            info_prefixes4: 10,
            info_prefixes6: 5,
            info_never_via_route_servers: true,
            fetched_at: "2026-06-08T00:00:00+00:00".to_string(),
        });
        cache.last_refresh = Some("2026-06-08T00:00:00+00:00".to_string());
        let expected = r#"{
  "last_refresh": "2026-06-08T00:00:00+00:00",
  "networks": {
    "64496": {
      "asn": 64496,
      "name": "Example Net",
      "website": "https://example.net",
      "irr_as_set": "AS-EXAMPLE",
      "info_type": "NSP",
      "policy_general": "Open",
      "info_prefixes4": 10,
      "info_prefixes6": 5,
      "info_never_via_route_servers": true,
      "fetched_at": "2026-06-08T00:00:00+00:00"
    }
  }
}"#;
        assert_eq!(serde_json::to_string_pretty(&cache).unwrap(), expected);
        let parsed: PeeringdbCache = serde_json::from_str(expected).unwrap();
        assert!(parsed.networks[&64496].info_never_via_route_servers);
        assert_eq!(parsed.networks[&64496].website, "https://example.net");
    }

    #[test]
    fn api_response_tolerates_nulls_and_missing_fields() {
        let body = r#"{"data": [
            {"asn": 64496, "name": "Example Net", "website": "https://example.net",
             "irr_as_set": "AS-EXAMPLE", "info_type": "NSP", "policy_general": "Open",
             "info_prefixes4": null, "info_prefixes6": 7,
             "info_never_via_route_servers": true, "id": 1, "status": "ok"},
            {"asn": 64497}
        ]}"#;
        let parsed: PeeringdbApiResponse = serde_json::from_str(body).unwrap();
        assert_eq!(parsed.data.len(), 2);
        let a = &parsed.data[0];
        assert_eq!((a.asn, a.name.as_str(), a.info_prefixes4, a.info_prefixes6), (64496, "Example Net", 0, 7));
        assert!(a.info_never_via_route_servers);
        let b = &parsed.data[1];
        assert_eq!((b.asn, b.name.as_str(), b.info_prefixes4), (64497, "", 0));
        assert!(!b.info_never_via_route_servers);
    }

    #[test]
    fn load_nonexistent_file() {
        let cache = load_cache(Path::new("/tmp/nonexistent-peeringdb-cache.json"));
        assert!(cache.networks.is_empty());
    }

    #[test]
    fn save_and_load_cache() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peeringdb-cache.json");

        let mut cache = PeeringdbCache::default();
        cache.networks.insert(64497, PeeringdbNetwork {
            asn: 64497,
            name: "Example Content".to_string(),
            fetched_at: "2026-06-08T12:00:00+00:00".to_string(),
            ..Default::default()
        });
        cache.last_refresh = Some("2026-06-08T12:00:00+00:00".to_string());

        save_cache(&cache, &path);
        let loaded = load_cache(&path);
        assert_eq!(loaded.networks.len(), 1);
        assert_eq!(loaded.networks[&64497].name, "Example Content");
    }

    fn net(asn: u32, name: &str, fetched_at: &str) -> PeeringdbNetwork {
        PeeringdbNetwork { asn, name: name.to_string(), fetched_at: fetched_at.to_string(), ..Default::default() }
    }

    const OLD: &str = "2026-01-01T00:00:00+00:00";
    const NOW: &str = "2026-06-08T00:00:00+00:00";

    fn old_cache() -> PeeringdbCache {
        let mut cache = PeeringdbCache { last_refresh: Some(OLD.to_string()), ..Default::default() };
        for (asn, name) in [(64496, "Old A"), (64497, "Old B"), (64498, "Old C"), (64500, "Gone"), (64511, "Departed")] {
            cache.networks.insert(asn, net(asn, name, OLD));
        }
        cache
    }

    #[test]
    fn merge_partial_failure_keeps_old_entries_for_failed_batch() {
        let participants = [64496, 64497, 64498, 64499, 64500, 65536, 65537];
        let batches: Vec<Batch> = vec![
            // ok: 64496 updated, 64499 new; 64500 (cached) and 65536 asked but
            // not returned → fresh tombstones
            (vec![64496, 64499, 64500, 65536], Ok(vec![net(64496, "New A", ""), net(64499, "New D", "")])),
            // failed: 64497 keeps its old entry, 65537 (uncached) stays absent
            (vec![64497, 65537], Err(anyhow::anyhow!("PeeringDB returned HTTP 429"))),
        ];
        let merged = merge_batches(&old_cache(), &participants, batches, NOW).unwrap();

        assert_eq!(merged.networks[&64496].name, "New A");
        assert_eq!(merged.networks[&64496].fetched_at, NOW);
        assert_eq!(merged.networks[&64499].name, "New D");
        assert_eq!((merged.networks[&65536].name.as_str(), merged.networks[&65536].fetched_at.as_str()), ("", NOW));
        assert_eq!((merged.networks[&64500].name.as_str(), merged.networks[&64500].fetched_at.as_str()), ("", NOW));
        assert_eq!((merged.networks[&64497].name.as_str(), merged.networks[&64497].fetched_at.as_str()), ("Old B", OLD));
        assert!(!merged.networks.contains_key(&65537), "failed-batch ASN must not be tombstoned");
        assert_eq!(merged.networks[&64498].name, "Old C", "fresh entry not in any batch is untouched");
        assert!(!merged.networks.contains_key(&64511), "departed ASN pruned");
        assert_eq!(merged.last_refresh.as_deref(), Some(NOW));
    }

    #[test]
    fn merge_all_batches_failed_is_an_error() {
        let batches: Vec<Batch> = vec![
            (vec![64496], Err(anyhow::anyhow!("timeout"))),
            (vec![64497], Err(anyhow::anyhow!("PeeringDB returned HTTP 429"))),
        ];
        assert!(merge_batches(&old_cache(), &[64496, 64497], batches, NOW).is_err());
    }

    #[test]
    fn merge_no_batches_only_prunes() {
        let merged = merge_batches(&old_cache(), &[64496, 64497, 64498], Vec::new(), NOW).unwrap();
        assert_eq!(merged.networks.len(), 3);
        assert_eq!(merged.last_refresh.as_deref(), Some(OLD), "nothing fetched, last_refresh unchanged");
    }

    #[tokio::test]
    async fn refresh_prunes_departed_asns() {
        let fresh = |asn, name: &str| PeeringdbNetwork {
            asn,
            name: name.to_string(),
            fetched_at: Utc::now().to_rfc3339(),
            ..Default::default()
        };
        let mut cache = PeeringdbCache::default();
        // Entry for ASN that's no longer a participant
        cache.networks.insert(64511, fresh(64511, "Gone Network"));
        // Fresh entry for current participant
        cache.networks.insert(64496, fresh(64496, "Example Net"));

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test-cache.json");

        // Only 64496 is still a participant
        let result = refresh_cache(&cache, &[64496], 86400, &path).await;
        assert!(result.networks.contains_key(&64496));
        assert!(!result.networks.contains_key(&64511));
        assert_eq!(load_cache(&path).networks.len(), 1, "prune-only path persists");
    }
}
