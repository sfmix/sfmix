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
/// Returns the updated cache. On fetch failure, returns the original cache
/// with stale data intact (graceful degradation).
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

    let asn_set: HashSet<u32> = participant_asns.iter().copied().collect();

    if stale_asns.is_empty() {
        // Prune only — no fetch needed
        let mut cache = current.clone();
        let before = cache.networks.len();
        cache.networks.retain(|asn, _| asn_set.contains(asn));
        if cache.networks.len() < before {
            info!("PeeringDB: pruned {} departed ASNs", before - cache.networks.len());
        }
        save_cache(&cache, cache_file);
        return cache;
    }

    info!("PeeringDB: refreshing {} ASNs ({} total participants)",
        stale_asns.len(), participant_asns.len());

    let client = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .unwrap_or_default();

    let mut merged = current.clone();
    let now_str = now.to_rfc3339();
    let mut fetched_asns = HashSet::new();

    for (i, chunk) in stale_asns.chunks(BATCH_SIZE).enumerate() {
        if i > 0 {
            tokio::time::sleep(std::time::Duration::from_secs(INTER_BATCH_DELAY_SECS)).await;
        }

        let csv: String = chunk.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(",");
        let url = format!("{}?asn__in={}", PEERINGDB_API_BASE, csv);

        match fetch_batch(&client, &url).await {
            Ok(networks) => {
                for net in networks {
                    fetched_asns.insert(net.asn);
                    merged.networks.insert(net.asn, PeeringdbNetwork { fetched_at: now_str.clone(), ..net });
                }
            }
            Err(e) => {
                warn!("PeeringDB batch fetch failed: {e}");
                // Graceful degradation: keep stale data
                return merged;
            }
        }
    }

    // Store tombstones for ASNs not returned by PeeringDB (private networks)
    for &asn in &stale_asns {
        if !fetched_asns.contains(&asn) && !merged.networks.contains_key(&asn) {
            merged.networks.insert(asn, PeeringdbNetwork { asn, fetched_at: now_str.clone(), ..Default::default() });
        }
    }

    // Prune ASNs no longer in participant list
    merged.networks.retain(|asn, _| asn_set.contains(asn));

    merged.last_refresh = Some(now_str);

    info!("PeeringDB: cache now has {} entries (fetched {}, total participants {})",
        merged.networks.len(), fetched_asns.len(), participant_asns.len());

    save_cache(&merged, cache_file);

    merged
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
