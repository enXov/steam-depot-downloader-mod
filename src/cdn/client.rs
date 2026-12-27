//! CDN HTTP client: chunk GETs with adaptive lowest-load server pooling, per-server failure
//! cooldowns, bounded streaming, and DepotDownloader's retry matrix (timeouts, dropped
//! connections, 5xx and corrupt chunk content rotate servers; 401/403/404 and a wrong depot
//! key are terminal for the depot).

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use tokio_util::sync::CancellationToken;

use crate::cdn::CdnServer;
use crate::cdn::chunk::{ChunkFailure, ChunkFailureKind};
use crate::error::{Error, Result};

/// Hard upper bound on a single compressed chunk body over HTTP (32 MiB).
const MAX_CHUNK_COMPRESSED: usize = 32 * 1024 * 1024;

/// Decrypt failures tolerated per chunk before it is declared a wrong depot key.
const MAX_DECRYPT_FAILURES: u32 = 2;

/// Number of lowest-load servers kept in the primary active pool when Steam returns many nodes.
/// Keeps TCP/TLS connections warm without starving high-bandwidth regional edge sets.
const ACTIVE_SERVER_WINDOW: usize = 16;

/// Maximum servers attempted per pass before applying exponential backoff, so transient network
/// blips (1-2s Wi-Fi roams) sleep and recover instead of burning through 40 servers in 5ms.
const MAX_SERVERS_PER_PASS: usize = 8;

/// Maximum passes across candidate servers for retryable failures.
const MAX_RETRY_PASSES: usize = 3;
/// Upper bound on total attempts across passes.
const MAX_TOTAL_ATTEMPTS: usize = 32;
/// Initial delay before starting a subsequent retry pass (doubles per pass, plus jitter).
const RETRY_BASE_DELAY_MS: u64 = 250;
const RETRY_MAX_DELAY_MS: u64 = 4_000;

/// Base cooldown applied to a server after a retryable failure (doubles on consecutive failures).
const SERVER_COOLDOWN_BASE_MS: u64 = 15_000;
const SERVER_COOLDOWN_MAX_MS: u64 = 60_000;

struct ServerEntry {
    server: CdnServer,
    /// Milliseconds since `CdnClient::started` until which this server is benched.
    cooldown_until_ms: AtomicU64,
    consecutive_failures: AtomicU32,
}

impl ServerEntry {
    fn new(server: CdnServer) -> Self {
        ServerEntry {
            server,
            cooldown_until_ms: AtomicU64::new(0),
            consecutive_failures: AtomicU32::new(0),
        }
    }

    fn is_healthy(&self, now_ms: u64) -> bool {
        self.cooldown_until_ms.load(Ordering::Relaxed) <= now_ms
    }

    fn record_success(&self) {
        self.consecutive_failures.store(0, Ordering::Relaxed);
        self.cooldown_until_ms.store(0, Ordering::Relaxed);
    }

    fn record_failure(&self, now_ms: u64) {
        let prev = self.consecutive_failures.fetch_add(1, Ordering::Relaxed);
        let shift = prev.min(3);
        let penalty = SERVER_COOLDOWN_BASE_MS
            .saturating_mul(1u64 << shift)
            .min(SERVER_COOLDOWN_MAX_MS);
        self.cooldown_until_ms
            .store(now_ms.saturating_add(penalty), Ordering::Relaxed);
    }
}

/// Adaptive CDN client shared by all download tasks of a run.
pub(crate) struct CdnClient {
    http: reqwest::Client,
    servers: Vec<ServerEntry>,
    cursor: Arc<AtomicUsize>,
    started: Instant,
}

impl CdnClient {
    pub(crate) fn new(http: reqwest::Client, servers: Vec<CdnServer>, app_id: u32) -> Result<Self> {
        let servers: Vec<ServerEntry> = servers
            .into_iter()
            .filter(|server| server.serves_app(app_id))
            .map(ServerEntry::new)
            .collect();
        if servers.is_empty() {
            return Err(Error::NoCdnServers);
        }
        Ok(CdnClient {
            http,
            servers,
            cursor: Arc::new(AtomicUsize::new(0)),
            started: Instant::now(),
        })
    }

    pub(crate) fn server_count(&self) -> usize {
        self.servers.len()
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Build a prioritized server index list for one chunk:
    /// 1. Healthy servers in the lowest-load active window (rotated by `ticket`),
    /// 2. Healthy reserve servers beyond the active window,
    /// 3. Cooled-down servers as a last resort so all-benched scenarios still retry.
    fn pick_server_order(&self, ticket: usize, now_ms: u64) -> Vec<usize> {
        let count = self.servers.len();
        let active_len = count.min(ACTIVE_SERVER_WINDOW);
        let start = ticket % active_len;

        let mut order = Vec::with_capacity(count);
        let mut benched = Vec::new();

        for offset in 0..active_len {
            let idx = (start + offset) % active_len;
            if self.servers[idx].is_healthy(now_ms) {
                order.push(idx);
            } else {
                benched.push(idx);
            }
        }
        for (idx, entry) in self.servers.iter().enumerate().skip(active_len) {
            if entry.is_healthy(now_ms) {
                order.push(idx);
            } else {
                benched.push(idx);
            }
        }
        order.extend(benched);
        order
    }

    /// Download a chunk and hand it to `process` (decrypt -> decompress -> verify -> write),
    /// rotating across servers with per-server failure cooldowns and jittered exponential backoff.
    pub(crate) async fn fetch_chunk<F, Fut>(
        &self,
        depot_id: u32,
        chunk_id_hex: &str,
        expected_compressed_len: u32,
        cancel: &CancellationToken,
        mut process: F,
    ) -> Result<u64>
    where
        F: FnMut(Bytes) -> Fut,
        Fut: Future<Output = std::result::Result<(), ChunkFailure>>,
    {
        let count = self.servers.len();
        let ticket = self.cursor.fetch_add(1, Ordering::Relaxed);
        let pass_len = count.min(MAX_SERVERS_PER_PASS);
        let max_attempts = pass_len
            .saturating_mul(MAX_RETRY_PASSES)
            .max(count.min(MAX_TOTAL_ATTEMPTS))
            .min(MAX_TOTAL_ATTEMPTS);

        let mut last_error: Option<Error> = None;
        let mut decrypt_failures = 0u32;
        let mut order = self.pick_server_order(ticket, self.now_ms());

        for attempt in 0..max_attempts {
            if cancel.is_cancelled() {
                return Err(Error::Cancelled);
            }
            if attempt > 0 && attempt.is_multiple_of(pass_len) {
                let pass = attempt / pass_len;
                let shift = (pass - 1).min(4) as u32;
                let base = RETRY_BASE_DELAY_MS
                    .saturating_mul(1u64 << shift)
                    .min(RETRY_MAX_DELAY_MS);
                // Deterministic per-chunk jitter (0..25% of base) breaks lockstep thundering herds.
                let jitter =
                    ((ticket.wrapping_mul(2654435761) ^ attempt) as u64) % (base / 4).max(1);
                let delay_ms = base.saturating_add(jitter).min(RETRY_MAX_DELAY_MS);
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(Error::Cancelled),
                    _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
                }
                order = self.pick_server_order(ticket.wrapping_add(attempt), self.now_ms());
            }

            let entry = &self.servers[order[attempt % order.len()]];
            let url = entry.server.chunk_url(depot_id, chunk_id_hex);

            let fetched = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(Error::Cancelled),
                fetched = self.get(&url, chunk_id_hex, expected_compressed_len) => fetched,
            };
            let bytes = match fetched {
                Ok(bytes) => bytes,
                Err(error) if error.rotates_cdn_server() => {
                    entry.record_failure(self.now_ms());
                    last_error = Some(error);
                    continue;
                }
                Err(fatal) => return Err(fatal),
            };

            if expected_compressed_len != 0 && bytes.len() != expected_compressed_len as usize {
                entry.record_failure(self.now_ms());
                last_error = Some(Error::Chunk {
                    chunk_id: chunk_id_hex.to_owned(),
                    reason: format!(
                        "expected {expected_compressed_len} compressed bytes, got {}",
                        bytes.len()
                    ),
                });
                continue;
            }

            let network_len = bytes.len() as u64;
            match process(bytes).await {
                Ok(()) => {
                    entry.record_success();
                    return Ok(network_len);
                }
                Err(failure) => match failure.kind {
                    ChunkFailureKind::Corrupt => {
                        entry.record_failure(self.now_ms());
                        last_error = Some(failure.error);
                    }
                    ChunkFailureKind::Decrypt => {
                        decrypt_failures += 1;
                        if decrypt_failures >= MAX_DECRYPT_FAILURES {
                            return Err(failure.error);
                        }
                        last_error = Some(failure.error);
                    }
                    ChunkFailureKind::Local => return Err(failure.error),
                },
            }
        }

        Err(last_error.unwrap_or(Error::NoCdnServers))
    }

    async fn get(
        &self,
        url: &str,
        chunk_id_hex: &str,
        expected_compressed_len: u32,
    ) -> Result<Bytes> {
        let mut response = self.http.get(url).send().await?;
        let status = response.status();
        if !status.is_success() {
            return Err(Error::HttpStatus {
                status: status.as_u16(),
                url: url.to_owned(),
            });
        }

        let max_bytes = if expected_compressed_len != 0 {
            (expected_compressed_len as usize).min(MAX_CHUNK_COMPRESSED)
        } else {
            MAX_CHUNK_COMPRESSED
        };

        if let Some(cl) = response.content_length() {
            if expected_compressed_len != 0 && cl != u64::from(expected_compressed_len) {
                return Err(Error::Chunk {
                    chunk_id: chunk_id_hex.to_owned(),
                    reason: format!(
                        "CDN Content-Length {cl} does not match expected {expected_compressed_len}"
                    ),
                });
            }
            if cl > max_bytes as u64 {
                return Err(Error::Chunk {
                    chunk_id: chunk_id_hex.to_owned(),
                    reason: format!("CDN Content-Length {cl} exceeds chunk limit {max_bytes}"),
                });
            }
        }

        let initial_cap = if expected_compressed_len != 0 {
            max_bytes
        } else {
            response
                .content_length()
                .and_then(|cl| usize::try_from(cl).ok())
                .unwrap_or(64 * 1024)
                .min(max_bytes)
        };
        let mut buf = BytesMut::with_capacity(initial_cap);
        while let Some(part) = response.chunk().await? {
            if buf.len().saturating_add(part.len()) > max_bytes {
                return Err(Error::Chunk {
                    chunk_id: chunk_id_hex.to_owned(),
                    reason: format!("CDN chunk response exceeded limit {max_bytes} bytes"),
                });
            }
            buf.extend_from_slice(&part);
        }
        Ok(buf.freeze())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const DEPOT_ID: u32 = 481;
    const APP_ID: u32 = 480;
    const CHUNK_HEX: &str = "0123456789abcdef0123456789abcdef01234567";

    fn test_client(server: &MockServer) -> CdnClient {
        let addr = server.address().to_string();
        let cdn = CdnServer::http(&addr).expect("cdn server");
        CdnClient::new(reqwest::Client::new(), vec![cdn], APP_ID).expect("cdn client")
    }

    #[tokio::test]
    async fn single_server_recovers_after_transient_503() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/depot/{DEPOT_ID}/chunk/{CHUNK_HEX}")))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/depot/{DEPOT_ID}/chunk/{CHUNK_HEX}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"ok".to_vec()))
            .mount(&server)
            .await;

        let client = test_client(&server);
        let cancel = CancellationToken::new();
        let len = client
            .fetch_chunk(DEPOT_ID, CHUNK_HEX, 2, &cancel, |bytes| async move {
                assert_eq!(&bytes[..], b"ok");
                Ok(())
            })
            .await
            .expect("recovers on second pass");

        assert_eq!(len, 2);
        assert_eq!(server.received_requests().await.expect("requests").len(), 2);
    }

    #[tokio::test]
    async fn single_server_exhausts_retry_passes_on_persistent_503() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/depot/{DEPOT_ID}/chunk/{CHUNK_HEX}")))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;

        let client = test_client(&server);
        let cancel = CancellationToken::new();
        let err = client
            .fetch_chunk(DEPOT_ID, CHUNK_HEX, 0, &cancel, |_| async { Ok(()) })
            .await
            .expect_err("persistent 503 must fail");

        assert!(matches!(err, Error::HttpStatus { status: 503, .. }));
        assert_eq!(
            server.received_requests().await.expect("requests").len(),
            MAX_RETRY_PASSES
        );
    }

    #[tokio::test]
    async fn failing_server_is_benched_in_favor_of_healthy_sibling() {
        let bad = MockServer::start().await;
        let good = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path(format!("/depot/{DEPOT_ID}/chunk/{CHUNK_HEX}")))
            .respond_with(ResponseTemplate::new(503))
            .mount(&bad)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/depot/{DEPOT_ID}/chunk/{CHUNK_HEX}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"ok".to_vec()))
            .mount(&good)
            .await;

        let servers = vec![
            CdnServer::http(&bad.address().to_string()).expect("bad"),
            CdnServer::http(&good.address().to_string()).expect("good"),
        ];
        let client = CdnClient::new(reqwest::Client::new(), servers, APP_ID).expect("client");
        let cancel = CancellationToken::new();

        for _ in 0..8 {
            let len = client
                .fetch_chunk(DEPOT_ID, CHUNK_HEX, 2, &cancel, |_| async { Ok(()) })
                .await
                .expect("succeeds via good server");
            assert_eq!(len, 2);
        }

        // `bad` should be hit only once before entering cooldown, while `good` serves all 8.
        assert_eq!(bad.received_requests().await.expect("reqs").len(), 1);
        assert_eq!(good.received_requests().await.expect("reqs").len(), 8);
    }

    #[tokio::test]
    async fn oversized_response_is_rejected_by_length_check() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/depot/{DEPOT_ID}/chunk/{CHUNK_HEX}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'x'; 1024]))
            .mount(&server)
            .await;

        let client = test_client(&server);
        let cancel = CancellationToken::new();
        let err = client
            .fetch_chunk(DEPOT_ID, CHUNK_HEX, 16, &cancel, |_| async { Ok(()) })
            .await
            .expect_err("length mismatch must fail");
        assert!(matches!(err, Error::Chunk { .. }), "was: {err}");
    }

    #[tokio::test]
    async fn cancel_interrupts_retry_backoff() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/depot/{DEPOT_ID}/chunk/{CHUNK_HEX}")))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;

        let client = test_client(&server);
        let cancel = CancellationToken::new();
        let cancel_trigger = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            cancel_trigger.cancel();
        });

        let start = Instant::now();
        let err = client
            .fetch_chunk(DEPOT_ID, CHUNK_HEX, 0, &cancel, |_| async { Ok(()) })
            .await
            .expect_err("must be cancelled");
        let elapsed = start.elapsed();

        assert!(matches!(err, Error::Cancelled), "was: {err}");
        assert!(
            elapsed < Duration::from_millis(400),
            "backoff cancel took too long: {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn fatal_404_does_not_retry() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/depot/{DEPOT_ID}/chunk/{CHUNK_HEX}")))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let client = test_client(&server);
        let cancel = CancellationToken::new();
        let err = client
            .fetch_chunk(DEPOT_ID, CHUNK_HEX, 0, &cancel, |_| async { Ok(()) })
            .await
            .expect_err("404 must fail immediately");

        assert!(matches!(err, Error::HttpStatus { status: 404, .. }));
        assert_eq!(server.received_requests().await.expect("requests").len(), 1);
    }
}
