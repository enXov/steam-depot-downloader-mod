//! CDN HTTP client: chunk GETs with DepotDownloader's retry matrix (timeouts, dropped
//! connections, 5xx and corrupt chunk content rotate servers; 401/403/404 and a wrong depot
//! key are terminal for the depot).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use tokio_util::sync::CancellationToken;

use crate::cdn::CdnServer;
use crate::cdn::chunk::{ChunkFailure, ChunkFailureKind};
use crate::error::{Error, Result};

/// Decrypt failures tolerated per chunk before it is declared a wrong depot key (see
/// [`CdnClient::fetch_chunk`]).
const MAX_DECRYPT_FAILURES: u32 = 2;

/// Maximum full passes across the server list for retryable failures.
const MAX_RETRY_PASSES: usize = 3;
/// Upper bound on total attempts across multiple passes (still tries every server at least once
/// if `servers.len() > MAX_TOTAL_ATTEMPTS`).
const MAX_TOTAL_ATTEMPTS: usize = 32;
/// Initial delay before starting a second pass across the server list (doubles per pass).
const RETRY_BASE_DELAY_MS: u64 = 250;
const RETRY_MAX_DELAY_MS: u64 = 4_000;

/// Round-robin CDN client shared by all download tasks of a run.
pub(crate) struct CdnClient {
    http: reqwest::Client,
    servers: Vec<CdnServer>,
    cursor: Arc<AtomicUsize>,
}

impl CdnClient {
    pub(crate) fn new(http: reqwest::Client, servers: Vec<CdnServer>, app_id: u32) -> Result<Self> {
        let servers: Vec<CdnServer> = servers
            .into_iter()
            .filter(|server| server.serves_app(app_id))
            .collect();
        if servers.is_empty() {
            return Err(Error::NoCdnServers);
        }
        Ok(CdnClient {
            http,
            servers,
            cursor: Arc::new(AtomicUsize::new(0)),
        })
    }

    pub(crate) fn server_count(&self) -> usize {
        self.servers.len()
    }

    /// Download a chunk and hand it to `process` (decrypt → decompress → verify → write),
    /// rotating across every known server across bounded passes until one copy processes cleanly.
    ///
    /// The first pass tries every server with no sleep. Subsequent passes (up to
    /// [`MAX_RETRY_PASSES`] passes, capped at [`MAX_TOTAL_ATTEMPTS`] total attempts) wait with
    /// cancellable exponential backoff starting at [`RETRY_BASE_DELAY_MS`] up to
    /// [`RETRY_MAX_DELAY_MS`].
    ///
    /// Retry semantics (mirroring DepotDownloader):
    /// - reqwest transport/protocol/decode/redirect failure or HTTP 408/425/429/5xx → try next
    ///   server;
    /// - HTTP 401/403/404 → fatal (`Error::HttpStatus`); this crate cannot mint CDN auth
    ///   tokens (that requires a CM session which does not exist here);
    /// - wrong length → treated as a corrupt server response → next server;
    /// - content that decrypts but does not decompress/verify → corrupt response → next server;
    /// - decryption failure → almost always a wrong depot key, which no server can fix, but a
    ///   corrupted final block looks identical: one more server is tried, a second decrypt
    ///   failure is fatal;
    /// - local (disk write) failure → fatal.
    ///
    /// Returns the number of network bytes of the copy that succeeded. Cancellation cuts short
    /// an in-flight request or retry backoff, never a chunk mid-write.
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
        let start = self.cursor.fetch_add(1, Ordering::Relaxed) % count;
        let max_attempts = count.max(
            count
                .saturating_mul(MAX_RETRY_PASSES)
                .min(MAX_TOTAL_ATTEMPTS),
        );
        let mut last_error: Option<Error> = None;
        let mut decrypt_failures = 0u32;

        for attempt in 0..max_attempts {
            if cancel.is_cancelled() {
                return Err(Error::Cancelled);
            }
            if attempt >= count && attempt.is_multiple_of(count) {
                let pass = attempt / count;
                let shift = (pass - 1).min(4) as u32;
                let delay_ms = RETRY_BASE_DELAY_MS
                    .saturating_mul(1u64 << shift)
                    .min(RETRY_MAX_DELAY_MS);
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(Error::Cancelled),
                    _ = tokio::time::sleep(std::time::Duration::from_millis(delay_ms)) => {}
                }
            }
            let server = &self.servers[(start + attempt) % count];
            let url = server.chunk_url(depot_id, chunk_id_hex);

            let fetched = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(Error::Cancelled),
                fetched = self.get(&url) => fetched,
            };
            let bytes = match fetched {
                Ok(bytes) => bytes,
                Err(error) if error.rotates_cdn_server() => {
                    last_error = Some(error);
                    continue;
                }
                Err(fatal) => return Err(fatal),
            };

            if expected_compressed_len != 0 && bytes.len() != expected_compressed_len as usize {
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
                Ok(()) => return Ok(network_len),
                Err(failure) => match failure.kind {
                    ChunkFailureKind::Corrupt => last_error = Some(failure.error),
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

    async fn get(&self, url: &str) -> Result<Bytes> {
        let response = self.http.get(url).send().await?;
        let status = response.status();
        if !status.is_success() {
            return Err(Error::HttpStatus {
                status: status.as_u16(),
                url: url.to_owned(),
            });
        }
        // `Response::bytes` already hands back the body as one `Bytes`; converting it into a
        // Vec would copy the whole chunk a second time on its way to the chunk pipeline.
        Ok(response.bytes().await?)
    }
}

#[cfg(test)]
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
