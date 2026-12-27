//! CDN server discovery through Steam's public WebAPI
//! (`IContentServerDirectoryService/GetServersForSteamPipe`).
//!
//! No Steam login is required for this endpoint: with no `cell_id` provided Steam answers with
//! servers appropriate for the caller's IP geolocation, i.e. "the closest CDN" for free.

use bytes::BytesMut;
use prost::Message;
use steam_protobuf_rs::CContentServerDirectoryGetServersForSteamPipeResponse;

use crate::error::{Error, Result};

const DIRECTORY_URL: &str = "https://api.steampowered.com/IContentServerDirectoryService/GetServersForSteamPipe/v1/?format=protobuf_raw";

/// Hard upper bound on Steam content server directory responses (4 MiB).
const MAX_DIRECTORY_BYTES: usize = 4 * 1024 * 1024;

/// One usable Steam CDN/cache server.
///
/// Public so callers can inject explicit servers (LAN caches, test fixtures) through
/// [`crate::DepotDownloaderBuilder::cdn_servers`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq)]
pub struct CdnServer {
    /// Hostname or IP address (without port; IPv6 addresses without surrounding brackets).
    pub host: String,
    pub port: u16,
    pub https: bool,
    /// Load metric; lower is preferred (DepotDownloader's ordering).
    pub weighted_load: f32,
    /// When non-empty, the server only serves these app ids.
    pub allowed_app_ids: Vec<u32>,
}

impl CdnServer {
    /// Plain-HTTP server from a `host[:port]` (or `[ipv6][:port]`) address (tests, LAN caches).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidConfig`] if the address contains a URL scheme, invalid host
    /// characters, or an invalid port.
    pub fn http(address: &str) -> Result<Self> {
        Self::from_address(address, false)
    }

    /// HTTPS server from a `host[:port]` (or `[ipv6][:port]`) address.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidConfig`] if the address contains a URL scheme, invalid host
    /// characters, or an invalid port.
    pub fn https(address: &str) -> Result<Self> {
        Self::from_address(address, true)
    }

    fn from_address(address: &str, https: bool) -> Result<Self> {
        let trimmed = address.trim();
        if trimmed.is_empty()
            || trimmed.contains("://")
            || trimmed.contains('/')
            || trimmed.contains('?')
            || trimmed.contains('#')
            || trimmed.contains('@')
            || trimmed.chars().any(char::is_whitespace)
        {
            return Err(Error::InvalidConfig(format!(
                "invalid CDN address '{address}'"
            )));
        }

        let default_port = if https { 443 } else { 80 };
        let (raw_host, port) = if let Some(rest) = trimmed.strip_prefix('[') {
            let (ipv6, tail) = rest.split_once(']').ok_or_else(|| {
                Error::InvalidConfig(format!("unclosed IPv6 bracket in CDN address '{address}'"))
            })?;
            let port = if tail.is_empty() {
                default_port
            } else if let Some(port_str) = tail.strip_prefix(':') {
                port_str.parse::<u16>().map_err(|_| {
                    Error::InvalidConfig(format!("invalid port in CDN address '{address}'"))
                })?
            } else {
                return Err(Error::InvalidConfig(format!(
                    "invalid CDN address '{address}'"
                )));
            };
            (format!("[{ipv6}]"), port)
        } else {
            // Bare IPv6 without brackets has multiple colons; reject cleanly instead of
            // misparsing the last hex group as a port.
            let colon_count = trimmed.bytes().filter(|&b| b == b':').count();
            if colon_count > 1 {
                return Err(Error::InvalidConfig(format!(
                    "IPv6 CDN address '{address}' must be enclosed in brackets (e.g. '[::1]:8080')"
                )));
            }
            match trimmed.rsplit_once(':') {
                Some((host, port_str)) => {
                    let port = port_str.parse::<u16>().map_err(|_| {
                        Error::InvalidConfig(format!("invalid port in CDN address '{address}'"))
                    })?;
                    (host.to_owned(), port)
                }
                None => (trimmed.to_owned(), default_port),
            }
        };

        // Validate host syntax through `url::Host::parse` to prevent authority/path injection.
        let parsed_host = url::Host::parse(&raw_host).map_err(|_| {
            Error::InvalidConfig(format!("invalid host in CDN address '{address}'"))
        })?;
        let host = match parsed_host {
            url::Host::Domain(domain) => domain,
            url::Host::Ipv4(ip) => ip.to_string(),
            url::Host::Ipv6(ip) => ip.to_string(),
        };

        Ok(CdnServer {
            host,
            port,
            https,
            weighted_load: 0.0,
            allowed_app_ids: Vec::new(),
        })
    }

    /// Whether this server serves content for `app_id`.
    #[must_use]
    pub fn serves_app(&self, app_id: u32) -> bool {
        self.allowed_app_ids.is_empty() || self.allowed_app_ids.contains(&app_id)
    }

    pub(crate) fn chunk_url(&self, depot_id: u32, chunk_hex: &str) -> String {
        let scheme = if self.https { "https" } else { "http" };
        if self.host.contains(':') {
            format!(
                "{scheme}://[{}]:{}/depot/{depot_id}/chunk/{chunk_hex}",
                self.host, self.port
            )
        } else {
            format!(
                "{scheme}://{}:{}/depot/{depot_id}/chunk/{chunk_hex}",
                self.host, self.port
            )
        }
    }

    fn from_proto(server: steam_protobuf_rs::CContentServerDirectoryServerInfo) -> Option<Self> {
        let ty = server.r#type.unwrap_or_default();
        if ty != "SteamCache" && ty != "CDN" {
            return None;
        }
        if server.steam_china_only.unwrap_or(false) {
            return None;
        }
        if server.use_as_proxy.unwrap_or(false) {
            return None;
        }

        let raw_host = server
            .vhost
            .filter(|v| !v.is_empty())
            .or(server.host)
            .filter(|h| !h.is_empty())?;

        // Steam returns `"mandatory"`, `"optional"`, or `"unavailable"` (plus `"prefer"` in
        // some legacy responses); use HTTPS whenever the server supports it.
        let https = matches!(
            server.https_support.as_deref(),
            Some("mandatory") | Some("optional") | Some("prefer")
        );

        let mut cdn = Self::from_address(&raw_host, https).ok()?;
        let load = server.weighted_load.unwrap_or(f32::MAX);
        cdn.weighted_load = if load.is_finite() { load } else { f32::MAX };
        cdn.allowed_app_ids = server.allowed_app_ids;
        Some(cdn)
    }
}

/// Query Steam's public content server directory.
///
/// Returns usable servers sorted by ascending weighted load (matching DepotDownloader's
/// effective pick order), excluding China-only hosts, proxy-only hosts, and non-cache server
/// types.
pub(crate) async fn fetch_servers(http: &reqwest::Client) -> Result<Vec<CdnServer>> {
    let mut response = http.get(DIRECTORY_URL).send().await?;
    let status = response.status();
    if !status.is_success() {
        return Err(Error::HttpStatus {
            status: status.as_u16(),
            url: DIRECTORY_URL.to_owned(),
        });
    }
    if let Some(cl) = response.content_length()
        && cl > MAX_DIRECTORY_BYTES as u64
    {
        return Err(Error::CdnDirectory(format!(
            "directory response content-length {cl} exceeds limit {MAX_DIRECTORY_BYTES}"
        )));
    }

    let initial_cap = response
        .content_length()
        .and_then(|cl| usize::try_from(cl).ok())
        .unwrap_or(16 * 1024)
        .min(MAX_DIRECTORY_BYTES);
    let mut bytes = BytesMut::with_capacity(initial_cap);
    while let Some(part) = response.chunk().await? {
        if bytes.len().saturating_add(part.len()) > MAX_DIRECTORY_BYTES {
            return Err(Error::CdnDirectory(format!(
                "directory response exceeded limit {MAX_DIRECTORY_BYTES} bytes"
            )));
        }
        bytes.extend_from_slice(&part);
    }

    let decoded = CContentServerDirectoryGetServersForSteamPipeResponse::decode(bytes.as_ref())
        .map_err(|e| Error::CdnDirectory(format!("protobuf decode failed: {e}")))?;

    let mut servers: Vec<CdnServer> = decoded
        .servers
        .into_iter()
        .filter_map(CdnServer::from_proto)
        .collect();
    servers.sort_by(|a, b| a.weighted_load.total_cmp(&b.weighted_load));

    if servers.is_empty() {
        return Err(Error::NoCdnServers);
    }
    Ok(servers)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use steam_protobuf_rs::CContentServerDirectoryServerInfo;

    #[test]
    fn proto_mapping_filters_uses_optional_https_and_sorts_nan_safely() {
        let response = CContentServerDirectoryGetServersForSteamPipeResponse {
            servers: vec![
                // skippable: wrong type
                CContentServerDirectoryServerInfo {
                    r#type: Some("CM".to_owned()),
                    host: Some("cm.example".to_owned()),
                    ..Default::default()
                },
                // skippable: china only
                CContentServerDirectoryServerInfo {
                    r#type: Some("CDN".to_owned()),
                    host: Some("china.example".to_owned()),
                    steam_china_only: Some(true),
                    ..Default::default()
                },
                // skippable: proxy-only server
                CContentServerDirectoryServerInfo {
                    r#type: Some("CDN".to_owned()),
                    host: Some("proxy.example".to_owned()),
                    use_as_proxy: Some(true),
                    ..Default::default()
                },
                CContentServerDirectoryServerInfo {
                    r#type: Some("CDN".to_owned()),
                    host: Some("nan.example".to_owned()),
                    weighted_load: Some(f32::NAN),
                    https_support: Some("optional".to_owned()),
                    ..Default::default()
                },
                CContentServerDirectoryServerInfo {
                    r#type: Some("CDN".to_owned()),
                    host: Some("b.example:8443".to_owned()),
                    weighted_load: Some(2.0),
                    https_support: Some("mandatory".to_owned()),
                    ..Default::default()
                },
                CContentServerDirectoryServerInfo {
                    r#type: Some("SteamCache".to_owned()),
                    host: Some("a.example".to_owned()),
                    weighted_load: Some(1.0),
                    https_support: Some("unavailable".to_owned()),
                    ..Default::default()
                },
            ],
            no_change: None,
        };
        let decoded = CContentServerDirectoryGetServersForSteamPipeResponse::decode(
            response.encode_to_vec().as_slice(),
        )
        .expect("decode");
        let mut servers: Vec<CdnServer> = decoded
            .servers
            .into_iter()
            .filter_map(CdnServer::from_proto)
            .collect();
        servers.sort_by(|a, b| a.weighted_load.total_cmp(&b.weighted_load));

        assert_eq!(servers.len(), 3);
        assert_eq!(servers[0].host, "a.example");
        assert_eq!(servers[0].port, 80);
        assert!(!servers[0].https);

        assert_eq!(servers[1].host, "b.example");
        assert_eq!(servers[1].port, 8443);
        assert!(servers[1].https);

        // `optional` uses HTTPS, and `NaN` weighted_load normalizes to `f32::MAX` (sorts last).
        assert_eq!(servers[2].host, "nan.example");
        assert_eq!(servers[2].port, 443);
        assert!(servers[2].https);
        assert_eq!(servers[2].weighted_load, f32::MAX);
    }

    #[test]
    fn addresses_handle_ipv4_ipv6_ports_and_reject_malformed() {
        let server = CdnServer::http("cache.example:8080").expect("cdn server");
        assert_eq!(
            server.chunk_url(731, "00ab"),
            "http://cache.example:8080/depot/731/chunk/00ab"
        );
        let secure = CdnServer::https("cdn.example").expect("cdn server");
        assert_eq!(
            secure.chunk_url(731, "00ab"),
            "https://cdn.example:443/depot/731/chunk/00ab"
        );

        let ipv6 = CdnServer::http("[::1]:8080").expect("ipv6");
        assert_eq!(ipv6.host, "::1");
        assert_eq!(ipv6.port, 8080);
        assert_eq!(
            ipv6.chunk_url(731, "00ab"),
            "http://[::1]:8080/depot/731/chunk/00ab"
        );
        let ipv6_default = CdnServer::https("[::1]").expect("ipv6 default port");
        assert_eq!(ipv6_default.port, 443);

        assert!(CdnServer::http("::1").is_err());
        assert!(CdnServer::http("http://127.0.0.1:8080").is_err());
        assert!(CdnServer::http("evil@cdn.example").is_err());
        assert!(CdnServer::http("cdn.example/path").is_err());
        assert!(CdnServer::http("").is_err());
    }
}
