# steam-depot-downloader-mod

[![docs.rs](https://img.shields.io/docsrs/steam-depot-downloader-mod)](https://docs.rs/steam-depot-downloader-mod)
[![crates.io](https://img.shields.io/crates/v/steam-depot-downloader-mod)](https://crates.io/crates/steam-depot-downloader-mod)
[![Downloads](https://img.shields.io/crates/d/steam-depot-downloader-mod)](https://crates.io/crates/steam-depot-downloader-mod)
[![License: GPL-2.0](https://img.shields.io/badge/license-GPL--2.0-blue)](LICENSE)

A Rust library for downloading Steam depot content using **user-supplied depot keys** and
**manifest files** - a library-first port of
[DepotDownloaderMod](https://github.com/SteamAutoCracks/DepotDownloaderMod) (itself a fork of
[SteamRE's DepotDownloader](https://github.com/SteamRE/DepotDownloader)), built on
[steam-protobuf-rs](https://crates.io/crates/steam-protobuf-rs).

DepotDownloader projects ship as CLI apps. That works well in a terminal, but embedding them in
a GUI or service means spawning subprocesses (and for `.dll` builds, bundling a .NET runtime and
handling cross-platform process management). This crate provides the same workflow as a **native
Rust library** you call directly - no runtime, no subprocess, no console window.

## Install

```sh
cargo add steam-depot-downloader-mod
```

Default features enable `rustls` and `system-proxy`. Alternative TLS backends are available via
Cargo features:

- `rustls` *(default)* - pure-Rust TLS via `reqwest/rustls`
- `rustls-no-provider` - `rustls` without a bundled crypto provider (bring your own)
- `native-tls` - OS native TLS (OpenSSL / SChannel / Security.framework)
- `system-proxy` *(default)* - honor OS/environment proxy settings (also disableable per client
  with `DepotDownloaderBuilder::no_proxy`)

## Quick start

```rust,no_run
use std::path::PathBuf;
use steam_depot_downloader_mod::{DepotDownloader, DownloadRequest, ProgressEvent};

# async fn example() -> steam_depot_downloader_mod::Result<()> {
let request = DownloadRequest::builder()
    .app_id(730)
    // each depot is a (raw .manifest file, 64-char hex key) pair; the depot id and
    // manifest gid are read from the manifest's own metadata
    .depots([(
        PathBuf::from("731_7617088375292372759.manifest"),
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
    )])
    .output_dir("./cs2")
    .build()?;

let downloader = DepotDownloader::new()?;
let mut handle = downloader.download(request);

while let Some(event) = handle.events().recv().await {
    match event {
        // Best-effort progress updates: read cumulative counters rather than summing increments.
        ProgressEvent::ChunkCompleted { total_downloaded, total_uncompressed, .. } => {
            println!("{total_downloaded} bytes ({total_uncompressed} uncompressed)");
        }
        ProgressEvent::Finished { .. } => break,
        _ => {}
    }
}

// Call `handle.cancel()` anytime from another task (via `handle.cancellation_token()`),
// or let the download run to completion and join:
let report = handle.join().await?;
assert!(!report.has_failures());
# Ok(())
# }
```

## What this crate deliberately does not do

It implements the mod's feature set and nothing more:

- no Steam login / CM connection (anonymous or otherwise);
- no PICS app info, branch resolution, or license checks;
- no fetching of depot keys from Steam (the mod exists precisely to use external keys);
- no fetching of manifests that require a manifest request code - supply the manifest file yourself, which is the mod's own requirement.

## Testing

The offline test suite exercises manifests, chunks, container formats (VZstd/zstd, VZip/LZMA,
zip), security boundaries, and the full download pipeline (verify, update-reuse, failure
isolation, cancellation) against a `wiremock` fake CDN. Real captured manifests
(`tests/fixtures/`, excluded from crates.io packages) guard the parser against real-world bytes.

`tests/live_download.rs` additionally verifies the crate end-to-end against **Steam's live CDN**
(fresh download, zero-byte re-verify, single-chunk repair) using the Spacewar fixture (`#[ignore]`d
by default for local runs; executed in CI via `--ignored`).

## License

GPL-2.0-only - this crate is a behavioral port of the GPL-2.0 DepotDownloader.

## Credits

- [SteamRE](https://github.com/SteamRE) - DepotDownloader & SteamKit2, the original tools.
- [steam-protobuf-rs](https://github.com/enXov/steam-protobuf-rs) - the protobuf/enums layer this crate is built on.
- [DepotDownloaderMod](https://github.com/SteamAutoCracks/DepotDownloaderMod) - DepotDownloaderMod, the mod version of DepotDownloader that this crate is based on.
