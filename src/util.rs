//! Small shared helpers.

use std::path::{Component, PathBuf};

/// Adler-32 variant used by Steam everywhere depot data is concerned:
/// identical to classic Adler-32 except both accumulators start at **0**
/// (see DepotDownloader's `Util.AdlerHash` / SteamKit `DepotChunk.AdlerHash`).
///
/// [simd-adler32] models the two accumulators as a single checksum value, so Steam's seed is
/// just `(a, b) = (0, 0)`. It selects the fastest hardware SIMD path at runtime (AVX2, SSSE3,
/// SSE2, NEON, WASM SIMD) with a scalar fallback, and is already in our dependency graph via
/// `zip`/`miniz_oxide`, while keeping this crate 100% `unsafe`-free.
///
/// [simd-adler32]: https://docs.rs/simd-adler32
pub(crate) fn adler32_seed0(data: &[u8]) -> u32 {
    let mut hash = simd_adler32::Adler32::from_checksum(0);
    hash.write(data);
    hash.finish()
}

/// Lowercase hex, e.g. for chunk IDs in CDN URLs.
pub(crate) fn to_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// SHA-1 of a byte slice.
pub(crate) fn sha1(bytes: &[u8]) -> [u8; 20] {
    use sha1::Digest;
    let mut hasher = sha1::Sha1::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

/// Decode a 64-character hex string into a 32-byte AES-256 depot key.
/// Surrounding whitespace is ignored.
pub(crate) fn parse_hex_key(input: &str) -> Option<[u8; 32]> {
    let input = input.trim();
    if input.len() != 64 {
        return None;
    }
    let mut key = [0u8; 32];
    let bytes = input.as_bytes();
    for (i, byte) in key.iter_mut().enumerate() {
        let high = (bytes[i * 2] as char).to_digit(16)?;
        let low = (bytes[i * 2 + 1] as char).to_digit(16)?;
        *byte = ((high << 4) | low) as u8;
    }
    Some(key)
}

/// Replace characters forbidden in Windows NTFS path components (`:`, `*`, `?`, `"`, `<`, `>`, `|`,
/// and ASCII control chars) with `_`.
#[cfg(any(windows, test))]
pub(crate) fn sanitize_ntfs_component(component: &str) -> String {
    component
        .chars()
        .map(|c| match c {
            ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\0'..='\x1f' => '_',
            _ => c,
        })
        .collect()
}

/// Turn a manifest-relative path (`a/b/c.txt`, possibly with `\` separators from Windows-era
/// manifests) into a safe relative [`PathBuf`].
///
/// Returns `None` for empty/unsafe names. All `.`/`..` components and any drive letters or
/// leading roots are stripped - a manifest must never be able to escape the output directory
/// (the C# implementation does not sanitize; this one does).
pub(crate) fn safe_relative_path(path: &str) -> Option<PathBuf> {
    let normalized = path.replace('\\', "/");
    if normalized.trim().is_empty() || normalized.contains('\0') {
        return None;
    }

    let mut out = PathBuf::new();
    for component in normalized.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            continue;
        }
        #[cfg(windows)]
        out.push(sanitize_ntfs_component(component));
        #[cfg(not(windows))]
        out.push(component);
    }

    // Reject anything that produced an absolute path, a non-normal component (e.g. a Windows
    // drive-relative prefix), or ended up empty.
    if out.as_os_str().is_empty()
        || out.is_absolute()
        || !out.components().all(|c| matches!(c, Component::Normal(_)))
    {
        return None;
    }
    Some(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn adler32_seed0_empty_is_zero() {
        assert_eq!(adler32_seed0(b""), 0);
    }

    #[test]
    fn adler32_seed0_known_vector() {
        // Independent of the running-modulo implementation: bytes of "Wikipedia" sum to
        // a = 0x397 (919) and the running sums total b = 4573 = 0x11DD (seed 0; for the classic
        // seed-1 variant this is the well-known 0x11E60398, i.e. +87 in a and +9 in b).
        assert_eq!(adler32_seed0(b"Wikipedia"), 0x11DD_0397);
        // Which also means: shifting to seed 1 must reproduce the classic Adler-32.
        let seed0 = adler32_seed0(b"Wikipedia");
        let a = (seed0 & 0xFFFF) + 1;
        let b = (seed0 >> 16) + 9;
        assert_eq!((b << 16) | a, 0x11E6_0398);
    }

    fn reference_adler32_seed0(data: &[u8]) -> u32 {
        let mut a: u64 = 0;
        let mut b: u64 = 0;
        for &byte in data {
            a = (a + u64::from(byte)) % 65521;
            b = (b + a) % 65521;
        }
        ((b as u32) << 16) | (a as u32)
    }

    #[test]
    fn adler32_seed0_multi_nmax_span() {
        // Larger than NMAX to exercise the chunked modulo path; deterministic comparison
        // against a byte-at-a-time reference implementation.
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(adler32_seed0(&data), reference_adler32_seed0(&data));
    }

    #[test]
    fn adler32_seed0_simd_boundaries() {
        // Exercise block-size (32), CHUNK_SIZE (173 * 32 = 5536), and NMAX (5552) edges.
        let lengths = [
            0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 100, 5535, 5536, 5537, 5551, 5552, 5553,
            11072, 11073, 65536,
        ];
        for len in lengths {
            let data: Vec<u8> = (0..len)
                .map(|i: usize| ((i.wrapping_mul(131) ^ (i >> 3)) & 0xFF) as u8)
                .collect();
            assert_eq!(
                adler32_seed0(&data),
                reference_adler32_seed0(&data),
                "mismatch at length {len}"
            );
        }
    }

    #[test]
    fn adler32_seed0_no_overflow_with_max_bytes() {
        let data = vec![0xFFu8; 5552 * 4 + 31];
        assert_eq!(adler32_seed0(&data), reference_adler32_seed0(&data));
    }

    #[test]
    fn hex_lower() {
        assert_eq!(to_hex_lower(&[0x00, 0xab, 0xff]), "00abff");
    }

    #[test]
    fn safe_paths() {
        assert_eq!(
            safe_relative_path("foo/bar.txt").as_deref(),
            Some(std::path::Path::new("foo/bar.txt"))
        );
        assert_eq!(
            safe_relative_path("foo\\bar.txt").as_deref(),
            Some(std::path::Path::new("foo/bar.txt"))
        );
        assert!(
            safe_relative_path("../evil.txt")
                .is_some_and(|p| p == std::path::Path::new("evil.txt"))
        );
        assert!(safe_relative_path("").is_none());
        assert!(safe_relative_path("   ").is_none());
        assert!(safe_relative_path(".").is_none());
        assert!(safe_relative_path("..").is_none());
        assert!(safe_relative_path("/").is_none());
        assert!(safe_relative_path("\\").is_none());
        assert!(safe_relative_path("///..///").is_none());
        assert!(safe_relative_path("./..").is_none());
        assert!(safe_relative_path("a\0b").is_none());
    }

    #[test]
    fn sanitize_ntfs_component_replaces_illegal_characters() {
        assert_eq!(
            sanitize_ntfs_component("normal_file.txt"),
            "normal_file.txt"
        );
        assert_eq!(
            sanitize_ntfs_component("foo:bar?baz*qux"),
            "foo_bar_baz_qux"
        );
        assert_eq!(sanitize_ntfs_component("a<b\"c>d|e"), "a_b_c_d_e");
        assert_eq!(sanitize_ntfs_component("C:evil.txt"), "C_evil.txt");
        assert_eq!(sanitize_ntfs_component("a\x01b"), "a_b");
    }
}
