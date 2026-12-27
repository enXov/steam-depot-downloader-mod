//! Small shared helpers.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::path::{Component, Path, PathBuf};

use crate::error::{Error, Result};
use crate::state::STATE_DIR_NAME;

/// Adler-32 variant used by Steam everywhere depot data is concerned:
/// identical to classic Adler-32 except both accumulators start at **0**
/// (see DepotDownloader's `Util.AdlerHash` / SteamKit `DepotChunk.AdlerHash`).
///
/// [simd-adler32] models the two accumulators as a single checksum value, so Steam's seed is
/// just `(a, b) = (0, 0)`. It selects the fastest hardware SIMD path at runtime (AVX2, SSSE3,
/// SSE2, NEON, WASM SIMD) with a scalar fallback, while keeping this crate 100% `unsafe`-free.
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

/// Stack-allocated 40-byte lowercase SHA-1 hex string (zero heap allocations on the chunk hot path).
#[derive(Clone, Copy)]
pub(crate) struct ChunkHex([u8; 40]);

impl ChunkHex {
    pub(crate) fn from_id(id: &[u8; 20]) -> Self {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = [0u8; 40];
        for (i, &b) in id.iter().enumerate() {
            out[i * 2] = HEX[(b >> 4) as usize];
            out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
        }
        ChunkHex(out)
    }

    pub(crate) fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).expect("ASCII hex digits")
    }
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

/// Zero-allocation case-insensitive comparison for ASCII paths, falling back to Unicode
/// lowercasing only when non-ASCII bytes are present.
pub(crate) fn case_insensitive_cmp(a: &str, b: &str) -> Ordering {
    if a.is_ascii() && b.is_ascii() {
        for (&ab, &bb) in a.as_bytes().iter().zip(b.as_bytes()) {
            let ord = ab.to_ascii_lowercase().cmp(&bb.to_ascii_lowercase());
            if ord != Ordering::Equal {
                return ord;
            }
        }
        return a.len().cmp(&b.len());
    }
    a.to_lowercase().cmp(&b.to_lowercase())
}

fn is_state_dir_component(component: &str) -> bool {
    component.eq_ignore_ascii_case(STATE_DIR_NAME)
}

fn has_windows_drive_prefix(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Whether `component` matches a Windows reserved DOS device name (`CON`, `PRN`, `AUX`, `NUL`,
/// `COM1`-`COM9`, `LPT1`-`LPT9`, bare or with any extension / trailing spaces or dots).
#[cfg(any(windows, target_os = "android", test))]
fn is_windows_reserved_name(component: &str) -> bool {
    let trimmed = component.trim_end_matches([' ', '.']);
    let stem = trimmed.split('.').next().unwrap_or("");
    let stem = stem.trim_end_matches(' ');
    if stem.len() == 3 {
        return stem.eq_ignore_ascii_case("CON")
            || stem.eq_ignore_ascii_case("PRN")
            || stem.eq_ignore_ascii_case("AUX")
            || stem.eq_ignore_ascii_case("NUL");
    }
    if stem.len() == 4 {
        let (prefix, suffix) = stem.split_at(3);
        if (prefix.eq_ignore_ascii_case("COM") || prefix.eq_ignore_ascii_case("LPT"))
            && matches!(suffix.as_bytes(), [b'1'..=b'9'])
        {
            return true;
        }
    }
    // Windows also treats COM¹/COM²/COM³ and LPT¹/LPT²/LPT³ as reserved device names.
    if let Some(rest) = stem
        .get(..3)
        .filter(|p| p.eq_ignore_ascii_case("COM") || p.eq_ignore_ascii_case("LPT"))
        .and_then(|_| stem.get(3..))
        && matches!(rest, "¹" | "²" | "³")
    {
        return true;
    }
    false
}

/// Sanitize a single path component for Windows NTFS and Android shared-storage
/// (FUSE/VFAT/exFAT):
/// - replaces forbidden characters (`:`, `*`, `?`, `"`, `<`, `>`, `|`, ASCII control chars)
///   with `_`;
/// - replaces trailing `.` and ASCII spaces with `_` (Win32 silently strips them and
///   FAT32/exFAT/FUSE rejects them);
/// - prefixes Windows reserved DOS device names (`CON`, `NUL`, `AUX`, `PRN`, `COM1`-`9`,
///   `LPT1`-`9`, with or without extensions) with `_`.
#[cfg(any(windows, target_os = "android", test))]
pub(crate) fn sanitize_ntfs_component(component: &str) -> String {
    let mut sanitized: String = component
        .chars()
        .map(|c| match c {
            ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\0'..='\x1f' => '_',
            _ => c,
        })
        .collect();

    // Replace trailing dots and ASCII spaces (keeping leading dots like `.env` intact).
    let trimmed_len = sanitized.trim_end_matches(['.', ' ']).len();
    if trimmed_len < sanitized.len() {
        let trailing_count = sanitized.len() - trimmed_len;
        sanitized.truncate(trimmed_len);
        for _ in 0..trailing_count {
            sanitized.push('_');
        }
    }

    if is_windows_reserved_name(&sanitized) {
        sanitized.insert(0, '_');
    }

    sanitized
}

/// Turn a manifest-relative path (`a/b/c.txt`, possibly with `\` separators from Windows-era
/// manifests) into a safe relative [`PathBuf`].
///
/// Returns `None` for empty/unsafe names:
/// - rejects NUL bytes, leading absolute roots, Windows drive prefixes (`C:...`), and any `..`
///   traversal segment;
/// - rejects paths targeting `.DepotDownloader` (case-insensitive) so a manifest can never
///   overwrite or poison another depot's cached state.
pub(crate) fn safe_relative_path(path: &str) -> Option<PathBuf> {
    let normalized: Cow<'_, str> = if path.contains('\\') {
        Cow::Owned(path.replace('\\', "/"))
    } else {
        Cow::Borrowed(path)
    };
    if normalized.trim().is_empty() || normalized.contains('\0') || normalized.starts_with('/') {
        return None;
    }

    let mut out = PathBuf::with_capacity(normalized.len());
    let mut first = true;
    for component in normalized.split('/') {
        if component.is_empty() || component == "." {
            continue;
        }
        if component == ".." {
            return None;
        }
        if first {
            if has_windows_drive_prefix(component) || is_state_dir_component(component) {
                return None;
            }
            first = false;
        }
        #[cfg(any(windows, target_os = "android"))]
        {
            let sanitized = sanitize_ntfs_component(component);
            if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
                return None;
            }
            out.push(sanitized);
        }
        #[cfg(not(any(windows, target_os = "android")))]
        out.push(component);
    }

    if out.as_os_str().is_empty()
        || out.is_absolute()
        || !out.components().all(|c| matches!(c, Component::Normal(_)))
    {
        return None;
    }
    Some(out)
}

/// Validate a manifest symlink target relative to `link_rel` (an already-sanitized relative
/// path under `output_dir`).
///
/// Rejects empty targets, NUL bytes, absolute paths, Windows drive prefixes, targets pointing
/// into `.DepotDownloader`, and any relative `..` traversal that would escape `output_dir`.
pub(crate) fn safe_symlink_target(link_rel: &Path, target: &str) -> Option<PathBuf> {
    let normalized: Cow<'_, str> = if target.contains('\\') {
        Cow::Owned(target.replace('\\', "/"))
    } else {
        Cow::Borrowed(target)
    };
    if normalized.trim().is_empty() || normalized.contains('\0') || normalized.starts_with('/') {
        return None;
    }

    let first_seg = normalized.split('/').next().unwrap_or_default();
    if has_windows_drive_prefix(first_seg) {
        return None;
    }

    // Track the resolved relative path stack starting at `link_rel`'s parent so we verify both
    // lexical containment and that the resolved target does not enter `.DepotDownloader`.
    let mut resolved: Vec<String> = link_rel
        .parent()
        .map(|p| {
            p.components()
                .filter_map(|c| match c {
                    Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();

    let mut out = PathBuf::with_capacity(normalized.len());
    for segment in normalized.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            resolved.pop()?;
            out.push("..");
        } else {
            #[cfg(any(windows, target_os = "android"))]
            let seg = sanitize_ntfs_component(segment);
            #[cfg(not(any(windows, target_os = "android")))]
            let seg = segment.to_owned();
            if seg.is_empty() || seg == "." || seg == ".." {
                return None;
            }
            resolved.push(seg.clone());
            out.push(seg);
        }
    }

    if out.as_os_str().is_empty() || out.is_absolute() {
        return None;
    }
    if resolved
        .first()
        .is_some_and(|first| is_state_dir_component(first))
    {
        return None;
    }
    Some(out)
}

/// Verify that no existing ancestor directory of `rel` beneath `root` is a symlink.
///
/// Prevents symlink-chaining escapes (e.g. a manifest creating `a/l1 -> ..` and then writing
/// `a/l1/esc` or following pre-existing symlinks in `output_dir` to escape outside `root`).
pub(crate) fn check_no_symlink_ancestors(root: &Path, rel: &Path) -> Result<()> {
    let Some(parent) = rel.parent() else {
        return Ok(());
    };
    let mut cur = root.to_path_buf();
    for comp in parent.components() {
        let Component::Normal(seg) = comp else {
            return Err(Error::Manifest(format!(
                "unsafe path component in '{}'",
                rel.display()
            )));
        };
        cur.push(seg);
        let check_path = long_path(&cur);
        match std::fs::symlink_metadata(check_path.as_ref()) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(Error::Manifest(format!(
                    "refusing to traverse symlink ancestor '{}'",
                    cur.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(Error::io_path(&cur)(e)),
        }
    }
    Ok(())
}

/// Verify that a newly resolved symlink target stays inside `canonical_root` even after
/// resolving any existing symlinks along its path (defeats target-side symlink chaining like
/// `b/l2 -> ../a/l1/a/l1/../../../../etc/passwd`).
pub(crate) fn check_symlink_target_contained(
    canonical_root: &Path,
    parent_dir: &Path,
    target: &Path,
) -> Result<()> {
    let mut cur = std::fs::canonicalize(long_path(parent_dir).as_ref())
        .map_err(Error::io_path(parent_dir))?;
    if !cur.starts_with(canonical_root) {
        return Err(Error::Manifest(format!(
            "symlink parent '{}' escaped output directory",
            parent_dir.display()
        )));
    }
    for comp in target.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if cur == canonical_root || !cur.pop() || !cur.starts_with(canonical_root) {
                    return Err(Error::Manifest(format!(
                        "symlink target '{}' escapes output directory",
                        target.display()
                    )));
                }
            }
            Component::Normal(seg) => {
                cur.push(seg);
                let check = long_path(&cur);
                if let Ok(meta) = std::fs::symlink_metadata(check.as_ref())
                    && meta.file_type().is_symlink()
                {
                    if let Ok(resolved) = std::fs::canonicalize(check.as_ref()) {
                        if !resolved.starts_with(canonical_root) {
                            return Err(Error::Manifest(format!(
                                "symlink target '{}' resolves outside output directory",
                                target.display()
                            )));
                        }
                        cur = resolved;
                    } else {
                        // Dangling symlink hop along target path: cannot guarantee containment.
                        return Err(Error::Manifest(format!(
                            "symlink target '{}' traverses dangling symlink '{}'",
                            target.display(),
                            cur.display()
                        )));
                    }
                }
                if !cur.starts_with(canonical_root) {
                    return Err(Error::Manifest(format!(
                        "symlink target '{}' escapes output directory",
                        target.display()
                    )));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(Error::Manifest(format!(
                    "absolute symlink target '{}' is not allowed",
                    target.display()
                )));
            }
        }
    }
    Ok(())
}

/// Convert long Windows paths (`>= 240` chars) to extended-length verbatim paths (`\\?\...` or
/// `\\?\UNC\...`) so deep game trees do not fail with `MAX_PATH` (`ERROR_PATH_NOT_FOUND`).
#[cfg(windows)]
pub(crate) fn long_path(path: &Path) -> Cow<'_, Path> {
    let raw = path.as_os_str();
    if raw.len() < 240 {
        return Cow::Borrowed(path);
    }
    let s = raw.to_string_lossy();
    if s.starts_with(r"\\?\") || s.starts_with(r"\\.\") {
        return Cow::Borrowed(path);
    }
    let abs = match std::path::absolute(path) {
        Ok(p) => p,
        Err(_) => return Cow::Borrowed(path),
    };
    let abs_s = abs.to_string_lossy();
    if abs_s.starts_with(r"\\?\") {
        return Cow::Owned(abs);
    }
    if let Some(unc) = abs_s.strip_prefix(r"\\") {
        Cow::Owned(PathBuf::from(format!(r"\\?\UNC\{unc}")))
    } else {
        Cow::Owned(PathBuf::from(format!(r"\\?\{abs_s}")))
    }
}

#[cfg(not(windows))]
pub(crate) fn long_path(path: &Path) -> Cow<'_, Path> {
    Cow::Borrowed(path)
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
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(adler32_seed0(&data), reference_adler32_seed0(&data));
    }

    #[test]
    fn adler32_seed0_simd_boundaries() {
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
    fn hex_lower_and_chunk_hex() {
        assert_eq!(to_hex_lower(&[0x00, 0xab, 0xff]), "00abff");
        let id = [0x01; 20];
        assert_eq!(ChunkHex::from_id(&id).as_str(), to_hex_lower(&id));
    }

    #[test]
    fn safe_paths_reject_traversal_and_state_dir() {
        assert_eq!(
            safe_relative_path("foo/bar.txt").as_deref(),
            Some(std::path::Path::new("foo/bar.txt"))
        );
        assert_eq!(
            safe_relative_path("foo\\bar.txt").as_deref(),
            Some(std::path::Path::new("foo/bar.txt"))
        );
        // Traversal, absolute paths, drive prefixes, and `.DepotDownloader` are all rejected.
        assert!(safe_relative_path("../evil.txt").is_none());
        assert!(safe_relative_path("a/../evil.txt").is_none());
        assert!(safe_relative_path("/etc/passwd").is_none());
        assert!(safe_relative_path("\\etc\\passwd").is_none());
        assert!(safe_relative_path("C:evil.txt").is_none());
        assert!(safe_relative_path("C:/evil.txt").is_none());
        assert!(safe_relative_path(".DepotDownloader/depots.json").is_none());
        assert!(safe_relative_path(".depotdownloader/depots.json").is_none());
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
    fn sanitize_ntfs_component_handles_chars_trailing_and_reserved() {
        assert_eq!(
            sanitize_ntfs_component("normal_file.txt"),
            "normal_file.txt"
        );
        assert_eq!(sanitize_ntfs_component(".env"), ".env");
        assert_eq!(
            sanitize_ntfs_component("foo:bar?baz*qux"),
            "foo_bar_baz_qux"
        );
        assert_eq!(sanitize_ntfs_component("a<b\"c>d|e"), "a_b_c_d_e");
        assert_eq!(sanitize_ntfs_component("C:evil.txt"), "C_evil.txt");
        assert_eq!(sanitize_ntfs_component("a\x01b"), "a_b");
        assert_eq!(sanitize_ntfs_component("trailing."), "trailing_");
        assert_eq!(sanitize_ntfs_component("trailing  "), "trailing__");
        assert_eq!(sanitize_ntfs_component("CON"), "_CON");
        assert_eq!(sanitize_ntfs_component("aux.lua"), "_aux.lua");
        assert_eq!(sanitize_ntfs_component("Nul.dat"), "_Nul.dat");
        assert_eq!(sanitize_ntfs_component("COM1.cfg"), "_COM1.cfg");
        assert_eq!(sanitize_ntfs_component("lpt9"), "_lpt9");
        assert_eq!(sanitize_ntfs_component("console.txt"), "console.txt");
    }

    #[test]
    fn safe_symlink_targets() {
        let p = std::path::Path::new;
        assert_eq!(
            safe_symlink_target(p("lib/libfoo.so"), "libfoo.so.1").as_deref(),
            Some(p("libfoo.so.1"))
        );
        assert_eq!(
            safe_symlink_target(p("bin/tool"), "../lib/tool").as_deref(),
            Some(p("../lib/tool"))
        );
        assert_eq!(
            safe_symlink_target(p("bin/tool"), "..\\lib\\tool").as_deref(),
            Some(p("../lib/tool"))
        );
        assert_eq!(
            safe_symlink_target(p("Contents/Frameworks/A.framework/Versions/Current"), "A")
                .as_deref(),
            Some(p("A"))
        );

        // Escapes, state-dir targets, absolutes, drives, and empties are rejected.
        assert!(safe_symlink_target(p("app"), "../outside").is_none());
        assert!(safe_symlink_target(p("bin/app"), "../../outside").is_none());
        assert!(safe_symlink_target(p("bin/app"), "../.DepotDownloader/depots.json").is_none());
        assert!(safe_symlink_target(p("app"), ".depotdownloader/x").is_none());
        assert!(safe_symlink_target(p("bin/app"), "/etc/passwd").is_none());
        assert!(safe_symlink_target(p("bin/app"), "\\etc\\passwd").is_none());
        assert!(safe_symlink_target(p("bin/app"), "C:/Windows/System32").is_none());
        assert!(safe_symlink_target(p("bin/app"), "C:evil").is_none());
        assert!(safe_symlink_target(p("bin/app"), "").is_none());
        assert!(safe_symlink_target(p("bin/app"), "   ").is_none());
        assert!(safe_symlink_target(p("bin/app"), "a\0b").is_none());
        assert!(safe_symlink_target(p("bin/app"), ".").is_none());
    }

    #[test]
    fn case_insensitive_cmp_matches_lowercase_order() {
        assert_eq!(
            case_insensitive_cmp("bin/Game.exe", "bin/game.exe"),
            Ordering::Equal
        );
        assert_eq!(case_insensitive_cmp("A.txt", "b.txt"), Ordering::Less);
        assert_eq!(case_insensitive_cmp("z.txt", "B.txt"), Ordering::Greater);
        assert_eq!(case_insensitive_cmp("Ü.txt", "ü.txt"), Ordering::Equal);
    }
}
