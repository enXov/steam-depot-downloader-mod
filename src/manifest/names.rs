//! Decryption of manifest file names (AES-256 with the depot key).
//!
//! Wire format per name: base64 of `AES256-ECB(key, iv) ++ AES256-CBC(key, iv, name\0, PKCS7)`.

use aes::cipher::{BlockCipherDecrypt, BlockModeDecrypt, InnerIvInit, KeyInit};
use base64::Engine;
use cbc::cipher::block_padding::Pkcs7;

use crate::error::{Error, Result};
use crate::manifest::ManifestFile;

const MAX_ERROR_SNIPPET: usize = 80;

/// Decrypt every filename and symlink target atomically: if any entry fails to decrypt,
/// `files` is left completely untouched so callers can safely retry with a different key.
pub(super) fn decrypt_names(files: &mut [ManifestFile], key: &[u8; 32]) -> Result<()> {
    // One decrypt-only AES-256 key schedule for the whole manifest, shared by the IV (ECB)
    // and body (CBC) decryption of every name, plus two reused scratch buffers.
    let cipher = aes::Aes256Dec::new_from_slice(key).expect("key length is enforced by type");
    let mut cleaned = Vec::new();
    let mut blob = Vec::new();
    let mut decrypted = Vec::with_capacity(files.len());

    for file in files.iter() {
        let path = decrypt_one(&cipher, &file.path, &mut cleaned, &mut blob)?;
        let link_target = match file.link_target.as_deref() {
            Some(target) => Some(decrypt_one(&cipher, target, &mut cleaned, &mut blob)?),
            None => None,
        };
        decrypted.push((path, link_target));
    }

    for (file, (path, link_target)) in files.iter_mut().zip(decrypted) {
        file.path = path;
        file.link_target = link_target;
    }
    Ok(())
}

fn decrypt_one(
    cipher: &aes::Aes256Dec,
    encoded: &str,
    cleaned: &mut Vec<u8>,
    blob: &mut Vec<u8>,
) -> Result<String> {
    // .NET's base64 converter (what Steam uses) silently ignores embedded whitespace -
    // Steam wraps long encrypted names across lines. Mirror that before decoding.
    cleaned.clear();
    cleaned.extend(encoded.bytes().filter(|b| !b.is_ascii_whitespace()));

    blob.clear();
    base64::engine::general_purpose::STANDARD
        .decode_vec(&*cleaned, blob)
        .map_err(|e| {
            Error::ManifestNameDecrypt(format!(
                "'{}' is not valid base64: {e}",
                truncate_for_error(encoded)
            ))
        })?;

    if blob.len() < 32 || !blob.len().is_multiple_of(16) {
        return Err(Error::ManifestNameDecrypt(format!(
            "encrypted name has invalid length {} (need a multiple of 16 with a 16-byte IV prefix)",
            blob.len()
        )));
    }

    // First block: the CBC IV, itself AES-ECB-encrypted.
    let mut iv: [u8; 16] = blob[..16].try_into().expect("16-byte slice");
    cipher.decrypt_block((&mut iv).into());

    // Remainder: AES-256-CBC with PKCS7 padding, decrypted in place into `blob[16..]`.
    let plaintext = cbc::Decryptor::inner_iv_init(cipher, &iv.into())
        .decrypt_padded::<Pkcs7>(&mut blob[16..])
        .map_err(|e| Error::ManifestNameDecrypt(format!("CBC/PKCS7 decrypt failed: {e}")))?;

    // Steam NUL-terminates the name.
    let mut end = plaintext.len();
    while end > 0 && plaintext[end - 1] == 0 {
        end -= 1;
    }
    let trimmed = &plaintext[..end];

    // FromUTF8-lossy mirrors C#'s (utf8, replacement chars) behavior; separator canonicalization
    // happens here once, so every later consumer can treat `/` as the only separator.
    let lossy = String::from_utf8_lossy(trimmed);
    let name = if lossy.contains('\\') {
        lossy.replace('\\', "/")
    } else {
        lossy.into_owned()
    };
    Ok(name)
}

fn truncate_for_error(s: &str) -> String {
    if s.chars().count() <= MAX_ERROR_SNIPPET {
        s.to_owned()
    } else {
        let prefix: String = s.chars().take(MAX_ERROR_SNIPPET).collect();
        format!("{prefix}...")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::manifest::DepotManifest;
    use crate::manifest::parse::tests::{TEST_DEPOT_KEY, fixture_section_stream};
    use crate::util;

    #[test]
    fn roundtrips_pair() {
        let name = "common/media/logo.png";
        let encrypted = encrypt_fixture_name_passthrough(name);
        let cipher = aes::Aes256Dec::new_from_slice(&TEST_DEPOT_KEY).expect("key");
        let mut cleaned = Vec::new();
        let mut blob = Vec::new();
        let decrypted =
            decrypt_one(&cipher, &encrypted, &mut cleaned, &mut blob).expect("decrypts");
        assert_eq!(decrypted, name);
    }

    #[test]
    fn decrypts_full_manifest() {
        let bytes = fixture_section_stream(731, 99, true);
        let mut manifest = DepotManifest::from_bytes(&bytes).expect("parse");

        // Names are base64 gibberish before decryption.
        assert_ne!(manifest.files()[0].path, "bin/game.exe");

        manifest
            .decrypt_filenames(&hex_test_key())
            .expect("decrypt names");
        assert_eq!(manifest.files()[0].path, "bin/game.exe");
        assert!(!manifest.filenames_encrypted());
    }

    #[test]
    fn wrong_key_fails_atomically_and_allows_retry_with_correct_key() {
        let bytes = fixture_section_stream(731, 99, true);
        let mut manifest = DepotManifest::from_bytes(&bytes).expect("parse");
        let snapshot = manifest.clone();

        let wrong_hex = util::to_hex_lower(&[0x11; 32]);
        assert!(manifest.decrypt_filenames(&wrong_hex).is_err());
        assert_eq!(
            manifest, snapshot,
            "failed decrypt must not mutate manifest"
        );

        // Retrying on the exact same manifest with the right key now succeeds.
        assert!(manifest.decrypt_filenames(&hex_test_key()).is_ok());
        assert!(!manifest.filenames_encrypted());
        assert_eq!(manifest.files()[0].path, "bin/game.exe");

        // Garbage hex is rejected up front, before any crypto runs.
        let mut fresh = DepotManifest::from_bytes(&bytes).expect("parse");
        assert!(fresh.decrypt_filenames("not-hex").is_err());
    }

    fn hex_test_key() -> String {
        util::to_hex_lower(&TEST_DEPOT_KEY)
    }

    #[test]
    fn sorted_after_decrypt() {
        let bytes = fixture_section_stream(731, 99, true);
        let mut manifest = DepotManifest::from_bytes(&bytes).expect("parse");
        manifest
            .decrypt_filenames(&hex_test_key())
            .expect("decrypt");
        // "bin/game.exe" < "readme.txt" case-insensitively.
        assert_eq!(manifest.files()[0].path, "bin/game.exe");
        assert_eq!(manifest.files()[1].path, "readme.txt");
    }

    /// Local re-export to keep the test self-explanatory.
    fn encrypt_fixture_name_passthrough(name: &str) -> String {
        crate::manifest::parse::tests::encrypt_fixture_name(name, &TEST_DEPOT_KEY)
    }
}
