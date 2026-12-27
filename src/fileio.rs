//! Positional file I/O, the way SteamKit's `FileStream.Seek + Read/Write` is used here.
//!
//! Both directions go through pread/pwrite, so a single open file handle can be shared by
//! every task writing into it - no mutex, no seek, and no ordering requirement between
//! concurrent writes to distinct offsets.
//!
//! `read_at`/`write_at` take `&File` (not `&mut`) because both platforms' positional APIs do,
//! which is what makes the shared [`std::sync::Arc`]<[`std::fs::File`]> in the engine legal.

/// Positional read, mirroring SteamKit's `FileStream.Seek + Read` usage.
#[cfg(unix)]
pub(crate) fn read_at(file: &std::fs::File, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)
}

#[cfg(windows)]
pub(crate) fn read_at(file: &std::fs::File, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    let mut read = 0usize;
    while read < buf.len() {
        let pos = offset.checked_add(read as u64).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "file offset overflow")
        })?;
        let n = file.seek_read(&mut buf[read..], pos)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "short read",
            ));
        }
        read += n;
    }
    Ok(())
}

/// Positional write, mirroring SteamKit's `FileStream.Seek + Write` usage.
#[cfg(unix)]
pub(crate) fn write_at(file: &std::fs::File, buf: &[u8], offset: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.write_all_at(buf, offset)
}

#[cfg(windows)]
pub(crate) fn write_at(file: &std::fs::File, buf: &[u8], offset: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    let mut written = 0usize;
    while written < buf.len() {
        let pos = offset.checked_add(written as u64).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "file offset overflow")
        })?;
        let n = file.seek_write(&buf[written..], pos)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "short write",
            ));
        }
        written += n;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn positional_write_and_read_roundtrip() {
        let file = tempfile::tempfile().expect("tempfile");
        write_at(&file, b"world", 6).expect("write second half");
        write_at(&file, b"hello ", 0).expect("write first half");

        let mut buf = [0u8; 11];
        read_at(&file, &mut buf, 0).expect("read full");
        assert_eq!(&buf, b"hello world");

        let mut tail = [0u8; 5];
        read_at(&file, &mut tail, 6).expect("read tail");
        assert_eq!(&tail, b"world");

        let mut oob = [0u8; 4];
        let err = read_at(&file, &mut oob, 100).expect_err("past EOF");
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    }
}
