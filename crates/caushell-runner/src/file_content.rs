use caushell_types::{
    FileContentIdentity, FileContentObservation, FileContentSource, FileContentStatus,
};
use sha2::{Digest, Sha256};

pub const MAX_FILE_CONTENT_BYTES: usize = 65_536;
pub const MAX_SOURCE_FILE_BYTES: usize = 256 * 1024;

/// Only bytes actually read count toward the observation limit.
pub struct FileRanges<'a> {
    pub size: u64,
    remaining: usize,
    read_at: &'a mut dyn FnMut(u64, &mut [u8]) -> std::io::Result<()>,
}

impl<'a> FileRanges<'a> {
    pub fn new(
        size: u64,
        limit: usize,
        read_at: &'a mut dyn FnMut(u64, &mut [u8]) -> std::io::Result<()>,
    ) -> Self {
        Self {
            size,
            remaining: limit,
            read_at,
        }
    }

    pub fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        if buf.len() > self.remaining {
            return Err(std::io::Error::other(
                "file range observation budget exceeded",
            ));
        }
        (self.read_at)(offset, buf)?;
        self.remaining -= buf.len();
        Ok(())
    }

    pub fn remaining(&self) -> usize {
        self.remaining
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileContentRead {
    pub observation: FileContentObservation,
    bytes: Option<Vec<u8>>,
}

impl FileContentRead {
    pub fn inspect_ranges(
        &self,
        path: &str,
        limit: usize,
        inspect: &mut dyn FnMut(&mut FileRanges<'_>),
    ) {
        if let Some(bytes) = self.complete_bytes(path, limit) {
            let mut read = |offset: u64, buf: &mut [u8]| {
                use std::io::Read;
                let mut cursor = std::io::Cursor::new(bytes);
                cursor.set_position(offset);
                cursor.read_exact(buf)
            };
            inspect(&mut FileRanges::new(bytes.len() as u64, limit, &mut read));
        }
    }

    pub fn ranges(
        path: &str,
        identity: FileContentIdentity,
        limit: usize,
        observed: usize,
    ) -> Self {
        Self {
            observation: FileContentObservation {
                source: FileContentSource::CurrentProcess,
                path: path.into(),
                status: FileContentStatus::Ranges,
                byte_limit: limit,
                bytes_observed: observed,
                sha256: None,
                identity: Some(identity),
                detail: None,
            },
            bytes: None,
        }
    }

    pub fn complete(
        source: FileContentSource,
        path: &str,
        limit: usize,
        identity: Option<FileContentIdentity>,
        bytes: Vec<u8>,
    ) -> Self {
        if limit > MAX_SOURCE_FILE_BYTES || bytes.len() > limit {
            return Self::failed(
                source,
                path,
                limit,
                FileContentStatus::TooLarge,
                "file exceeds the content observation budget",
            );
        }
        Self {
            observation: FileContentObservation {
                source,
                path: path.into(),
                status: FileContentStatus::Complete,
                byte_limit: limit,
                bytes_observed: bytes.len(),
                sha256: Some(content_sha256(&bytes)),
                identity,
                detail: None,
            },
            bytes: Some(bytes),
        }
    }

    pub fn failed(
        source: FileContentSource,
        path: &str,
        limit: usize,
        status: FileContentStatus,
        detail: impl Into<String>,
    ) -> Self {
        assert_ne!(status, FileContentStatus::Complete);
        Self {
            observation: FileContentObservation {
                source,
                path: path.into(),
                status,
                byte_limit: limit,
                bytes_observed: 0,
                sha256: None,
                identity: None,
                detail: Some(detail.into()),
            },
            bytes: None,
        }
    }

    pub fn complete_bytes(&self, path: &str, limit: usize) -> Option<&[u8]> {
        let bytes = self.bytes.as_deref()?;
        let observation = &self.observation;
        (observation.status == FileContentStatus::Complete
            && observation.source != FileContentSource::Unavailable
            && observation.path == path
            && observation.byte_limit == limit
            && limit <= MAX_SOURCE_FILE_BYTES
            && bytes.len() <= limit
            && observation.bytes_observed == bytes.len()
            && observation.sha256.as_deref() == Some(content_sha256(bytes).as_str()))
        .then_some(bytes)
    }
}

pub fn content_sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_observations_bind_bytes_to_path_limit_and_digest() {
        let mut read = FileContentRead::complete(
            FileContentSource::SuppliedView,
            "/config",
            20,
            None,
            b"insecure\n".to_vec(),
        );
        assert_eq!(read.complete_bytes("/config", 20), Some(&b"insecure\n"[..]));
        assert!(read.complete_bytes("/other", 20).is_none());
        assert!(read.complete_bytes("/config", 19).is_none());
        read.observation.sha256 = Some("invalid".into());
        assert!(read.complete_bytes("/config", 20).is_none());
    }

    #[test]
    fn failures_and_budget_exhaustion_cannot_supply_complete_bytes() {
        for status in [
            FileContentStatus::Missing,
            FileContentStatus::Unreadable,
            FileContentStatus::NonRegular,
            FileContentStatus::Changed,
            FileContentStatus::Unavailable,
        ] {
            assert!(
                FileContentRead::failed(
                    FileContentSource::SuppliedView,
                    "/config",
                    20,
                    status,
                    "not complete"
                )
                .complete_bytes("/config", 20)
                .is_none()
            );
        }
        let read = FileContentRead::complete(
            FileContentSource::SuppliedView,
            "/config",
            2,
            None,
            b"insecure\n".to_vec(),
        );
        assert_eq!(read.observation.status, FileContentStatus::TooLarge);
        assert!(read.complete_bytes("/config", 2).is_none());
        assert_eq!(
            content_sha256(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
