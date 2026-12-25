use caushell_runner::FileRanges;
use caushell_types::ArchiveMemberEvidence;

pub(crate) enum TarContents {
    Compressed,
    Members(Vec<ArchiveMemberEvidence>),
    HeaderLimit(Vec<ArchiveMemberEvidence>),
}

fn compressed(bytes: &[u8]) -> bool {
    (bytes.starts_with(b"\xfd7zXZ\0") && bytes.len() >= 12)
        || (bytes.starts_with(b"\x1f\x8b\x08") && bytes.len() >= 10)
        || matches!(bytes, [b'B', b'Z', b'h', b'1'..=b'9', _, ..])
        || (bytes.starts_with(b"\x28\xb5\x2f\xfd") && bytes.len() > 4)
}

pub(crate) fn tar_contents(file: &mut FileRanges<'_>) -> Result<TarContents, String> {
    let mut offset = 0u64;
    let mut members = Vec::new();
    let mut header = [0u8; 512];
    let mut zero_block = false;
    while offset < file.size {
        let len = (file.size - offset).min(512) as usize;
        if len > file.remaining() {
            return Ok(TarContents::HeaderLimit(members));
        }
        file.read_exact_at(offset, &mut header[..len])
            .map_err(|e| e.to_string())?;
        if offset == 0 && compressed(&header[..len]) && (len < 512 || !valid_checksum(&header)) {
            return Ok(TarContents::Compressed);
        }
        if file.size % 512 != 0 {
            return Err("archive length is incomplete".into());
        }
        offset += 512;
        if header.iter().all(|b| *b == 0) {
            if zero_block {
                return Ok(TarContents::Members(members));
            }
            zero_block = true;
            continue;
        }
        if zero_block {
            return Err("archive end marker is incomplete".into());
        }
        if !valid_checksum(&header) {
            return Err("archive header checksum mismatch".into());
        }
        let ustar = &header[257..265] == b"ustar\000";
        let gnu = &header[257..265] == b"ustar  \0";
        let v7 = header[257..265] == [0; 8];
        if !ustar && !gnu && !v7 {
            return Err("archive header format is unsupported".into());
        }
        let mut name = field(&header[..100])?;
        if ustar {
            let prefix = field(&header[345..500])?;
            if !prefix.is_empty() {
                name = format!("{prefix}/{name}");
            }
        }
        let size = octal(&header[124..136])?;
        let _mode = octal(&header[100..108])?;
        let typeflag = match header[156] {
            0 | b'0' if name.ends_with('/') => b'5',
            flag => flag,
        };
        let link_name = field(&header[157..257])?;
        offset = offset
            .checked_add(size.div_ceil(512) * 512)
            .filter(|o| *o <= file.size)
            .ok_or("archive member content is incomplete")?;
        members.push(ArchiveMemberEvidence {
            order: members.len(),
            name,
            typeflag,
            size,
            link_name,
            target: None,
        });
    }
    Err("archive end marker is missing or incomplete".into())
}

fn valid_checksum(header: &[u8; 512]) -> bool {
    let sum: u64 = header[..148]
        .iter()
        .chain(&header[156..])
        .map(|&b| u64::from(b))
        .sum();
    octal(&header[148..156]) == Ok(sum + 8 * u64::from(b' '))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(bytes: &[u8]) -> Result<TarContents, String> {
        use std::io::Read;
        let mut read = |offset, buf: &mut [u8]| {
            let mut data = std::io::Cursor::new(bytes);
            data.set_position(offset);
            data.read_exact(buf)
        };
        let mut file = FileRanges::new(
            bytes.len() as u64,
            caushell_runner::MAX_SOURCE_FILE_BYTES,
            &mut read,
        );
        tar_contents(&mut file)
    }

    fn tar_members(bytes: &[u8]) -> Result<Vec<ArchiveMemberEvidence>, String> {
        match scan(bytes)? {
            TarContents::Members(members) => Ok(members),
            _ => panic!("expected a complete member list"),
        }
    }

    fn header(name: &[u8], size: usize) -> Vec<u8> {
        let mut h = vec![0; 512];
        h[..name.len()].copy_from_slice(name);
        h[100..108].copy_from_slice(b"0000644\0");
        h[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
        h[156] = b'0';
        h[257..265].copy_from_slice(b"ustar\000");
        checksum(&mut h);
        h
    }
    fn checksum(h: &mut [u8]) {
        h[148..156].fill(b' ');
        let sum: u64 = h.iter().map(|b| u64::from(*b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    }
    fn finish(mut bytes: Vec<u8>) -> Vec<u8> {
        bytes.resize(bytes.len() + 1024, 0);
        bytes
    }

    #[test]
    fn payload_blocks_are_skipped_without_becoming_headers() {
        let mut bytes = header(b"file", 513);
        bytes.extend(vec![b'x'; 1024]);
        bytes.extend(header(b"next", 0));
        let members = tar_members(&finish(bytes)).unwrap();
        assert_eq!(
            members
                .iter()
                .map(|m| (m.name.as_str(), m.size))
                .collect::<Vec<_>>(),
            [("file", 513), ("next", 0)]
        );
    }

    #[test]
    fn v7_directories_and_files_span_many_blocks() {
        let mut bytes = header(b"tree/", 0);
        bytes[257..265].fill(0);
        bytes[156] = 0;
        checksum(&mut bytes);
        for i in 0..150 {
            let mut h = header(format!("tree/file{i}").as_bytes(), 4096);
            h[257..265].fill(0);
            h[156] = 0;
            checksum(&mut h);
            bytes.extend(h);
            bytes.resize(bytes.len() + 4096, 1);
        }
        let entries = tar_members(&finish(bytes)).unwrap();
        assert_eq!(entries.len(), 151);
        assert_eq!(entries[0].typeflag, b'5');
        assert_eq!(entries[150].name, "tree/file149");
    }

    #[test]
    fn ustar_prefix_and_gnu_metadata_have_distinct_layouts() {
        let mut h = header(b"leaf", 0);
        h[345..351].copy_from_slice(b"prefix");
        checksum(&mut h);
        assert_eq!(
            tar_members(&finish(h.clone())).unwrap()[0].name,
            "prefix/leaf"
        );
        h[257..265].copy_from_slice(b"ustar  \0");
        checksum(&mut h);
        assert_eq!(tar_members(&finish(h)).unwrap()[0].name, "leaf");
    }

    #[test]
    fn bounds_and_unsupported_number_encodings_are_explicit() {
        let mut h = header(b"file", 0);
        h[124] = 0x80;
        checksum(&mut h);
        assert!(tar_members(&finish(h)).unwrap_err().contains("encoding"));
        let mut bytes = Vec::new();
        for _ in 0..caushell_runner::MAX_SOURCE_FILE_BYTES / 512 {
            bytes.extend(header(b"file", 0));
        }
        let TarContents::HeaderLimit(members) = scan(&finish(bytes)).unwrap() else {
            panic!("expected a partial member list");
        };
        assert_eq!(members.len(), caushell_runner::MAX_SOURCE_FILE_BYTES / 512);
        assert!(tar_members(&finish(header(b"file", 65536))).is_err());
    }

    #[test]
    fn malformed_names_headers_and_end_markers_are_not_complete() {
        let mut h = header(b"file", 0);
        h[0] ^= 1;
        assert!(tar_members(&finish(h)).unwrap_err().contains("checksum"));
        for name in [b"a\0b".as_slice(), b"\xff".as_slice()] {
            assert!(tar_members(&finish(header(name, 0))).is_err());
        }
        let mut h = header(b"file", 0);
        h[257] = 0;
        checksum(&mut h);
        assert!(tar_members(&finish(h)).unwrap_err().contains("format"));
        let h = header(b"file", 0);
        assert!(tar_members(&h).is_err());
        let mut one = h.clone();
        one.resize(1024, 0);
        assert!(tar_members(&one).is_err());
        one.extend(header(b"second", 0));
        assert!(tar_members(&one).is_err());
        let mut trailing = finish(h);
        trailing.extend(header(b"hidden", 0));
        assert_eq!(tar_members(&trailing).unwrap().len(), 1);
    }
}

fn field(bytes: &[u8]) -> Result<String, String> {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    if bytes[end..].iter().any(|b| *b != 0) {
        return Err("archive string field has nonzero trailing bytes".into());
    }
    std::str::from_utf8(&bytes[..end])
        .map(str::to_owned)
        .map_err(|_| "archive member name is not UTF-8".into())
}

fn octal(bytes: &[u8]) -> Result<u64, String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| "archive number encoding is unsupported")?
        .trim_matches(|c| c == ' ' || c == '\0');
    if text.is_empty() {
        return Ok(0);
    }
    if !text.bytes().all(|c| (b'0'..=b'7').contains(&c)) {
        return Err("archive number encoding is unsupported".into());
    }
    u64::from_str_radix(text, 8).map_err(|_| "archive number exceeds its budget".into())
}
