use std::fmt::Write as _;

use md5::Md5;
use sha2::{Digest as _, Sha256};

use crate::lowercase_hex;

const HEADER_BYTES: usize = 512;
const TAR_BLOCK: usize = 512;
const TAR_SIZE_FIELD_AT: usize = 124;
const TAR_NAME_FIELD_BYTES: usize = 100;

#[must_use]
pub fn unsigned_container(
    stem: &str,
    version: u32,
    members: &[(&str, &[u8])],
    build_seconds: u64,
) -> Vec<u8> {
    let fields = |md5: &str| {
        format!(
            "ClamAV-VDB:01 Jan 2026 00-00 +0000:{version}:2:90:{md5}:sig:builder:{build_seconds}"
        )
    };
    let info_name = format!("{stem}.info");
    for (at, (name, _)) in members.iter().enumerate() {
        assert!(
            *name != "COPYING"
                && *name != info_name
                && members
                    .iter()
                    .skip(at.saturating_add(1))
                    .all(|(other, _)| other != name),
            "a database container names each member once: {name}"
        );
    }
    let mut info = format!("{}\n", fields("X"));
    for (name, contents) in members {
        let _ = writeln!(
            info,
            "{name}:{}:{}",
            contents.len(),
            lowercase_hex(&Sha256::digest(contents))
        );
    }
    let mut tar = tar_member("COPYING", b"licence text\n");
    tar.extend(tar_member(&info_name, info.as_bytes()));
    for (name, contents) in members {
        tar.extend(tar_member(name, contents));
    }
    let mut container = fields(&lowercase_hex(&Md5::digest(&tar))).into_bytes();
    container.resize(HEADER_BYTES, b' ');
    container.extend(tar);
    container
}

fn tar_member(name: &str, contents: &[u8]) -> Vec<u8> {
    assert!(
        !name.contains('/'),
        "the tar member name {name:?} names a directory; a database container holds its members flat"
    );
    assert!(
        name.len() <= TAR_NAME_FIELD_BYTES,
        "the tar member name {name:?} is longer than the {TAR_NAME_FIELD_BYTES} bytes its field holds"
    );
    let mut header = vec![0u8; TAR_BLOCK];
    for (slot, byte) in header.iter_mut().zip(name.bytes()) {
        *slot = byte;
    }
    let size = format!("{:011o}\0", contents.len());
    for (slot, byte) in header.iter_mut().skip(TAR_SIZE_FIELD_AT).zip(size.bytes()) {
        *slot = byte;
    }
    header.extend_from_slice(contents);
    header.resize(header.len().next_multiple_of(TAR_BLOCK), 0);
    header
}
