use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;

pub const HEADER_BYTES: u64 = 8;
pub const UNCOMPRESSED_MAGIC: [u8; 3] = *b"FWS";
const COMPRESSED_MAGICS: [([u8; 3], Compression); 2] =
    [(*b"CWS", Compression::Zlib), (*b"ZWS", Compression::Lzma)];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    Zlib,
    Lzma,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompressedHeader {
    pub compression: Compression,
    pub declared_length: u32,
    pub uncompressed_header: [u8; 8],
}

pub fn uncompressed_length(object: &Object<'_>) -> Result<Option<u64>, InputError> {
    if object.length() < HEADER_BYTES {
        return Ok(None);
    }
    let mut header = [0u8; 8];
    object.read_at(0, &mut header)?;
    let [m0, m1, m2, _, l0, l1, l2, l3] = header;
    Ok(([m0, m1, m2] == UNCOMPRESSED_MAGIC)
        .then(|| u64::from(u32::from_le_bytes([l0, l1, l2, l3]))))
}

pub fn compressed_header(object: &Object<'_>) -> Result<Option<CompressedHeader>, InputError> {
    if object.length() < HEADER_BYTES {
        return Ok(None);
    }
    let mut header = [0u8; 8];
    object.read_at(0, &mut header)?;
    let [m0, m1, m2, version, l0, l1, l2, l3] = header;
    let Some(compression) = COMPRESSED_MAGICS
        .iter()
        .find(|(magic, _)| *magic == [m0, m1, m2])
        .map(|(_, compression)| *compression)
    else {
        return Ok(None);
    };
    let [u0, u1, u2] = UNCOMPRESSED_MAGIC;
    Ok(Some(CompressedHeader {
        compression,
        declared_length: u32::from_le_bytes([l0, l1, l2, l3]),
        uncompressed_header: [u0, u1, u2, version, l0, l1, l2, l3],
    }))
}
