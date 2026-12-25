use debar_platform::input::{InputError, ObjectBytes};

use crate::flash::header::{Compression, HEADER_BYTES, compressed_header, uncompressed_length};
use crate::flash::steps::AfterTheStep;
use crate::flash::zlib_body::ZlibBody;
use crate::held_bytes::BoundedMemory;
use crate::little_endian::{Fields, read_within};
use crate::object::Object;

const LZMA_LENGTH_AT: u64 = HEADER_BYTES;
const LZMA_LENGTH_BYTES: u64 = 4;
const LZMA_PROPERTIES_BYTES: u64 = 5;
const LZMA_DATA_AT: u64 = LZMA_LENGTH_AT + LZMA_LENGTH_BYTES + LZMA_PROPERTIES_BYTES;

pub fn end_of_a_file(file: &Object<'_>, _: &BoundedMemory) -> Result<Vec<u64>, InputError> {
    let ends_at = match compressed_header(file)?.map(|header| header.compression) {
        None => uncompressed_length(file)?,
        Some(Compression::Zlib) => end_of_the_zlib_body(file)?,
        Some(Compression::Lzma) => read_within(file, LZMA_LENGTH_AT, LZMA_LENGTH_BYTES)?
            .map(|length| LZMA_DATA_AT.saturating_add(u64::from(Fields::of(&length).u32_at(0)))),
    };
    Ok(ends_at
        .filter(|ends_at| *ends_at <= file.length())
        .into_iter()
        .collect())
}

fn end_of_the_zlib_body(file: &Object<'_>) -> Result<Option<u64>, InputError> {
    let mut body = ZlibBody::new(file.clone());
    loop {
        match body.next_step()?.after {
            AfterTheStep::More => {}
            AfterTheStep::Ended => return Ok(Some(body.ends_at())),
            AfterTheStep::CutShort { .. } | AfterTheStep::Damaged { .. } => return Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use debar_matching::WorkMeter;

    use super::*;

    fn end_of(file: &[u8]) -> Vec<u64> {
        let object = Object::held(file.to_vec(), WorkMeter::unlimited());
        end_of_a_file(&object, &BoundedMemory::bounded_by(Some(1 << 20))).unwrap()
    }

    #[test]
    fn a_file_ends_where_its_length_or_its_compressed_body_does() {
        let tail = b"what stands behind";
        let plain = [&b"FWS\x08\x30\0\0\0"[..], &[7; 40]].concat();
        assert_eq!(end_of(&[&plain[..], tail].concat()), [48]);
        assert!(end_of(&plain[..40]).is_empty());
        let mut packed = flate2::write::ZlibEncoder::new(
            b"CWS\x08\x30\0\0\0".to_vec(),
            flate2::Compression::best(),
        );
        packed.write_all(&[7; 40]).unwrap();
        let packed = packed.finish().unwrap();
        assert_eq!(end_of(&[&packed[..], tail].concat()), [packed.length()]);
        assert!(end_of(&packed[..packed.len() - 6]).is_empty());
        let lzma = [&b"ZWS\x0d\x30\0\0\0\x09\0\0\0"[..], &[0; 14], tail].concat();
        assert_eq!(end_of(&lzma), [26]);
    }
}
