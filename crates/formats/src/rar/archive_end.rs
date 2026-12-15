use debar_platform::input::ObjectBytes;

use crate::module::{ExtentFound, ModuleError};
use crate::object::Object;
use crate::rar::headers::{Block, BlockKind, FieldsHeld, Format, Read};
use crate::rar::marker::{
    Opening, Search, begins_with_a_rar14_self_extractor_mark,
    rar14_marker_after_a_self_extractor_mark, search,
};
use crate::rar::present::bytes_present;
use crate::rar::rar5_headers;

pub fn archive_extent_found_beyond_the_reference(
    object: &Object<'_>,
) -> Result<ExtentFound, ModuleError> {
    if begins_with_a_rar14_self_extractor_mark(object)? {
        return Ok(match rar14_marker_after_a_self_extractor_mark(object)? {
            Some(starts_at) => ExtentFound::OpenedByNoOtherExtractor { starts_at },
            None => ExtentFound::NoArchive,
        });
    }
    rar5_archive_extent(object)
}

fn rar5_archive_extent(object: &Object<'_>) -> Result<ExtentFound, ModuleError> {
    let blocks_at = match search(object)? {
        Search::Opened(Opening::Archive {
            format: Format::Rar5,
            blocks_at,
        }) => blocks_at,
        Search::Opened(Opening::CutShort) => return Ok(ExtentFound::Unestablished),
        Search::Opened(
            Opening::Archive {
                format: Format::Rar4 | Format::Rar14,
                ..
            }
            | Opening::LaterFormat
            | Opening::NotFound,
        )
        | Search::PastTheReferenceSearch(_) => return Ok(ExtentFound::ToTheEnd),
    };
    let length = object.length();
    match rar5_headers::block_at(object, blocks_at)? {
        Read::Block(Block {
            kind: BlockKind::Main(_),
            crc_holds: true,
            fields: FieldsHeld::All,
            cut_short: false,
            ..
        }) => {}
        Read::Block(_) | Read::EndOfFile | Read::Refused(_) => {
            return Ok(ExtentFound::Unestablished);
        }
    }
    let mut at = blocks_at;
    loop {
        let Read::Block(block) = rar5_headers::block_at(object, at)? else {
            return Ok(ExtentFound::Unestablished);
        };
        if !block.is_proved_whole_within(length) || block.next_at <= at {
            return Ok(ExtentFound::Unestablished);
        }
        if block.kind == BlockKind::End {
            return Ok(if block.next_at == length {
                ExtentFound::ToTheEnd
            } else {
                ExtentFound::EndsBefore {
                    length: block.next_at,
                }
            });
        }
        at = block.next_at;
    }
}

const CRC_BYTES: u64 = 4;
const HEADER_SIZES_ONE_SIZE_BYTE_HOLDS: u8 = 0x80;

pub fn ends_with_a_rar5_end_block(object: &Object<'_>) -> Result<bool, ModuleError> {
    let length = object.length();
    let tail_length = CRC_BYTES
        .saturating_add(1)
        .saturating_add(u64::from(HEADER_SIZES_ONE_SIZE_BYTE_HOLDS));
    let tail_at = length.saturating_sub(tail_length);
    let tail = bytes_present(object, tail_at, tail_length)?;
    for header_size in 1..HEADER_SIZES_ONE_SIZE_BYTE_HOLDS {
        let block_length = CRC_BYTES
            .saturating_add(1)
            .saturating_add(u64::from(header_size));
        let Some(block_at) = length.checked_sub(block_length) else {
            break;
        };
        let size_byte = block_at
            .saturating_add(CRC_BYTES)
            .checked_sub(tail_at)
            .and_then(|at| usize::try_from(at).ok())
            .and_then(|at| tail.get(at));
        if size_byte != Some(&header_size) {
            continue;
        }
        if let Read::Block(block) = rar5_headers::block_at(object, block_at)?
            && block.kind == BlockKind::End
            && block.crc_holds
            && block.is_proved_whole_within(length)
            && block.next_at == length
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::{
        archive_extent_found_beyond_the_reference, ends_with_a_rar5_end_block, rar5_archive_extent,
    };
    use crate::module::ExtentFound;
    use crate::object::Object;

    const MARKER: &[u8] = b"Rar!\x1a\x07\x01\x00";

    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = u32::MAX;
        for &byte in bytes {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = if crc & 1 == 1 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    fn vint(mut value: usize) -> Vec<u8> {
        let mut bytes = Vec::new();
        loop {
            let low = u8::try_from(value & 0x7f).unwrap();
            value >>= 7;
            if value == 0 {
                bytes.push(low);
                return bytes;
            }
            bytes.push(low | 0x80);
        }
    }

    fn block(kind: u8, fields: &[u8]) -> Vec<u8> {
        let mut header = vec![kind, 0];
        header.extend_from_slice(fields);
        let mut sized = vint(header.len());
        sized.extend(header);
        let mut whole = crc32(&sized).to_le_bytes().to_vec();
        whole.extend(sized);
        whole
    }

    fn archive() -> Vec<u8> {
        let mut bytes = MARKER.to_vec();
        bytes.extend(block(1, &[0]));
        bytes.extend(block(5, &[0]));
        bytes
    }

    fn extent_of(bytes: Vec<u8>) -> ExtentFound {
        rar5_archive_extent(&Object::held(bytes, WorkMeter::unlimited())).unwrap()
    }

    #[test]
    fn a_rar14_self_extractor_s_archive_starts_at_its_marker_and_no_other_extractor_opens_it() {
        let found = |bytes: &[u8]| {
            archive_extent_found_beyond_the_reference(&Object::held(
                bytes.to_vec(),
                WorkMeter::unlimited(),
            ))
            .unwrap()
        };
        assert_eq!(
            found(b"RSFX stub code RE~^\x07\x00"),
            ExtentFound::OpenedByNoOtherExtractor { starts_at: 15 }
        );
        assert_eq!(found(b"RSFX stub code only"), ExtentFound::NoArchive);
    }

    #[test]
    fn an_archive_ending_at_the_object_s_end_runs_to_the_end() {
        assert_eq!(extent_of(archive()), ExtentFound::ToTheEnd);
    }

    #[test]
    fn bytes_after_the_end_block_lie_outside_the_archive() {
        let length = u64::try_from(archive().len()).unwrap();
        let mut followed = archive();
        followed.extend_from_slice(b"bytes of the carrier after the archive");

        assert_eq!(extent_of(followed), ExtentFound::EndsBefore { length });
    }

    #[test]
    fn an_object_not_opening_as_a_rar5_archive_is_left_whole() {
        assert_eq!(
            extent_of(b"not an archive at all".to_vec()),
            ExtentFound::ToTheEnd
        );
    }

    #[test]
    fn an_archive_without_an_end_block_or_with_a_damaged_header_has_no_extent() {
        let mut without_an_end = MARKER.to_vec();
        without_an_end.extend(block(1, &[0]));
        let mut damaged = archive();
        let first_header = MARKER.len();
        damaged[first_header] ^= 0xff;

        assert_eq!(extent_of(without_an_end), ExtentFound::Unestablished);
        assert_eq!(extent_of(damaged), ExtentFound::Unestablished);
    }

    #[test]
    fn a_main_header_naming_a_volume_number_proves_an_extent_only_when_it_holds_one() {
        let ended_by = |main_fields: &[u8]| {
            let mut bytes = MARKER.to_vec();
            bytes.extend(block(1, main_fields));
            bytes.extend(block(5, &[0]));
            extent_of(bytes)
        };

        assert_eq!(ended_by(&[3]), ExtentFound::Unestablished);
        assert_eq!(ended_by(&[3, 2]), ExtentFound::ToTheEnd);
    }

    #[test]
    fn a_file_header_proves_an_extent_only_when_it_holds_the_whole_name_it_declares() {
        const DECLARED_NAME: usize = 9_000;
        let with_a_name_of = |held: usize| {
            let mut fields = vec![0, 0, 0, 0, 0];
            fields.extend(vint(DECLARED_NAME));
            fields.extend(vec![b'n'; held]);
            let mut bytes = MARKER.to_vec();
            bytes.extend(block(1, &[0]));
            bytes.extend(block(2, &fields));
            bytes.extend(block(5, &[0]));
            extent_of(bytes)
        };

        assert_eq!(with_a_name_of(DECLARED_NAME), ExtentFound::ToTheEnd);
        assert_eq!(with_a_name_of(8_191), ExtentFound::Unestablished);
    }

    fn block_with_an_extra_area(kind: u8, fields: &[u8], extra: &[u8]) -> Vec<u8> {
        let mut header = vec![kind, 1];
        header.extend(vint(extra.len()));
        header.extend_from_slice(fields);
        header.extend_from_slice(extra);
        let mut sized = vint(header.len());
        sized.extend(header);
        let mut whole = crc32(&sized).to_le_bytes().to_vec();
        whole.extend(sized);
        whole
    }

    #[test]
    fn a_main_header_proves_an_extent_only_when_its_extra_area_holds_whole_records() {
        const WHOLE_RECORD: &[u8] = &[2, 1, 0];
        const RECORD_RUNNING_OUT: &[u8] = &[5, 1, 0];
        let with_main_extra = |extra: &[u8]| {
            let mut bytes = MARKER.to_vec();
            bytes.extend(block_with_an_extra_area(1, &[0], extra));
            bytes.extend(block(5, &[0]));
            extent_of(bytes)
        };
        let with_end_extra = |extra: &[u8]| {
            let mut bytes = MARKER.to_vec();
            bytes.extend(block(1, &[0]));
            bytes.extend(block_with_an_extra_area(5, &[0], extra));
            extent_of(bytes)
        };

        assert_eq!(with_main_extra(WHOLE_RECORD), ExtentFound::ToTheEnd);
        assert_eq!(
            with_main_extra(RECORD_RUNNING_OUT),
            ExtentFound::Unestablished
        );
        assert_eq!(with_end_extra(WHOLE_RECORD), ExtentFound::ToTheEnd);
        assert_eq!(with_end_extra(RECORD_RUNNING_OUT), ExtentFound::ToTheEnd);
    }

    #[test]
    fn an_end_block_with_a_data_area_proves_no_extent() {
        let mut end_header = vec![5, 2, 4, 0];
        let mut sized = vint(end_header.len());
        sized.append(&mut end_header);
        let mut end_block = crc32(&sized).to_le_bytes().to_vec();
        end_block.extend(sized);
        end_block.extend(b"data");
        let mut bytes = MARKER.to_vec();
        bytes.extend(block(1, &[0]));
        bytes.extend(end_block);

        assert_eq!(extent_of(bytes), ExtentFound::Unestablished);
    }

    #[test]
    fn an_archive_without_a_whole_main_header_first_has_no_extent() {
        let mut end_alone = MARKER.to_vec();
        end_alone.extend(block(5, &[0]));
        let mut main_header_failing_its_checksum = archive();
        main_header_failing_its_checksum[MARKER.len()] ^= 0x01;

        assert_eq!(extent_of(end_alone), ExtentFound::Unestablished);
        assert_eq!(
            extent_of(main_header_failing_its_checksum),
            ExtentFound::Unestablished
        );
    }

    #[test]
    fn only_a_whole_rar5_end_block_in_the_last_bytes_ends_the_object() {
        let ends = |bytes: Vec<u8>| {
            ends_with_a_rar5_end_block(&Object::held(bytes, WorkMeter::unlimited())).unwrap()
        };
        let carried = [b"PK\x05\x06 bytes of a carrier".as_slice(), &archive()].concat();
        let mut wrong_crc = archive();
        let last = wrong_crc.len() - 5;
        wrong_crc[last] ^= 1;

        assert!(ends(archive()));
        assert!(ends(carried.clone()));
        assert!(ends(block(5, &[0])));
        assert!(!ends([carried.as_slice(), b"after"].concat()));
        assert!(!ends(wrong_crc));
        assert!(!ends(block(1, &[0])));
        assert!(!ends(Vec::new()));
    }
}
