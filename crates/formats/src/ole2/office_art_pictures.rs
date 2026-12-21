use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::Fields;
use crate::module::ObjectWindow;

const RECORD_HEADER_BYTES: u64 = 8;
const CONTAINER_VERSION: u16 = 0xf;
const DRAWING_GROUP_CONTAINER: u16 = 0xf000;
const PICTURE_STORE: u16 = 0xf001;
const PICTURE_STORE_ENTRY: u16 = 0xf007;
const PICTURE_STORE_ENTRY_BYTES: u64 = 36;
const ENTRY_SIZE_AT: usize = 20;
const ENTRY_NAME_LENGTH_AT: usize = 33;
const FIRST_PICTURE_TYPE: u16 = 0xf018;
const LAST_PICTURE_TYPE: u16 = 0xf117;

const EMF: &[u16] = &[0xf01a];
const WMF: &[u16] = &[0xf01b];
const PICT: &[u16] = &[0xf01c];
const JPEG: &[u16] = &[0xf01d, 0xf02a];
const PNG: &[u16] = &[0xf01e];
const DIB: &[u16] = &[0xf01f];
const TIFF: &[u16] = &[0xf029];
const PICTURE_KINDS: [(&[u16], u16, u64); 16] = [
    (EMF, 0x3d4, 50),
    (EMF, 0x3d5, 66),
    (WMF, 0x216, 50),
    (WMF, 0x217, 66),
    (PICT, 0x542, 50),
    (PICT, 0x543, 66),
    (JPEG, 0x46a, 17),
    (JPEG, 0x46b, 33),
    (JPEG, 0x6e2, 17),
    (JPEG, 0x6e3, 33),
    (PNG, 0x6e0, 17),
    (PNG, 0x6e1, 33),
    (DIB, 0x7a8, 17),
    (DIB, 0x7a9, 33),
    (TIFF, 0x6e4, 17),
    (TIFF, 0x6e5, 33),
];

#[derive(Debug, Clone, Copy)]
struct RecordHeader {
    version: u16,
    instance: u16,
    kind: u16,
    length: u64,
}

pub fn office_art_pictures(
    drawing_group: &dyn ObjectBytes,
) -> Result<Vec<ObjectWindow>, InputError> {
    let mut pictures = Vec::new();
    let Some(container) = header_at(drawing_group, 0)? else {
        return Ok(pictures);
    };
    if container.version != CONTAINER_VERSION
        || container.instance != 0
        || container.kind != DRAWING_GROUP_CONTAINER
    {
        return Ok(pictures);
    }
    let end = drawing_group.length();
    let mut at = RECORD_HEADER_BYTES;
    while let Some(record) = whole_header_before(drawing_group, at, end)? {
        let body = at.saturating_add(RECORD_HEADER_BYTES);
        if record.version == CONTAINER_VERSION && record.kind == PICTURE_STORE {
            let store_end = body.saturating_add(record.length.min(end.saturating_sub(body)));
            store_pictures(drawing_group, body, store_end, &mut pictures)?;
        }
        at = body.saturating_add(record.length);
    }
    Ok(pictures)
}

fn store_pictures(
    drawing_group: &dyn ObjectBytes,
    start: u64,
    end: u64,
    pictures: &mut Vec<ObjectWindow>,
) -> Result<(), InputError> {
    let mut at = start;
    while let Some(entry) = whole_header_before(drawing_group, at, end)? {
        let body = at.saturating_add(RECORD_HEADER_BYTES);
        if entry.kind == PICTURE_STORE_ENTRY {
            let Some(fields) = bytes_at(drawing_group, body, PICTURE_STORE_ENTRY_BYTES)? else {
                return Ok(());
            };
            let size = u64::from(Fields::of(&fields).u32_at(ENTRY_SIZE_AT));
            let name_length = u64::from(fields.get(ENTRY_NAME_LENGTH_AT).copied().unwrap_or(0));
            let picture_at = body
                .saturating_add(PICTURE_STORE_ENTRY_BYTES)
                .saturating_add(name_length);
            if picture_at <= end {
                let extent = size.min(end.saturating_sub(picture_at));
                if extent < RECORD_HEADER_BYTES {
                    return Ok(());
                }
                picture(drawing_group, picture_at, extent, pictures)?;
            }
        } else if (FIRST_PICTURE_TYPE..=LAST_PICTURE_TYPE).contains(&entry.kind) {
            picture(drawing_group, at, end.saturating_sub(at), pictures)?;
        }
        at = body.saturating_add(entry.length);
    }
    Ok(())
}

fn whole_header_before(
    bytes: &dyn ObjectBytes,
    at: u64,
    end: u64,
) -> Result<Option<RecordHeader>, InputError> {
    if end.saturating_sub(at) < RECORD_HEADER_BYTES || at > end {
        return Ok(None);
    }
    header_at(bytes, at)
}

fn picture(
    drawing_group: &dyn ObjectBytes,
    at: u64,
    extent: u64,
    pictures: &mut Vec<ObjectWindow>,
) -> Result<(), InputError> {
    let Some(record) = header_at(drawing_group, at)? else {
        return Ok(());
    };
    let Some(skipped) = PICTURE_KINDS
        .iter()
        .find(|(of, instance, _)| of.contains(&record.kind) && *instance == record.instance)
        .map(|(_, _, skipped)| *skipped)
    else {
        return Ok(());
    };
    let header_and_skipped = RECORD_HEADER_BYTES.saturating_add(skipped);
    if extent < header_and_skipped {
        return Ok(());
    }
    let length = record.length.min(extent.saturating_sub(header_and_skipped));
    if length > 0 {
        pictures.push(ObjectWindow {
            offset: at.saturating_add(header_and_skipped),
            length,
        });
    }
    Ok(())
}

fn header_at(bytes: &dyn ObjectBytes, at: u64) -> Result<Option<RecordHeader>, InputError> {
    let Some(header) = bytes_at(bytes, at, RECORD_HEADER_BYTES)? else {
        return Ok(None);
    };
    let fields = Fields::of(&header);
    let version_and_instance = fields.u16_at(0);
    Ok(Some(RecordHeader {
        version: version_and_instance & 0xf,
        instance: version_and_instance >> 4,
        kind: fields.u16_at(2),
        length: u64::from(fields.u32_at(4)),
    }))
}

fn bytes_at(bytes: &dyn ObjectBytes, at: u64, length: u64) -> Result<Option<Vec<u8>>, InputError> {
    crate::little_endian::read_within(bytes, at, length)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn record(version: u16, instance: u16, kind: u16, body: &[u8]) -> Vec<u8> {
        let mut record = (version | instance << 4).to_le_bytes().to_vec();
        record.extend_from_slice(&kind.to_le_bytes());
        record.extend_from_slice(&u32::try_from(body.len()).unwrap().to_le_bytes());
        record.extend_from_slice(body);
        record
    }

    fn png(marker: &[u8]) -> Vec<u8> {
        record(0, 0x6e0, 0xf01e, &[&[0x11; 17][..], marker].concat())
    }

    #[test]
    fn a_store_after_the_drawing_group_container_is_walked_too() {
        let first = record(0xf, 1, PICTURE_STORE, &png(b"FIRST"));
        let second = record(0xf, 1, PICTURE_STORE, &png(b"SECOND"));
        let group = [record(0xf, 0, DRAWING_GROUP_CONTAINER, &first), second].concat();

        let found = office_art_pictures(&group.as_slice()).unwrap();

        let bytes: Vec<&[u8]> = found
            .iter()
            .map(|window| {
                &group[usize::try_from(window.offset).unwrap()..]
                    [..usize::try_from(window.length).unwrap()]
            })
            .collect();
        assert_eq!(bytes, [b"FIRST".as_slice(), b"SECOND"]);
    }

    #[test]
    fn a_group_not_starting_with_its_container_has_no_pictures() {
        let store = record(0xf, 1, PICTURE_STORE, &png(b"FIRST"));

        assert_eq!(office_art_pictures(&store.as_slice()).unwrap(), []);
    }
}
