use debar_matching::{ByteWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::Fields;
use crate::module::ObjectWindow;

const RECORD_HEADER_BYTES: u64 = 8;
const RECORD_HEADER: usize = 8;
const CONTAINER_VERSION: u16 = 0xf;
const DRAWING_GROUP_CONTAINER: u16 = 0xf000;
const PICTURE_STORE: u16 = 0xf001;
const PICTURE_STORE_ENTRY: u16 = 0xf007;
const PICTURE_STORE_ENTRY_BYTES: u64 = 36;
const PICTURE_STORE_ENTRY_FIELDS: usize = 36;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WalkAfterAStore {
    GoesOn,
    Stops,
}

enum NextHeader {
    Whole(RecordHeader),
    CutShort,
    NothingLeft,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct OfficeArtPictures {
    walk: Walk,
}

#[derive(Debug, Clone, Copy, Default)]
enum Walk {
    #[default]
    NotBegun,
    BetweenStores {
        at: u64,
    },
    InAStore(Store),
    Ended,
}

#[derive(Debug, Clone, Copy)]
struct Store {
    at: u64,
    end: u64,
    next_record_at: u64,
    when_cut_short: WalkAfterAStore,
}

struct DrawingGroup<'g> {
    bytes: &'g dyn ObjectBytes,
    work: &'g WorkMeter,
}

impl OfficeArtPictures {
    pub fn next(
        &mut self,
        drawing_group: &dyn ObjectBytes,
        work: &WorkMeter,
    ) -> Result<Option<ObjectWindow>, InputError> {
        let drawing_group = DrawingGroup {
            bytes: drawing_group,
            work,
        };
        loop {
            let found = match self.walk {
                Walk::NotBegun => {
                    self.walk = drawing_group.first_step()?;
                    None
                }
                Walk::BetweenStores { at } => {
                    self.walk = drawing_group.step_between_stores(at)?;
                    None
                }
                Walk::InAStore(store) => {
                    let (walk, found) = drawing_group.step_in_a_store(store)?;
                    self.walk = walk;
                    found
                }
                Walk::Ended => return Ok(None),
            };
            if found.is_some() {
                return Ok(found);
            }
        }
    }
}

impl Store {
    const fn left_cut_short(self) -> Walk {
        match self.when_cut_short {
            WalkAfterAStore::GoesOn => self.left(),
            WalkAfterAStore::Stops => Walk::Ended,
        }
    }

    const fn left(self) -> Walk {
        Walk::BetweenStores {
            at: self.next_record_at,
        }
    }
}

impl DrawingGroup<'_> {
    fn first_step(&self) -> Result<Walk, InputError> {
        Ok(match self.header_at(0)? {
            Some(container)
                if container.version == CONTAINER_VERSION
                    && container.instance == 0
                    && container.kind == DRAWING_GROUP_CONTAINER =>
            {
                Walk::BetweenStores {
                    at: RECORD_HEADER_BYTES,
                }
            }
            Some(_) | None => Walk::Ended,
        })
    }

    fn step_between_stores(&self, at: u64) -> Result<Walk, InputError> {
        let end = self.bytes.length();
        let NextHeader::Whole(record) = self.next_header(at, end)? else {
            return Ok(Walk::Ended);
        };
        let body = at.saturating_add(RECORD_HEADER_BYTES);
        let next_record_at = body.saturating_add(record.length);
        Ok(
            if record.version == CONTAINER_VERSION && record.kind == PICTURE_STORE {
                Walk::InAStore(Store {
                    at: body,
                    end: next_record_at.min(end),
                    next_record_at,
                    when_cut_short: WalkAfterAStore::Stops,
                })
            } else {
                Walk::BetweenStores { at: next_record_at }
            },
        )
    }

    fn step_in_a_store(&self, store: Store) -> Result<(Walk, Option<ObjectWindow>), InputError> {
        let entry = match self.next_header(store.at, store.end)? {
            NextHeader::Whole(entry) => entry,
            NextHeader::CutShort => return Ok((store.left_cut_short(), None)),
            NextHeader::NothingLeft => return Ok((store.left(), None)),
        };
        let body = store.at.saturating_add(RECORD_HEADER_BYTES);
        let mut went_on = Store {
            at: body.saturating_add(entry.length),
            ..store
        };
        let mut found = None;
        if entry.kind == PICTURE_STORE_ENTRY {
            if let Some(embedded) = self.embedded_picture(body, store.end)? {
                if embedded.length < RECORD_HEADER_BYTES {
                    return Ok((store.left_cut_short(), None));
                }
                went_on.when_cut_short = WalkAfterAStore::GoesOn;
                found = self
                    .header_at(embedded.offset)?
                    .and_then(|record| record.picture(embedded));
            }
        } else if (FIRST_PICTURE_TYPE..=LAST_PICTURE_TYPE).contains(&entry.kind) {
            went_on.when_cut_short = WalkAfterAStore::GoesOn;
            found = entry.picture(ObjectWindow {
                offset: store.at,
                length: store.end.saturating_sub(store.at),
            });
        }
        Ok((Walk::InAStore(went_on), found))
    }

    fn embedded_picture(
        &self,
        entry_body: u64,
        store_end: u64,
    ) -> Result<Option<ObjectWindow>, InputError> {
        let fixed_end = entry_body.saturating_add(PICTURE_STORE_ENTRY_BYTES);
        if fixed_end > store_end {
            return Ok(None);
        }
        let Some(entry) = self.read_at::<PICTURE_STORE_ENTRY_FIELDS>(entry_body)? else {
            return Ok(None);
        };
        let size = u64::from(Fields::of(&entry).u32_at(ENTRY_SIZE_AT));
        let name_length = u64::from(entry.get(ENTRY_NAME_LENGTH_AT).copied().unwrap_or(0));
        let offset = fixed_end.saturating_add(name_length);
        Ok(store_end.checked_sub(offset).map(|left| ObjectWindow {
            offset,
            length: size.min(left),
        }))
    }

    fn next_header(&self, at: u64, end: u64) -> Result<NextHeader, InputError> {
        let left = end.saturating_sub(at);
        if left == 0 {
            return Ok(NextHeader::NothingLeft);
        }
        if left < RECORD_HEADER_BYTES {
            return Ok(NextHeader::CutShort);
        }
        Ok(self
            .header_at(at)?
            .map_or(NextHeader::CutShort, NextHeader::Whole))
    }

    fn header_at(&self, at: u64) -> Result<Option<RecordHeader>, InputError> {
        Ok(self.read_at::<RECORD_HEADER>(at)?.map(|header| {
            let fields = Fields::of(&header);
            let version_and_instance = fields.u16_at(0);
            RecordHeader {
                version: version_and_instance & 0xf,
                instance: version_and_instance >> 4,
                kind: fields.u16_at(2),
                length: u64::from(fields.u32_at(4)),
            }
        }))
    }

    fn read_at<const LENGTH: usize>(&self, at: u64) -> Result<Option<[u8; LENGTH]>, InputError> {
        let mut read = [0u8; LENGTH];
        let length = read.as_slice().length();
        self.work
            .charge_bytes_within_the_budget(ByteWork::Read, length)?;
        if at
            .checked_add(length)
            .is_none_or(|end| end > self.bytes.length())
        {
            return Ok(None);
        }
        self.bytes.read_at(at, &mut read)?;
        Ok(Some(read))
    }
}

impl RecordHeader {
    fn picture(self, within: ObjectWindow) -> Option<ObjectWindow> {
        let skipped = PICTURE_KINDS
            .iter()
            .find(|(of, instance, _)| of.contains(&self.kind) && *instance == self.instance)
            .map(|(_, _, skipped)| *skipped)?;
        let header_and_skipped = RECORD_HEADER_BYTES.saturating_add(skipped);
        let length = self
            .length
            .min(within.length.checked_sub(header_and_skipped)?);
        (length > 0).then_some(ObjectWindow {
            offset: within.offset.saturating_add(header_and_skipped),
            length,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing
    )]

    use super::*;

    fn office_art_pictures(group: &dyn ObjectBytes) -> Result<Vec<ObjectWindow>, InputError> {
        let work = WorkMeter::unlimited();
        let mut pictures = OfficeArtPictures::default();
        let mut found = Vec::new();
        while let Some(picture) = pictures.next(group, &work)? {
            found.push(picture);
        }
        Ok(found)
    }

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

    fn container(stores: &[Vec<u8>]) -> Vec<u8> {
        record(0xf, 0, DRAWING_GROUP_CONTAINER, &stores.concat())
    }

    fn found(group: &[u8]) -> Vec<Vec<u8>> {
        office_art_pictures(&group)
            .unwrap()
            .iter()
            .map(|window| {
                let start = usize::try_from(window.offset).unwrap();
                group[start..start + usize::try_from(window.length).unwrap()].to_vec()
            })
            .collect()
    }

    const LATER: &[u8] = b"LATER";
    const FIRST: &[u8] = b"FIRST";
    const UNRECOGNISED: u16 = 0xf00b;

    fn entry_with_a_picture_of(size: u32) -> Vec<u8> {
        let mut fixed_fields = vec![0u8; 36];
        fixed_fields[ENTRY_SIZE_AT..ENTRY_SIZE_AT + 4].copy_from_slice(&size.to_le_bytes());
        record(2, 6, PICTURE_STORE_ENTRY, &fixed_fields)
    }

    fn found_after(first_store: &[u8]) -> Vec<Vec<u8>> {
        found(&container(&[
            record(0xf, 1, PICTURE_STORE, first_store),
            record(0xf, 1, PICTURE_STORE, &png(LATER)),
        ]))
    }

    #[test]
    fn a_store_walked_to_its_end_lets_the_walk_go_on_though_it_held_no_picture() {
        let unrecognised = record(0, 0, UNRECOGNISED, &[1, 2, 3]);
        let mut overrunning = unrecognised.clone();
        overrunning[4] = 100;
        let name_overrunning = {
            let mut fixed_fields = vec![0u8; 36];
            fixed_fields[ENTRY_NAME_LENGTH_AT] = 0xff;
            record(2, 6, PICTURE_STORE_ENTRY, &fixed_fields)
        };
        for (case, store) in [
            ("an empty store", Vec::new()),
            ("an unrecognised record", unrecognised),
            ("a record overrunning the store", overrunning),
            (
                "an entry whose fixed fields overrun the store",
                record(2, 6, PICTURE_STORE_ENTRY, &[0; 20]),
            ),
            ("an entry whose name overruns the store", name_overrunning),
            (
                "a picture of no bytes",
                [record(0, 0x6e0, 0xf01e, &[]), vec![0; 17]].concat(),
            ),
        ] {
            assert_eq!(found_after(&store), [LATER], "{case}");
        }
    }

    #[test]
    fn a_store_cut_short_before_any_picture_record_stops_the_walk() {
        for (case, store) in [
            ("three bytes", vec![1, 2, 3]),
            (
                "an unrecognised record, then five bytes",
                [record(0, 0, UNRECOGNISED, &[1, 2, 3]), vec![0; 5]].concat(),
            ),
            (
                "an entry overrunning the store, then five bytes",
                [record(2, 6, PICTURE_STORE_ENTRY, &[0; 20]), vec![0; 5]].concat(),
            ),
            (
                "an entry whose picture has no room for a header",
                [entry_with_a_picture_of(4), vec![0; 8]].concat(),
            ),
        ] {
            assert_eq!(found_after(&store), Vec::<Vec<u8>>::new(), "{case}");
        }
    }

    #[test]
    fn a_store_cut_short_after_a_picture_record_lets_the_walk_go_on() {
        let first_and_three_bytes = [FIRST, &[0; 3]].concat();
        let entry_without_room = [entry_with_a_picture_of(4), vec![0; 8]].concat();
        let first_and_the_entry = [FIRST, &entry_without_room[..17]].concat();
        for (case, store, expected) in [
            (
                "a picture, then three bytes",
                [png(FIRST), vec![0; 3]].concat(),
                vec![first_and_three_bytes, LATER.to_vec()],
            ),
            (
                "a picture, then an entry whose picture has no room for a header",
                [png(FIRST), entry_without_room].concat(),
                vec![first_and_the_entry, LATER.to_vec()],
            ),
            (
                "a picture of an unrecognised instance, then three bytes",
                [record(0, 0x123, 0xf01e, &[0x11; 17]), vec![0; 3]].concat(),
                vec![LATER.to_vec()],
            ),
            (
                "a picture cut before its bytes, then three bytes",
                [record(0, 0x6e0, 0xf01e, &[0x11; 4]), vec![0; 3]].concat(),
                vec![LATER.to_vec()],
            ),
        ] {
            assert_eq!(found_after(&store), expected, "{case}");
        }
    }

    #[test]
    fn a_store_entry_whose_fixed_fields_overrun_the_store_is_skipped() {
        let overrun = [record(2, 6, PICTURE_STORE_ENTRY, &[]), png(b"AFTER")].concat();
        let group = container(&[record(0xf, 1, PICTURE_STORE, &overrun)]);

        assert_eq!(found(&group), [b"AFTER".to_vec()]);
    }
}
