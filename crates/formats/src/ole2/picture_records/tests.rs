use super::{
    BehindAMetafile, CompressedMetafile, Metafile, PictureOfAnEntry, a_picture_can_be_followed_at,
    picture_of_an_entry, what_lies_behind_a_metafile,
};

const ENHANCED: u16 = 0xf01a;
const OF_ONE_IDENTIFIER: u16 = 0x3d4;
const OF_TWO_IDENTIFIERS: u16 = 0x3d5;
const OF_NO_PICTURE: u16 = 0x124;
const ZLIB: &[u8] = b"x\x9cand more";
const OTHER_DATA: &[u8] = b"no zlib data";

fn header(length: u32, compression: u8, filter: u8) -> Vec<u8> {
    let mut header = length.to_le_bytes().to_vec();
    header.extend([0; 24]);
    header.extend(length.to_le_bytes());
    header.extend([compression, filter]);
    header
}

fn record(kind: u16, version_and_instance: u16, body: &[u8]) -> Vec<u8> {
    let mut record = version_and_instance.to_le_bytes().to_vec();
    record.extend(kind.to_le_bytes());
    record.extend(u32::try_from(body.len()).unwrap().to_le_bytes());
    record.extend(body);
    record
}

fn metafile(instance: u16, identifiers: usize, header: &[u8], data: &[u8]) -> Vec<u8> {
    let body = [&vec![0x11; identifiers.saturating_mul(16)], header, data].concat();
    record(ENHANCED, instance << 4, &body)
}

fn both_places_deflated(instance: u16) -> Vec<u8> {
    let mut body = vec![0x11; 16];
    body.extend(header(9, 0, 0xfe));
    body.extend(b"x\x9c");
    body.resize(66, 0);
    body[64..].copy_from_slice(&[0, 0xfe]);
    body.extend(ZLIB);
    record(ENHANCED, instance << 4, &body)
}

fn places(found: Metafile) -> [Option<(usize, bool)>; 2] {
    [found.where_its_instance_puts_it, found.at_the_other_place]
        .map(|place| place.map(|place: CompressedMetafile| (place.data_at, place.is_stated)))
}

#[test]
fn the_place_the_instance_gives_is_the_one_stated_where_both_hold_zlib_data() {
    let of_one = Metafile::of(&both_places_deflated(OF_ONE_IDENTIFIER)).unwrap();
    assert_eq!(places(of_one), [Some((58, true)), Some((74, false))]);
    let of_two = Metafile::of(&both_places_deflated(OF_TWO_IDENTIFIERS)).unwrap();
    assert_eq!(places(of_two), [Some((74, true)), Some((58, false))]);
}

#[test]
fn the_other_place_is_the_one_stated_where_the_instances_own_holds_no_picture() {
    let swapped = metafile(OF_TWO_IDENTIFIERS, 1, &header(9, 0, 0xfe), ZLIB);
    let found = Metafile::of(&swapped).unwrap();
    assert_eq!(places(found), [None, Some((58, true))]);
    assert!(!found.is_deflated_data_that_is_not_there());
    assert!(a_picture_can_be_followed_at(&swapped));
}

#[test]
fn a_picture_is_stated_by_its_fields_or_by_its_instance() {
    for (instance, compression, filter, is_stated) in [
        (OF_ONE_IDENTIFIER, 0, 0xfe, true),
        (OF_NO_PICTURE, 0, 0xfe, true),
        (OF_ONE_IDENTIFIER, 7, 0, true),
        (OF_ONE_IDENTIFIER, 0xfe, 0xfe, false),
        (OF_NO_PICTURE, 0, 0, false),
        (OF_NO_PICTURE, 7, 0xfe, false),
    ] {
        let record = metafile(instance, 1, &header(9, compression, filter), ZLIB);
        let found = Metafile::of(&record).unwrap();
        assert_eq!(
            places(found),
            [Some((58, is_stated)), None],
            "{instance:#x} {compression} {filter}"
        );
    }
}

#[test]
fn data_said_to_be_deflated_is_missing_only_in_a_picture_of_a_known_instance() {
    for (instance, header, is_missing) in [
        (OF_ONE_IDENTIFIER, header(9, 0, 0xfe), true),
        (OF_NO_PICTURE, header(9, 0, 0xfe), false),
        (OF_ONE_IDENTIFIER, header(9, 0, 0), false),
        (OF_ONE_IDENTIFIER, header(9, 0xfe, 0xfe), false),
        (OF_ONE_IDENTIFIER, header(0, 0, 0xfe), false),
    ] {
        let found = Metafile::of(&metafile(instance, 1, &header, OTHER_DATA)).unwrap();
        assert_eq!(found.is_deflated_data_that_is_not_there(), is_missing);
    }
    let mut said_at_both = both_places_deflated(OF_TWO_IDENTIFIERS);
    said_at_both[74] = 0;
    said_at_both[40] = 1;
    let found = Metafile::of(&said_at_both).unwrap();
    assert_eq!(places(found), [None, Some((58, true))]);
    assert!(!found.is_deflated_data_that_is_not_there());
}

#[test]
fn a_record_of_no_pictures_instance_is_not_followed_for_data_that_only_starts_as_zlib_does() {
    let stored_as_zlib = metafile(OF_NO_PICTURE, 1, &header(9, 0xfe, 0xfe), ZLIB);
    assert!(!a_picture_can_be_followed_at(&stored_as_zlib));
    let of_a_picture = metafile(OF_ONE_IDENTIFIER, 1, &header(9, 0xfe, 0xfe), ZLIB);
    assert!(a_picture_can_be_followed_at(&of_a_picture));
}

#[test]
fn a_record_too_short_for_its_fields_is_no_picture_in_either_place() {
    let whole = metafile(OF_ONE_IDENTIFIER, 1, &header(9, 0, 0xfe), ZLIB);
    assert_eq!(Metafile::of(&whole[..7]), None);
    let found = Metafile::of(&whole[..50]).unwrap();
    assert_eq!(places(found), [None, None]);
    assert!(!a_picture_can_be_followed_at(&whole[..50]));
    assert!(!a_picture_can_be_followed_at(&whole[..7]));
}

#[test]
fn a_picture_is_followed_whatever_kind_it_is_and_other_records_are_not() {
    for (kind, is_a_picture) in [
        (0xf017, false),
        (0xf018, true),
        (0xf01d, true),
        (0xf0ff, true),
        (0xf100, false),
    ] {
        assert_eq!(
            a_picture_can_be_followed_at(&record(kind, 0, &[0; 60])),
            is_a_picture,
            "{kind:#x}"
        );
    }
}

#[test]
fn what_lies_behind_a_picture_is_another_only_where_its_instance_is_a_pictures() {
    let alternate = |instance: u16, identifiers: usize, header: &[u8], data: &[u8]| {
        [
            &instance.to_le_bytes()[..],
            &vec![0x11; identifiers.saturating_mul(16)],
            header,
            data,
        ]
        .concat()
    };
    let deflated = header(9, 0, 0xfe);
    for (instance, identifiers, data_at) in
        [(OF_ONE_IDENTIFIER, 0, 36), (OF_TWO_IDENTIFIERS, 1, 52)]
    {
        assert_eq!(
            what_lies_behind_a_metafile(&alternate(instance, identifiers, &deflated, ZLIB)),
            BehindAMetafile::AnAlternate(CompressedMetafile {
                data_at,
                declared_length: 9,
                declared_compressed_length: 9,
                is_stated: true,
            })
        );
    }
    let stored = alternate(OF_ONE_IDENTIFIER, 0, &header(9, 0xfe, 0xfe), ZLIB);
    assert!(matches!(
        what_lies_behind_a_metafile(&stored),
        BehindAMetafile::AnAlternate(CompressedMetafile {
            is_stated: false,
            ..
        })
    ));
    for header in [header(9, 0xfe, 0xfe), header(0, 0, 0xfe)] {
        assert_eq!(
            what_lies_behind_a_metafile(&alternate(OF_ONE_IDENTIFIER, 0, &header, OTHER_DATA)),
            BehindAMetafile::AnAlternateThatIsNotDeflated
        );
    }
    for rest in [
        alternate(OF_NO_PICTURE, 0, &deflated, ZLIB),
        alternate(OF_ONE_IDENTIFIER, 0, &deflated, OTHER_DATA),
        alternate(OF_ONE_IDENTIFIER, 0, &[0; 8], &[]),
        Vec::new(),
    ] {
        assert_eq!(
            what_lies_behind_a_metafile(&rest),
            BehindAMetafile::NoPicture
        );
    }
}

struct Entry {
    version: u16,
    instance: u16,
    kinds: [u8; 2],
    picture_bytes: u32,
    references: u32,
    delayed_to: u32,
    name_bytes: u8,
    behind: usize,
}

const IN_USE: Entry = Entry {
    version: 2,
    instance: 2,
    kinds: [2, 2],
    picture_bytes: 9,
    references: 1,
    delayed_to: 77,
    name_bytes: 0,
    behind: 0,
};

impl Entry {
    fn picture(&self) -> Option<PictureOfAnEntry> {
        let mut body = self.kinds.to_vec();
        body.extend([0; 18]);
        body.extend(self.picture_bytes.to_le_bytes());
        body.extend(self.references.to_le_bytes());
        body.extend(self.delayed_to.to_le_bytes());
        body.extend([0, self.name_bytes, 0, 0]);
        body.resize(self.behind.saturating_add(36), 0);
        picture_of_an_entry(&record(0xf007, self.version | self.instance << 4, &body))
    }
}

#[test]
fn an_entry_says_where_its_picture_lies() {
    assert_eq!(IN_USE.picture(), Some(PictureOfAnEntry::IsDelayedTo(77)));
    let nowhere = Entry {
        delayed_to: u32::MAX,
        ..IN_USE
    };
    assert_eq!(nowhere.picture(), Some(PictureOfAnEntry::IsNowhere));
    let named = Entry {
        name_bytes: 10,
        behind: 10,
        ..IN_USE
    };
    assert_eq!(named.picture(), Some(PictureOfAnEntry::IsDelayedTo(77)));
    let embedded = Entry {
        behind: 11,
        ..named
    };
    assert_eq!(embedded.picture(), Some(PictureOfAnEntry::LiesAt(54)));
}

#[test]
fn what_only_reads_like_an_entry_or_is_not_in_use_gives_no_picture() {
    let of_one_kind = |kinds| Entry { kinds, ..IN_USE }.picture();
    assert!(of_one_kind([2, 0]).is_some());
    assert!(of_one_kind([0, 2]).is_some());
    assert_eq!(of_one_kind([0, 0]), None);
    for entry in [
        Entry {
            version: 1,
            ..IN_USE
        },
        Entry {
            instance: 0,
            kinds: [0, 0],
            ..IN_USE
        },
        Entry {
            picture_bytes: 0,
            ..IN_USE
        },
        Entry {
            references: 0,
            ..IN_USE
        },
    ] {
        assert_eq!(entry.picture(), None);
    }
}
