#![forbid(unsafe_code)]

#[path = "modules/module_opened_alone.rs"]
#[allow(dead_code)]
mod module_opened_alone;

use debar_formats::{ACTIVE_MIME_FILES, FLASH_FILES, FormatModule, ModuleError};
use debar_image::ObjectKind;
use module_opened_alone::{Meters, opened_by};

const TAGS: usize = 20_000;
const FLASH_HEADER: &[u8] = b"FWS\x09\0\0\0\0\x28\0\0\0\0\x18\x01\0";
const EMPTY_TAG: &[u8] = &[0x40, 0];
const EMPTY_SPRITE: &[u8] = &[0xc4, 0x09, 1, 0, 1, 0];
const TAG_CARRYING_NOTHING: &[u8] = &[0xc6, 0x15, 1, 0, 0, 0, 0, 0];
const FEWEST_UNITS_FOR_A_TAG: u64 = 3;
const MOST_UNITS_FOR_A_TAG: u64 = 4;
const UNITS_FOR_A_PART: u64 = 2_000;
const ACTIVE_MIME_HEADER: &[u8] = b"ActiveMime\0\0\x01\xf0\x04\0\0\0\xff\xff\xff\xff";
const NO_KEYS: &[u8] = &[0, 0, 0x0d, 0xf0, 0, 0, 0, 0];
const MACROS_OF_NOTHING: &[u8] =
    b"\0\0\x07\xf0\x1c\0\0\0\x04\0\0\0\x04\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x78\x9c\x03\0\0\0\0\x01";
const FEWEST_UNITS_FOR_A_RECORD: u64 = 16;
const SEARCHED: usize = 4_096;

struct Cost {
    parts: u64,
    of_the_reference: u64,
    beyond: u64,
}

fn cost(module: &dyn FormatModule, kind: ObjectKind, file: Vec<u8>) -> Result<Cost, ModuleError> {
    let meters = Meters::allowing(None, None);
    let opened = opened_by(module, kind, file, &meters)?;
    Ok(Cost {
        parts: opened.parts,
        of_the_reference: meters.work.spent(),
        beyond: meters.beyond.spent(),
    })
}

fn units(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

#[test]
fn walking_the_tags_of_a_flash_file_is_paid_for_beyond_the_references_work()
-> Result<(), ModuleError> {
    for (case, tag) in [("empty tags", EMPTY_TAG), ("sprites", EMPTY_SPRITE)] {
        let file = [FLASH_HEADER, &tag.repeat(TAGS)].concat();
        let cost = cost(&FLASH_FILES, ObjectKind::Flash, file)?;
        let tags = units(TAGS);
        assert_eq!(cost.parts, 0, "{case}");
        assert!(cost.beyond >= tags.saturating_mul(FEWEST_UNITS_FOR_A_TAG));
        assert!(cost.beyond <= tags.saturating_mul(MOST_UNITS_FOR_A_TAG));
        assert!(cost.of_the_reference < 100, "{case}");
    }
    Ok(())
}

#[test]
fn each_file_a_flash_file_carries_is_paid_for_as_it_is_handed_on() -> Result<(), ModuleError> {
    let file = [FLASH_HEADER, &TAG_CARRYING_NOTHING.repeat(100)].concat();
    let cost = cost(&FLASH_FILES, ObjectKind::Flash, file)?;
    assert_eq!(cost.parts, 100);
    assert!(cost.beyond >= UNITS_FOR_A_PART.saturating_mul(100));
    Ok(())
}

#[test]
fn reading_the_records_of_an_active_mime_file_is_paid_for_beyond_the_references_work()
-> Result<(), ModuleError> {
    let of = |rest: Vec<u8>| {
        cost(
            &ACTIVE_MIME_FILES,
            ObjectKind::BinaryData,
            [ACTIVE_MIME_HEADER, &rest].concat(),
        )
    };
    let searched = of(vec![0xff; SEARCHED])?;
    assert_eq!(searched.parts, 1);
    assert!(searched.beyond >= units(SEARCHED) / 16);
    assert!(searched.of_the_reference < 10);

    let records = of(NO_KEYS.repeat(TAGS))?;
    assert_eq!(records.parts, 0);
    assert!(records.beyond >= units(TAGS).saturating_mul(FEWEST_UNITS_FOR_A_RECORD));
    assert!(records.of_the_reference < 10);

    let packed = of(MACROS_OF_NOTHING.repeat(100))?;
    assert_eq!(packed.parts, 100);
    assert!(packed.beyond >= UNITS_FOR_A_PART.saturating_mul(100));
    Ok(())
}
