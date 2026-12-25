use debar_image::ObjectKind;
use debar_platform::input::{InputError, ObjectBytes};

use crate::file_system_volume::{BOOT_SECTOR_BYTES, FileSystemVolume, file_system_volume};
use crate::mbr_partition_table::an_mbr_partition_table_lays_out_a_partition;

const GUID_PARTITION_TABLE_MARK: &[u8] = b"EFI PART";
const SECOND_SECTOR_BY_SECTOR_SIZE: [u64; 2] = [512, 4096];
const BOOT_SIGNATURE_AT: u64 = 510;
const BOOT_SIGNATURE: &[u8] = &[0x55, 0xaa];
const APPLE_DRIVER_MARK: &[u8] = b"ER";
const APPLE_BLOCK_SIZES: [u64; 4] = [512, 1024, 2048, 4096];
const APPLE_PARTITION_MARK: &[u8] = b"PM\0\0";
const BTRFS_MARK: &[u8] = b"_BHRfS_M";
const BTRFS_MARK_AT: u64 = 65_600;
const BYTES_HOLDING_THE_MARKS_NEAR_THE_START: usize = 1152;
const DISC_DESCRIPTORS_AT: u64 = 32_768;
const DISC_SECTOR_BYTES: u64 = 2048;
const PRIMARY_VOLUME: u8 = 1;

pub struct DiskLayouts {
    pub volume: Option<FileSystemVolume>,
    pub kinds: Vec<ObjectKind>,
}

type HeldBy = fn(&dyn ObjectBytes) -> Result<bool, InputError>;

const TABLES_MARKED_NEAR_THE_START: [(ObjectKind, HeldBy); 3] = [
    (
        ObjectKind::MasterBootRecord,
        an_mbr_partition_table_lays_out_a_partition,
    ),
    (ObjectKind::ApplePartitionMap, holds_an_apple_partition_map),
    (ObjectKind::GuidPartitionTable, holds_a_guid_partition_table),
];

pub fn disk_layouts_of(object: &dyn ObjectBytes) -> Result<DiskLayouts, InputError> {
    layouts_marked_in(object, &TABLES_MARKED_NEAR_THE_START)
}

pub fn a_partition_lays_out_a_disk(partition: &dyn ObjectBytes) -> Result<bool, InputError> {
    if holds_at(partition, BOOT_SIGNATURE_AT, BOOT_SIGNATURE)? {
        return Ok(true);
    }
    let [_, without_a_boot_record @ ..] = &TABLES_MARKED_NEAR_THE_START;
    let layouts = layouts_marked_in(partition, without_a_boot_record)?;
    Ok(layouts.volume.is_some() || !layouts.kinds.is_empty())
}

fn layouts_marked_in(
    object: &dyn ObjectBytes,
    tables: &[(ObjectKind, HeldBy)],
) -> Result<DiskLayouts, InputError> {
    let mut layouts = DiskLayouts {
        volume: None,
        kinds: Vec::new(),
    };
    if object.length() <= u64::try_from(BOOT_SECTOR_BYTES).unwrap_or(u64::MAX) {
        return Ok(layouts);
    }
    let object = &StartHeld::of(object)?;
    layouts.volume = file_system_volume(&object.start, object)?;
    for (kind, is_held_by) in tables {
        if is_held_by(object)? {
            layouts.kinds.push(*kind);
        }
    }
    let disc = disc_described_in(object)?;
    if disc.holds_an_iso_9660_volume {
        layouts.kinds.push(ObjectKind::Iso9660);
    }
    if disc.holds_a_udf_volume {
        layouts.kinds.push(ObjectKind::Udf);
    }
    if holds_at(object, BTRFS_MARK_AT, BTRFS_MARK)? {
        layouts.kinds.push(ObjectKind::BtrfsVolume);
    }
    Ok(layouts)
}

struct StartHeld<'o> {
    object: &'o dyn ObjectBytes,
    start: Vec<u8>,
}

impl<'o> StartHeld<'o> {
    fn of(object: &'o dyn ObjectBytes) -> Result<Self, InputError> {
        let present = usize::try_from(object.length())
            .unwrap_or(usize::MAX)
            .min(BYTES_HOLDING_THE_MARKS_NEAR_THE_START);
        let mut start = vec![0u8; present];
        object.read_at(0, &mut start)?;
        Ok(Self { object, start })
    }
}

impl ObjectBytes for StartHeld<'_> {
    fn length(&self) -> u64 {
        self.object.length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let held = usize::try_from(offset)
            .ok()
            .and_then(|from| self.start.get(from..from.checked_add(into.len())?));
        match held {
            Some(held) => {
                into.copy_from_slice(held);
                Ok(())
            }
            None => self.object.read_at(offset, into),
        }
    }
}

fn holds_a_guid_partition_table(object: &dyn ObjectBytes) -> Result<bool, InputError> {
    for second_sector in SECOND_SECTOR_BY_SECTOR_SIZE {
        if holds_at(object, second_sector, GUID_PARTITION_TABLE_MARK)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn holds_an_apple_partition_map(object: &dyn ObjectBytes) -> Result<bool, InputError> {
    if !holds_at(object, 0, APPLE_DRIVER_MARK)? {
        return Ok(false);
    }
    for block_size in APPLE_BLOCK_SIZES {
        if holds_at(object, block_size, APPLE_PARTITION_MARK)? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[derive(Clone, Copy)]
enum DiscDescriptor {
    Iso9660 { kind: u8 },
    Udf,
    OfEither,
}

impl DiscDescriptor {
    fn read_from([kind, identifier @ ..]: [u8; 6]) -> Option<Self> {
        match &identifier {
            b"CD001" => Some(Self::Iso9660 { kind }),
            b"BEA01" | b"NSR02" | b"NSR03" => Some(Self::Udf),
            b"BOOT2" | b"CDW02" | b"TEA01" => Some(Self::OfEither),
            _ => None,
        }
    }
}

#[derive(Default)]
struct DiscDescribed {
    holds_an_iso_9660_volume: bool,
    holds_a_udf_volume: bool,
}

fn disc_described_in(object: &dyn ObjectBytes) -> Result<DiscDescribed, InputError> {
    let mut disc = DiscDescribed::default();
    let mut at = DISC_DESCRIPTORS_AT;
    while let Some(descriptor) = bytes_at(object, at)?.and_then(DiscDescriptor::read_from) {
        match descriptor {
            DiscDescriptor::Iso9660 { kind } => {
                disc.holds_an_iso_9660_volume |= kind == PRIMARY_VOLUME;
            }
            DiscDescriptor::Udf => disc.holds_a_udf_volume = true,
            DiscDescriptor::OfEither => {}
        }
        if disc.holds_an_iso_9660_volume && disc.holds_a_udf_volume {
            break;
        }
        at = at.saturating_add(DISC_SECTOR_BYTES);
    }
    Ok(disc)
}

pub fn holds_at(object: &dyn ObjectBytes, at: u64, mark: &[u8]) -> Result<bool, InputError> {
    let length = u64::try_from(mark.len()).unwrap_or(u64::MAX);
    if object.length().saturating_sub(at) < length {
        return Ok(false);
    }
    let mut read = vec![0u8; mark.len()];
    object.read_at(at, &mut read)?;
    Ok(read == mark)
}

fn bytes_at<const BYTES: usize>(
    object: &dyn ObjectBytes,
    at: u64,
) -> Result<Option<[u8; BYTES]>, InputError> {
    let length = u64::try_from(BYTES).unwrap_or(u64::MAX);
    if object.length().saturating_sub(at) < length {
        return Ok(None);
    }
    let mut read = [0u8; BYTES];
    object.read_at(at, &mut read)?;
    Ok(Some(read))
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use std::cell::Cell;

    use debar_matching::WorkMeter;

    use super::*;
    use crate::object::Object;

    struct ReadForward {
        length: u64,
        last_read_ended_at: Cell<u64>,
    }

    impl ObjectBytes for ReadForward {
        fn length(&self) -> u64 {
            self.length
        }

        fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
            assert!(
                offset >= self.last_read_ended_at.get(),
                "read again: {offset}"
            );
            into.fill(0);
            self.last_read_ended_at.set(offset + into.length());
            Ok(())
        }
    }

    #[test]
    fn the_marks_are_looked_for_in_one_reading_forward() {
        for length in [513, 1000, 1152, 4096, 32_774, 65_608, 1 << 20] {
            let object = ReadForward {
                length,
                last_read_ended_at: Cell::new(0),
            };
            let layouts = disk_layouts_of(&object).unwrap();
            assert!(layouts.volume.is_none() && layouts.kinds.is_empty());
        }
    }

    fn kinds_marked(marks: &[(usize, &[u8])]) -> Vec<ObjectKind> {
        let end = marks.iter().map(|(at, mark)| at + mark.len()).max();
        let mut bytes = vec![0u8; end.unwrap()];
        for (at, mark) in marks {
            bytes[*at..at + mark.len()].copy_from_slice(mark);
        }
        disk_layouts_of(&Object::held(bytes, WorkMeter::unlimited()))
            .unwrap()
            .kinds
    }

    #[test]
    fn a_guid_partition_table_is_marked_in_the_second_sector_of_512_or_4096_bytes() {
        for (at, held) in [(512, true), (4096, true), (1024, false)] {
            let found = kinds_marked(&[(at, b"EFI PART")]) == [ObjectKind::GuidPartitionTable];
            assert_eq!(found, held, "{at}");
        }
        assert_eq!(kinds_marked(&[(512, b"EFI PAR.")]), []);
    }

    #[test]
    fn a_btrfs_volume_is_marked_65600_bytes_in() {
        assert_eq!(
            kinds_marked(&[(65_600, b"_BHRfS_M")]),
            [ObjectKind::BtrfsVolume]
        );
        assert_eq!(kinds_marked(&[(65_600, b"_BHRfS_")]), []);
        assert_eq!(kinds_marked(&[(65_599, b"_BHRfS_M")]), []);
    }

    #[test]
    fn an_apple_partition_map_follows_the_driver_mark_at_the_start_by_one_block() {
        for (at, held) in [
            (512, true),
            (1024, true),
            (2048, true),
            (4096, true),
            (1536, false),
        ] {
            let found =
                kinds_marked(&[(0, b"ER"), (at, b"PM\0\0....")]) == [ObjectKind::ApplePartitionMap];
            assert_eq!(found, held, "{at}");
        }
        assert_eq!(kinds_marked(&[(512, b"PM\0\0....")]), []);
    }

    #[test]
    fn a_disc_is_known_by_the_descriptors_that_follow_one_another_from_its_seventeenth_sector() {
        const FIRST: usize = 32_768;
        const SECOND: usize = FIRST + 2048;
        const THIRD: usize = SECOND + 2048;
        for (marks, kinds) in [
            (
                &[(FIRST, b"\x01CD001".as_slice())][..],
                &[ObjectKind::Iso9660][..],
            ),
            (
                &[(FIRST, b"\0CD001"), (SECOND, b"\x01CD001")],
                &[ObjectKind::Iso9660],
            ),
            (&[(FIRST, b"\0BEA01")], &[ObjectKind::Udf]),
            (&[(FIRST, b"\0NSR02")], &[ObjectKind::Udf]),
            (&[(FIRST, b"\0NSR03")], &[ObjectKind::Udf]),
            (
                &[(FIRST, b"\0BOOT2"), (SECOND, b"\0NSR02")],
                &[ObjectKind::Udf],
            ),
            (
                &[(FIRST, b"\0CDW02"), (SECOND, b"\0NSR03")],
                &[ObjectKind::Udf],
            ),
            (
                &[(FIRST, b"\0TEA01"), (SECOND, b"\x01CD001")],
                &[ObjectKind::Iso9660],
            ),
            (
                &[
                    (FIRST, b"\x01CD001"),
                    (SECOND, b"\xffCD001"),
                    (THIRD, b"\0BEA01"),
                ],
                &[ObjectKind::Iso9660, ObjectKind::Udf],
            ),
            (&[(FIRST, b"\0CD001")], &[]),
            (&[(SECOND, b"\x01CD001")], &[]),
            (&[(FIRST, b"\x01CD002")], &[]),
        ] {
            assert_eq!(kinds_marked(marks), kinds, "{marks:?}");
        }
    }
}
