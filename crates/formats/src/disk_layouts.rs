use debar_image::ObjectKind;
use debar_platform::input::{InputError, ObjectBytes};

use crate::file_system_volume::{
    BOOT_SECTOR_BYTES, FileSystemVolume, file_system_volume, volume_marked_at_the_start_of,
};
use crate::object::Object;
use crate::partition_tables::{
    holds_the_mark_of_a_partition_table, tables_marked_and_not_left_by_a_switch,
};

const BTRFS_MARK: &[u8] = b"_BHRfS_M";
const BTRFS_MARK_AT: u64 = 65_600;
const BYTES_HOLDING_THE_MARKS_NEAR_THE_START: usize = 1536;
const DISC_DESCRIPTORS_AT: u64 = 32_768;
const DISC_SECTOR_BYTES: u64 = 2048;
const PRIMARY_VOLUME: u8 = 1;

pub struct DiskLayouts {
    pub volume: Option<FileSystemVolume>,
    pub kinds: Vec<ObjectKind>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhereAVolumeIsSought {
    AtTheStartAlone,
    AlsoAtTheEnd,
}

pub fn disk_layouts_of(
    object: &Object<'_>,
    sought: WhereAVolumeIsSought,
) -> Result<DiskLayouts, InputError> {
    let mut layouts = DiskLayouts {
        volume: None,
        kinds: Vec::new(),
    };
    if object.length() <= u64::try_from(BOOT_SECTOR_BYTES).unwrap_or(u64::MAX) {
        return Ok(layouts);
    }
    let present = usize::try_from(object.length())
        .unwrap_or(usize::MAX)
        .min(BYTES_HOLDING_THE_MARKS_NEAR_THE_START);
    let mut start = vec![0u8; present];
    object.read_at(0, &mut start)?;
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
    layouts.volume = match sought {
        WhereAVolumeIsSought::AtTheStartAlone => {
            volume_marked_at_the_start_of(&start, object.length())
        }
        WhereAVolumeIsSought::AlsoAtTheEnd => file_system_volume(&start, object)?,
    };
    Ok(layouts)
}

pub fn a_disk_is_laid_out_in(object: &Object<'_>) -> Result<bool, InputError> {
    Ok(
        !tables_marked_and_not_left_by_a_switch(object, &[])?.is_empty()
            || holds_a_volume_or_a_disc(object)?,
    )
}

pub fn a_disk_is_marked_in(object: &Object<'_>) -> Result<bool, InputError> {
    Ok(holds_the_mark_of_a_partition_table(object)? || holds_a_volume_or_a_disc(object)?)
}

pub fn is_laid_out_as_a_disc(object: &Object<'_>) -> Result<bool, InputError> {
    let disc = disc_described_in(object)?;
    Ok(disc.holds_an_iso_9660_volume || disc.holds_a_udf_volume)
}

pub fn is_laid_out_as_a_volume(object: &Object<'_>) -> Result<bool, InputError> {
    let layouts = disk_layouts_of(object, WhereAVolumeIsSought::AtTheStartAlone)?;
    Ok(layouts.volume.is_some() || layouts.kinds.contains(&ObjectKind::BtrfsVolume))
}

fn holds_a_volume_or_a_disc(object: &Object<'_>) -> Result<bool, InputError> {
    let layouts = disk_layouts_of(object, WhereAVolumeIsSought::AlsoAtTheEnd)?;
    Ok(layouts.volume.is_some() || !layouts.kinds.is_empty())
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

fn disc_described_in(object: &Object<'_>) -> Result<DiscDescribed, InputError> {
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
    object: &Object<'_>,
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
            let object = Object::borrowed(&object, WorkMeter::unlimited());
            let layouts = disk_layouts_of(&object, WhereAVolumeIsSought::AtTheStartAlone).unwrap();
            assert!(layouts.volume.is_none() && layouts.kinds.is_empty());
        }
    }

    fn kinds_marked(marks: &[(usize, &[u8])]) -> Vec<ObjectKind> {
        let end = marks.iter().map(|(at, mark)| at + mark.len()).max();
        let mut bytes = vec![0u8; end.unwrap()];
        for (at, mark) in marks {
            bytes[*at..at + mark.len()].copy_from_slice(mark);
        }
        let object = Object::held(bytes, WorkMeter::unlimited());
        disk_layouts_of(&object, WhereAVolumeIsSought::AtTheStartAlone)
            .unwrap()
            .kinds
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
