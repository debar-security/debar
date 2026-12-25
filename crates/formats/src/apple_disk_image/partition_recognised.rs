use debar_matching::{ByteWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::disk_layouts::disk_layouts_of;
use crate::little_endian::Fields;

const SECTOR: usize = 512;
const BYTES_BEFORE_A_VOLUME_HEADER_AND_ITS_COPY: u64 = 1536;
const BYTES_A_MAP_LIES_WITHIN: usize = 64 * 1024;
const BYTES_READ_AT_ONCE: usize = 64 * 1024;
const APPLE_DRIVER_MARK: &[u8] = b"ER";
const APPLE_PARTITION_MARK: &[u8] = b"PM\0\0";
const GUID_HEADER_MARK: &[u8] = b"EFI PART";
const GUID_ENTRY_BYTES: usize = 128;
const GUID_BYTES: usize = 16;
const FIRST_SECTOR_AT: usize = 32;
const LAST_SECTOR_AT: usize = 40;
const KINDS_OF_PARTITION: [[u8; GUID_BYTES]; 9] = [
    *b"\x00SFH\x00\x00\xaa\x11\xaa\x11\x00\x30\x65\x43\xec\xac",
    *b"\xef\x57\x34\x7c\x00\x00\xaa\x11\xaa\x11\x00\x30\x65\x43\xec\xac",
    *b"\x74\x6f\x6f\x42\x00\x00\xaa\x11\xaa\x11\x00\x30\x65\x43\xec\xac",
    *b"\x72\x6f\x74\x53\x67\x61\xaa\x11\xaa\x11\x00\x30\x65\x43\xec\xac",
    *b"\x28\x73\x2a\xc1\x1f\xf8\xd2\x11\xba\x4b\x00\xa0\xc9\x3e\xc9\x3b",
    *b"\xa2\xa0\xd0\xeb\xe5\xb9\x33\x44\x87\xc0\x68\xb6\xb7\x26\x99\xc7",
    *b"\x16\xe3\xc9\xe3\x5c\x0b\xb8\x4d\x81\x7d\xf9\x2d\xf0\x02\x15\xae",
    *b"\xaf\x3d\xc6\x0f\x83\x84\x72\x47\x8e\x79\x3d\x69\xd8\x47\x7d\xe4",
    *b"Hah!IdontNeedEFI",
];

pub fn may_hold_a_volume_none_recognises(
    partition: &dyn ObjectBytes,
    work: &WorkMeter,
) -> Result<bool, InputError> {
    if partition.length() <= BYTES_BEFORE_A_VOLUME_HEADER_AND_ITS_COPY {
        return Ok(false);
    }
    let layouts = disk_layouts_of(partition)?;
    if layouts.volume.is_some() || !layouts.kinds.is_empty() {
        return Ok(false);
    }
    Ok(!holds_a_piece_of_a_map(partition, work)? && !repeats_one_byte(partition, work)?)
}

fn repeats_one_byte(partition: &dyn ObjectBytes, work: &WorkMeter) -> Result<bool, InputError> {
    let mut repeated = None;
    let mut window = vec![0u8; BYTES_READ_AT_ONCE];
    let mut at = 0u64;
    while at < partition.length() {
        let read = next_read(partition, at, &mut window, work)?;
        let Some((first, others)) = read.split_first() else {
            break;
        };
        let is_repeated = read.get(..others.len()) == Some(others);
        if !is_repeated || repeated.is_some_and(|repeated| repeated != *first) {
            return Ok(false);
        }
        repeated = Some(*first);
        at = at.saturating_add(read.length());
    }
    Ok(true)
}

fn holds_a_piece_of_a_map(
    partition: &dyn ObjectBytes,
    work: &WorkMeter,
) -> Result<bool, InputError> {
    if partition.length() > u64::try_from(BYTES_A_MAP_LIES_WITHIN).unwrap_or(u64::MAX) {
        return Ok(false);
    }
    let mut whole = vec![0u8; BYTES_A_MAP_LIES_WITHIN];
    let whole = next_read(partition, 0, &mut whole, work)?;
    Ok(PIECES_OF_A_MAP.iter().any(|piece| {
        whole
            .chunks(SECTOR)
            .enumerate()
            .all(|(number, sector)| piece.may_hold(sector, number == 0))
    }))
}

fn next_read<'w>(
    partition: &dyn ObjectBytes,
    at: u64,
    window: &'w mut [u8],
    work: &WorkMeter,
) -> Result<&'w [u8], InputError> {
    let present = usize::try_from(partition.length().saturating_sub(at))
        .unwrap_or(usize::MAX)
        .min(window.len());
    let read = window.get_mut(..present).unwrap_or_default();
    work.charge_bytes_within_the_budget(ByteWork::Searched, read.length())?;
    partition.read_at(at, read)?;
    Ok(read)
}

const PIECES_OF_A_MAP: [PieceOfAMap; 3] = [
    PieceOfAMap::AppleMap,
    PieceOfAMap::GuidHeader,
    PieceOfAMap::GuidEntries,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PieceOfAMap {
    AppleMap,
    GuidHeader,
    GuidEntries,
}

impl PieceOfAMap {
    fn may_hold(self, sector: &[u8], is_the_first: bool) -> bool {
        match self {
            Self::AppleMap if is_the_first => {
                sector.starts_with(APPLE_PARTITION_MARK) || sector.starts_with(APPLE_DRIVER_MARK)
            }
            Self::AppleMap => sector.starts_with(APPLE_PARTITION_MARK) || holds_zeros(sector),
            Self::GuidHeader if is_the_first => sector.starts_with(GUID_HEADER_MARK),
            Self::GuidHeader => holds_zeros(sector),
            Self::GuidEntries => sector
                .chunks(GUID_ENTRY_BYTES)
                .all(|entry| holds_zeros(entry) || lists_a_partition(entry)),
        }
    }
}

fn holds_zeros(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| *byte == 0)
}

fn lists_a_partition(entry: &[u8]) -> bool {
    let fields = Fields::of(entry);
    entry.len() == GUID_ENTRY_BYTES
        && KINDS_OF_PARTITION
            .iter()
            .any(|kind| entry.starts_with(kind))
        && fields.u64_at(FIRST_SECTOR_AT) <= fields.u64_at(LAST_SECTOR_AT)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use super::*;

    const PARTITION_BYTES: usize = 32 * SECTOR;

    fn none_recognises(bytes: &[u8]) -> bool {
        may_hold_a_volume_none_recognises(&bytes, &WorkMeter::unlimited()).unwrap()
    }

    fn holding(parts: &[(usize, &[u8])]) -> Vec<u8> {
        let mut bytes = vec![0u8; PARTITION_BYTES];
        for (at, part) in parts {
            bytes[*at..*at + part.len()].copy_from_slice(part);
        }
        bytes
    }

    fn entry(kind: &[u8], first: u64, last: u64) -> Vec<u8> {
        let mut entry = vec![0u8; GUID_ENTRY_BYTES];
        entry[..GUID_BYTES].copy_from_slice(kind);
        entry[FIRST_SECTOR_AT..FIRST_SECTOR_AT + 8].copy_from_slice(&first.to_le_bytes());
        entry[LAST_SECTOR_AT..LAST_SECTOR_AT + 8].copy_from_slice(&last.to_le_bytes());
        entry
    }

    #[test]
    fn free_space_and_the_pieces_of_a_partition_map_hold_no_volume() {
        for kind in &KINDS_OF_PARTITION {
            assert!(!none_recognises(&holding(&[
                (0, &entry(kind, 40, 80)),
                (GUID_ENTRY_BYTES, &entry(kind, 81, 81)),
            ])));
        }
        assert!(!none_recognises(&[0; PARTITION_BYTES]));
        assert!(!none_recognises(&[0xf6; PARTITION_BYTES]));
        assert!(!none_recognises(&holding(&[
            (0, b"PM\0\0map"),
            (SECTOR, b"PM\0\0disk"),
        ])));
        assert!(!none_recognises(&holding(&[(0, b"ER\x02\0")])));
        assert!(!none_recognises(&holding(&[(0, b"EFI PART\0\0\x01\0")])));
    }

    #[test]
    fn a_partition_with_anything_else_in_it_may_hold_a_volume() {
        let kind = &KINDS_OF_PARTITION[0];
        for parts in [
            &[(PARTITION_BYTES - 1, b"\x01".as_slice())][..],
            &[(0, b"PM\0\0map"), (2 * SECTOR, b"words")],
            &[(0, b"ER\x02\0"), (3 * SECTOR, b"words")],
            &[(0, b"EFI PART"), (SECTOR, b"words")],
            &[(0, &entry(kind, 40, 80)), (2 * SECTOR, b"H+\0\x04")],
            &[(0, &entry(kind, 80, 40))],
            &[(0, &entry(b"a kind none know", 40, 80))],
        ] {
            assert!(none_recognises(&holding(parts)), "{parts:?}");
        }
    }

    #[test]
    fn a_map_ends_within_64_kibibytes_and_free_space_goes_on() {
        let mut map = holding(&[(0, b"PM\0\0map")]);
        map.resize(64 * 1024, 0);
        assert!(!none_recognises(&map));
        map.push(0);
        assert!(none_recognises(&map));
        assert!(!none_recognises(&vec![0; 64 * 1024 + 1]));
    }

    #[test]
    fn a_partition_of_one_byte_repeated_is_charged_as_it_is_read() {
        let free = vec![0u8; 1 << 20];
        let work = WorkMeter::unlimited();
        assert!(!may_hold_a_volume_none_recognises(&free.as_slice(), &work).unwrap());
        assert!(work.spent() >= 1 << 12, "{} units", work.spent());
    }

    #[test]
    fn another_byte_anywhere_ends_free_space() {
        for at in [0, 1, 65_535, 65_536, 65_537, 131_071] {
            let mut free = vec![0u8; 128 * 1024];
            free[at] = 1;
            assert!(none_recognises(&free), "{at}");
        }
        let two_halves = [vec![1u8; 64 * 1024], vec![2u8; 64 * 1024]].concat();
        assert!(none_recognises(&two_halves));
    }

    #[test]
    fn a_partition_too_short_for_a_volume_or_marked_as_one_is_not_unrecognised() {
        let mut words = b"words ".repeat(256);
        assert!(!none_recognises(&words));
        words.push(b'!');
        assert!(none_recognises(&words));
        let block_size = 4096u32.to_be_bytes();
        assert!(!none_recognises(&holding(&[
            (3, b"words"),
            (1024, b"H+\0\x04"),
            (1064, &block_size),
        ])));
    }
}
