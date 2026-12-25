use debar_platform::input::ObjectBytes as _;

use crate::charged_list::ChargedList;
use crate::hfs_plus::checked::{Checked, Stopped, agreed};
use crate::hfs_plus::volume::{Extent, Volume};
use crate::object::Object;

const BYTES_COMPARED_AT_ONCE: usize = 4096;
const BLOCKS_IN_A_BYTE: u32 = 8;
const UNITS_FOR_BYTES_COMPARED_AT_ONCE: u64 = 64;
const UNITS_FOR_A_PIECE: u64 = 4;

pub fn free_blocks_in_the_map(
    map: &Object<'_>,
    volume: &Volume,
    pieces: ChargedList<Extent>,
) -> Checked<u32> {
    agreed(map.length() >= u64::from(volume.blocks.div_ceil(BLOCKS_IN_A_BYTE)))?;
    let bytes = u32::try_from(map.length()).map_err(|_| Stopped::Contradicted)?;
    let mut read = vec![0u8; BYTES_COMPARED_AT_ONCE];
    let mut expected = Expected {
        bytes: vec![0u8; BYTES_COMPARED_AT_ONCE],
        first_byte: 0,
        used: 0,
    };
    let mut ends_at = 0u32;
    for piece in pieces.into_items() {
        map.work().charge_within_the_budget(UNITS_FOR_A_PIECE)?;
        agreed(piece.first_block >= ends_at)?;
        ends_at = piece.first_block.saturating_add(piece.blocks);
        let mut from = piece.first_block;
        while from < ends_at {
            while from >= expected.ends_at() {
                expected.agrees_with(map, bytes, &mut read)?;
            }
            let to = ends_at.min(expected.ends_at());
            expected.holds(from, to);
            from = to;
        }
    }
    while expected.first_byte < bytes {
        expected.agrees_with(map, bytes, &mut read)?;
    }
    Ok(volume.blocks.saturating_sub(expected.used))
}

struct Expected {
    bytes: Vec<u8>,
    first_byte: u32,
    used: u32,
}

impl Expected {
    fn bytes_end_at(&self) -> u32 {
        let bytes = u32::try_from(self.bytes.len()).unwrap_or(u32::MAX);
        self.first_byte.saturating_add(bytes)
    }

    fn ends_at(&self) -> u32 {
        self.bytes_end_at().saturating_mul(BLOCKS_IN_A_BYTE)
    }

    fn holds(&mut self, from: u32, to: u32) {
        self.used = self.used.saturating_add(to.saturating_sub(from));
        let first_block = self.first_byte.saturating_mul(BLOCKS_IN_A_BYTE);
        let from = from.saturating_sub(first_block);
        let to = to.saturating_sub(first_block);
        let first_whole = from.div_ceil(BLOCKS_IN_A_BYTE);
        let whole_end = to / BLOCKS_IN_A_BYTE;
        let at = |byte: u32| usize::try_from(byte).unwrap_or(usize::MAX);
        if first_whole <= whole_end {
            if let Some(whole) = self.bytes.get_mut(at(first_whole)..at(whole_end)) {
                whole.fill(u8::MAX);
            }
            self.bits(from, first_whole.saturating_mul(BLOCKS_IN_A_BYTE));
            self.bits(whole_end.saturating_mul(BLOCKS_IN_A_BYTE), to);
        } else {
            self.bits(from, to);
        }
    }

    fn bits(&mut self, from: u32, to: u32) {
        for block in from..to {
            let at = usize::try_from(block / BLOCKS_IN_A_BYTE).unwrap_or(usize::MAX);
            if let Some(byte) = self.bytes.get_mut(at) {
                *byte |= 0x80u8 >> (block % BLOCKS_IN_A_BYTE);
            }
        }
    }

    fn agrees_with(&mut self, map: &Object<'_>, bytes: u32, read: &mut [u8]) -> Checked<()> {
        map.work()
            .charge_within_the_budget(UNITS_FOR_BYTES_COMPARED_AT_ONCE)?;
        let left = usize::try_from(bytes.saturating_sub(self.first_byte)).unwrap_or(usize::MAX);
        let length = left.min(read.len());
        let read = read.get_mut(..length).unwrap_or_default();
        map.read_at(u64::from(self.first_byte), read)?;
        agreed(self.bytes.get(..length) == Some(&*read))?;
        self.first_byte = self.bytes_end_at();
        self.bytes.fill(0);
        Ok(())
    }
}
