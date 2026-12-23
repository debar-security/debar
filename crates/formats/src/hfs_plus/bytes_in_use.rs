use debar_platform::input::{InputError, ObjectBytes as _};

use crate::accounts::{Accounts, AfterTheWindow, BytesInUse, everything_in};
use crate::charged_list::ChargedList;
use crate::hfs_plus::forks::{Forks, KindOfFork};
use crate::hfs_plus::set_aside::both_headers;
use crate::hfs_plus::tree::LeavesRead;
use crate::hfs_plus::volume::Volume;
use crate::module::ObjectWindow;
use crate::object::Object;

const BITMAP_BYTES_READ_AT_ONCE: usize = 4096;
const BLOCKS_IN_A_BYTE: u64 = 8;
const UNITS_FOR_A_BITMAP_PIECE: u64 = 64;
const UNITS_FOR_A_STRETCH: u64 = 4;
const THE_ALLOCATION_FILE: u32 = 6;
const NUMBERS_OF_THE_OWN_FILES: [u32; 5] = [3, 4, THE_ALLOCATION_FILE, 7, 8];

pub fn blocks_allocated(
    object: &Object<'_>,
    accounts: &Accounts,
    each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
) -> Result<BytesInUse, InputError> {
    let Some(volume) = Volume::of(object)? else {
        each(everything_in(object));
        return Ok(BytesInUse::Stated);
    };
    let mut forks = Forks::of(object, &volume, accounts.memory());
    if forks.further_extents_read()? == LeavesRead::NoRoom {
        return Ok(BytesInUse::NotLearnedForWantOfRoom);
    }
    let mut own = ChargedList::within(accounts.memory());
    let mut has_room = true;
    for header in both_headers(&volume) {
        has_room &= own.pushed(header);
    }
    let files = [
        volume.extents,
        volume.catalog,
        volume.allocation,
        volume.startup,
        volume.attributes,
    ];
    let mut bitmap = None;
    for (file, number) in files.iter().zip(NUMBERS_OF_THE_OWN_FILES) {
        let found = forks.fork(file, number, KindOfFork::Data)?;
        found
            .bytes
            .each_window(|window| has_room &= own.pushed(window));
        if number == THE_ALLOCATION_FILE {
            bitmap = Some(found);
        }
    }
    if !has_room {
        return Ok(BytesInUse::NotLearnedForWantOfRoom);
    }
    let wanted = u64::from(volume.blocks).div_ceil(BLOCKS_IN_A_BYTE);
    let Some(bitmap) = bitmap.filter(|bitmap| bitmap.is_whole && bitmap.bytes.length() >= wanted)
    else {
        each(everything_in(object));
        return Ok(BytesInUse::Stated);
    };
    let behind_the_volume = ObjectWindow {
        offset: volume.length(),
        length: object.length().saturating_sub(volume.length()),
    };
    if behind_the_volume.length > 0 && each(behind_the_volume) == AfterTheWindow::Stop {
        return Ok(BytesInUse::Stated);
    }
    own.sort_by_key(|window| window.offset);
    let mut stretches = Stretches {
        object,
        own: &own,
        each,
    };
    stretches.each_allocated(&volume, &bitmap.bytes.into_an_object())?;
    Ok(BytesInUse::Stated)
}

struct Stretches<'s, 'o> {
    object: &'s Object<'o>,
    own: &'s ChargedList<ObjectWindow>,
    each: &'s mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
}

impl Stretches<'_, '_> {
    fn each_allocated(&mut self, volume: &Volume, bitmap: &Object<'_>) -> Result<(), InputError> {
        let blocks = u64::from(volume.blocks);
        let mut piece = vec![0u8; BITMAP_BYTES_READ_AT_ONCE];
        let mut first_of_a_stretch = None;
        let mut block = 0u64;
        while block < blocks {
            let at = block / BLOCKS_IN_A_BYTE;
            let read = usize::try_from(bitmap.length().saturating_sub(at))
                .unwrap_or(usize::MAX)
                .min(BITMAP_BYTES_READ_AT_ONCE);
            let bytes = piece.get_mut(..read).unwrap_or_default();
            self.object
                .work()
                .charge_within_the_budget(UNITS_FOR_A_BITMAP_PIECE)?;
            bitmap.read_at(at, bytes)?;
            for byte in bytes.iter().copied() {
                let goes_on_as_before = match first_of_a_stretch {
                    Some(_) => byte == u8::MAX,
                    None => byte == 0,
                };
                if goes_on_as_before {
                    block = block.saturating_add(BLOCKS_IN_A_BYTE);
                    continue;
                }
                for bit in 0..8u32 {
                    let is_allocated = byte & (0x80u8 >> bit) != 0 && block < blocks;
                    match (first_of_a_stretch, is_allocated) {
                        (None, true) => first_of_a_stretch = Some(block),
                        (Some(first), false) => {
                            first_of_a_stretch = None;
                            if self.stretch(volume, first, block)? == AfterTheWindow::Stop {
                                return Ok(());
                            }
                        }
                        _ => {}
                    }
                    block = block.saturating_add(1);
                }
            }
        }
        if let Some(first) = first_of_a_stretch {
            self.stretch(volume, first, blocks)?;
        }
        Ok(())
    }

    fn stretch(
        &mut self,
        volume: &Volume,
        first_block: u64,
        end_block: u64,
    ) -> Result<AfterTheWindow, InputError> {
        let block_size = u64::from(volume.block_size);
        let mut at = first_block.saturating_mul(block_size);
        let end = end_block
            .saturating_mul(block_size)
            .min(self.object.length());
        let own = self.own.as_slice();
        let mut next = own.partition_point(|window| window.end() <= at);
        while at < end {
            self.object
                .work()
                .charge_within_the_budget(UNITS_FOR_A_STRETCH)?;
            let of_the_volume = own.get(next);
            let used = ObjectWindow {
                offset: at,
                length: of_the_volume
                    .map_or(end, |window| window.offset.min(end))
                    .saturating_sub(at),
            };
            if used.length > 0 && (self.each)(used) == AfterTheWindow::Stop {
                return Ok(AfterTheWindow::Stop);
            }
            let Some(of_the_volume) = of_the_volume else {
                break;
            };
            at = at.max(of_the_volume.end());
            next = next.saturating_add(1);
        }
        Ok(AfterTheWindow::GoOn)
    }
}
