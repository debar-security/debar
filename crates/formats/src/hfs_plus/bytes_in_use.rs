use debar_platform::input::{InputError, ObjectBytes as _};

use crate::accounts::{Accounts, AfterTheWindow, BytesInUse, everything_in};
use crate::charged_list::ChargedList;
use crate::hfs_plus::forks::Forks;
use crate::hfs_plus::own_files::{OWN_FILES, OwnFile};
use crate::hfs_plus::set_aside::headers_read;
use crate::hfs_plus::tree::WasRead;
use crate::hfs_plus::volume::Volume;
use crate::module::ObjectWindow;
use crate::object::Object;

const BITMAP_BYTES_READ_AT_ONCE: usize = 4096;
const BLOCKS_IN_A_BYTE: u64 = 8;
const UNITS_FOR_A_BITMAP_PIECE: u64 = 64;
const UNITS_FOR_A_STRETCH: u64 = 4;

pub fn blocks_allocated(
    object: &Object<'_>,
    accounts: &Accounts,
    each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
) -> Result<BytesInUse, InputError> {
    let Some((volume, _)) = Volume::of(object)? else {
        each(everything_in(object));
        return Ok(BytesInUse::Stated);
    };
    let mut forks = Forks::of(object, &volume, accounts.memory());
    if forks.further_extents_read()? == WasRead::NoRoom {
        return Ok(BytesInUse::NotLearnedForWantOfRoom);
    }
    let mut own = ChargedList::within(accounts.memory());
    let mut has_room = true;
    let headers = headers_read(object, &volume)?;
    for header in headers.into_iter().flatten() {
        has_room &= own.pushed(header);
    }
    let mut bitmap = None;
    for file in OWN_FILES {
        let found = file.surveyed(&volume, &forks, accounts.memory())?;
        has_room &= found.read != WasRead::NoRoom;
        found.each_used(&mut |window| has_room &= own.pushed(window))?;
        if file == OwnFile::Allocation {
            bitmap = Some(found);
        }
    }
    if !has_room {
        return Ok(BytesInUse::NotLearnedForWantOfRoom);
    }
    let wanted = u64::from(volume.blocks).div_ceil(BLOCKS_IN_A_BYTE);
    let Some(bitmap) =
        bitmap.filter(|bitmap| bitmap.read == WasRead::ToTheEnd && bitmap.fork.length() >= wanted)
    else {
        each(everything_in(object));
        return Ok(BytesInUse::Stated);
    };
    let [_, spare] = headers;
    let ends_at = object.length();
    let (spare_starts_at, spare_ends_at) =
        spare.map_or((ends_at, ends_at), |spare| (spare.offset, spare.end()));
    for (from, to) in [
        (volume.length(), spare_starts_at),
        (spare_ends_at.max(volume.length()), ends_at),
    ] {
        let behind_the_volume = ObjectWindow {
            offset: from,
            length: to.saturating_sub(from),
        };
        if behind_the_volume.length > 0 && each(behind_the_volume) == AfterTheWindow::Stop {
            return Ok(BytesInUse::Stated);
        }
    }
    own.sort_by_key(|window| window.offset);
    let mut stretches = Stretches {
        object,
        own: &own,
        each,
    };
    stretches.each_allocated(&volume, &bitmap.fork.into_an_object())?;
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
