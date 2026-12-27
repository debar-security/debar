use std::cell::Cell;
use std::collections::BTreeMap;

use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::WhereItLies;
use crate::beyond_the_reference::refused;
use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::limits::Limit;
use crate::module::ModuleError;
use crate::nullsoft_installer::first_header::starts_with_a_first_header;
use crate::object::{Object, Regenerable};

const LENGTH_AND_PLACE: usize = 8;
const LENGTH_AND_PLACE_BYTES: u64 = 8;
const BYTES_HELD_FOR_A_PATCH: u64 = 64;
const UNITS_FOR_A_PATCH: u64 = 5;
const UNITS_TO_LAY_A_PATCH: u64 = 8;
const UNITS_FOR_A_PATCH_READ: u64 = 4;

pub struct WholeUninstaller<'o> {
    program: Object<'o>,
    patches: Patches<'o>,
    behind_the_program: Object<'o>,
    lies: Cell<Option<Box<WhereItLies>>>,
}

pub struct WrittenBy<'o> {
    pub program: Object<'o>,
    pub patches: Object<'o>,
    pub behind_the_program: Object<'o>,
}

pub fn is_a_list_of_patches(
    bytes: &Object<'_>,
    program_length: u64,
    memory: &BoundedMemory,
) -> Result<bool, ModuleError> {
    let patches = Patches::laid_over(program_length, bytes.clone(), memory)?;
    Ok(patches.change_the_program_and_end)
}

impl<'o> WholeUninstaller<'o> {
    pub fn written_by(
        written: WrittenBy<'o>,
        lies: WhereItLies,
        memory: &BoundedMemory,
    ) -> Result<Option<Self>, ModuleError> {
        let WrittenBy {
            program,
            patches,
            behind_the_program,
        } = written;
        let patches = Patches::laid_over(program.length(), patches, memory)?;
        let is_one =
            patches.change_the_program_and_end || starts_with_a_first_header(&behind_the_program)?;
        Ok(is_one.then(|| Self {
            program,
            patches,
            behind_the_program,
            lies: Cell::new(Some(Box::new(lies))),
        }))
    }
}

impl ObjectBytes for WholeUninstaller<'_> {
    fn length(&self) -> u64 {
        self.program
            .length()
            .saturating_add(self.behind_the_program.length())
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let of_the_program = self.program.length().saturating_sub(offset);
        let of_the_program = usize::try_from(of_the_program)
            .unwrap_or(usize::MAX)
            .min(into.len());
        let (in_the_program, behind_it) = into.split_at_mut(of_the_program);
        if !in_the_program.is_empty() {
            self.program.read_at(offset, in_the_program)?;
            self.patches.lie_over(offset, in_the_program)?;
        }
        if behind_it.is_empty() {
            return Ok(());
        }
        let at = offset.saturating_sub(self.program.length());
        self.behind_the_program.read_at(at, behind_it)
    }

    fn start_over(&self) {
        self.program.start_over();
        self.behind_the_program.start_over();
    }
}

impl Regenerable for WholeUninstaller<'_> {
    fn release_reading_state(&self) {}

    fn most_reading_state_bytes(&self) -> u64 {
        0
    }

    fn waits_holding_only_its_place(&self) -> bool {
        [&self.program, &self.patches.bytes, &self.behind_the_program]
            .into_iter()
            .all(Object::is_read_from_the_scanned_input)
    }

    fn where_it_lies(&self) -> Option<Box<WhereItLies>> {
        self.lies.take()
    }
}

struct Patches<'o> {
    bytes: Object<'o>,
    apart_by_place: BTreeMap<u64, Patch>,
    room: GrowingRoom,
    change_the_program_and_end: bool,
}

#[derive(Debug, Clone, Copy)]
struct Patch {
    end: u64,
    read_from: u64,
}

impl<'o> Patches<'o> {
    fn laid_over(
        program_length: u64,
        bytes: Object<'o>,
        memory: &BoundedMemory,
    ) -> Result<Self, ModuleError> {
        let mut patches = Self {
            apart_by_place: BTreeMap::new(),
            room: memory.growing_room(),
            change_the_program_and_end: false,
            bytes,
        };
        let work = patches.bytes.work();
        let mut at = 0u64;
        let mut all_change_the_program = true;
        loop {
            work.charge_within_the_budget(UNITS_FOR_A_PATCH)?;
            let Some((length, place)) = patches.length_and_place_at(at)? else {
                break;
            };
            let read_from = at.saturating_add(LENGTH_AND_PLACE_BYTES);
            let present = patches.bytes.length().saturating_sub(read_from);
            let end = place.saturating_add(length.min(present));
            all_change_the_program &= length <= present && end <= program_length;
            let end = end.min(program_length);
            if place < end {
                work.charge_within_the_budget(UNITS_TO_LAY_A_PATCH)?;
                patches.lay(place, Patch { end, read_from })?;
            }
            at = read_from.saturating_add(length);
        }
        patches.change_the_program_and_end =
            all_change_the_program && !patches.apart_by_place.is_empty();
        Ok(patches)
    }

    fn length_and_place_at(&self, at: u64) -> Result<Option<(u64, u64)>, InputError> {
        let mut read = [0; LENGTH_AND_PLACE];
        let left = self.bytes.length().saturating_sub(at);
        if left < LENGTH_AND_PLACE_BYTES {
            return Ok(None);
        }
        self.bytes.read_at(at, &mut read)?;
        let [ends_where_zero, l1, l2, l3, p0, p1, p2, p3] = read;
        if ends_where_zero == 0 {
            return Ok(None);
        }
        let length = u32::from_le_bytes([ends_where_zero, l1, l2, l3]);
        let place = u32::from_le_bytes([p0, p1, p2, p3]);
        Ok(Some((u64::from(length), u64::from(place))))
    }

    fn lay(&mut self, place: u64, patch: Patch) -> Result<(), ModuleError> {
        let before = self.apart_by_place.range(..place).next_back();
        let before = before.map(|(start, before)| (*start, *before));
        if let Some((start, covered)) = before.filter(|(_, before)| before.end > place) {
            let ahead = Patch {
                end: place,
                ..covered
            };
            self.apart_by_place.insert(start, ahead);
            self.leave_what_lies_behind(patch.end, start, covered);
        }
        while let Some((&start, &covered)) = self.apart_by_place.range(place..patch.end).next() {
            self.apart_by_place.remove(&start);
            self.leave_what_lies_behind(patch.end, start, covered);
        }
        self.apart_by_place.insert(place, patch);
        let held = u64::try_from(self.apart_by_place.len())
            .unwrap_or(u64::MAX)
            .saturating_mul(BYTES_HELD_FOR_A_PATCH);
        if held > self.room.charged() && !self.room.grown_by(self.room.charged().max(held)) {
            return Err(refused(Limit::ExtraSize));
        }
        Ok(())
    }

    fn leave_what_lies_behind(&mut self, end: u64, start: u64, covered: Patch) {
        if covered.end > end {
            let skipped = end.saturating_sub(start);
            let behind = Patch {
                end: covered.end,
                read_from: covered.read_from.saturating_add(skipped),
            };
            self.apart_by_place.insert(end, behind);
        }
    }

    fn lie_over(&self, offset: u64, read: &mut [u8]) -> Result<(), InputError> {
        let end = offset.saturating_add(read.as_ref().length());
        let work = self.bytes.work();
        let from = self
            .apart_by_place
            .range(..=offset)
            .next_back()
            .map_or(offset, |(start, _)| *start);
        for (&start, patch) in self.apart_by_place.range(from..end) {
            work.charge_within_the_budget(UNITS_FOR_A_PATCH_READ)?;
            let lies_from = start.max(offset);
            let within =
                |at: u64| usize::try_from(at.min(end).saturating_sub(offset)).unwrap_or(usize::MAX);
            let over = read
                .get_mut(within(lies_from)..within(patch.end))
                .unwrap_or_default();
            if !over.is_empty() {
                let read_from = patch
                    .read_from
                    .saturating_add(lies_from.saturating_sub(start));
                self.bytes.read_at(read_from, over)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing
    )]

    use debar_matching::WorkMeter;

    use super::*;

    const PROGRAM: usize = 97;
    const BEHIND: &[u8] = b"what lies behind the program";

    fn object(bytes: Vec<u8>) -> Object<'static> {
        Object::held(bytes, WorkMeter::unlimited())
    }

    fn list(patches: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let mut list = Vec::new();
        for (place, bytes) in patches {
            list.extend(u32::try_from(bytes.len()).unwrap().to_le_bytes());
            list.extend(place.to_le_bytes());
            list.extend(bytes);
        }
        list.extend([0; 4]);
        list
    }

    fn uninstaller(
        patches: Vec<u8>,
        memory: &BoundedMemory,
    ) -> Result<Option<WholeUninstaller<'static>>, ModuleError> {
        WholeUninstaller::written_by(
            WrittenBy {
                program: object(vec![b'.'; PROGRAM]),
                patches: object(patches),
                behind_the_program: object(BEHIND.to_vec()),
            },
            WhereItLies::noted_in(None),
            memory,
        )
    }

    fn patched_in_order(patches: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let mut program = vec![b'.'; PROGRAM];
        for (place, bytes) in patches {
            for (slot, byte) in program
                .iter_mut()
                .skip(usize::try_from(*place).unwrap())
                .zip(bytes)
            {
                *slot = *byte;
            }
        }
        [&program, BEHIND].concat()
    }

    #[test]
    fn patches_lie_one_over_the_other_in_the_order_of_their_list() {
        let mut state = 0x2545_f491_u32;
        let mut below = |most: u32| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state % most
        };
        for _ in 0..500 {
            let patches: Vec<(u32, Vec<u8>)> = (0..12u8)
                .map(|at| {
                    (
                        below(110),
                        vec![at; usize::try_from(below(40) + 1).unwrap()],
                    )
                })
                .collect();
            let whole = uninstaller(list(&patches), &BoundedMemory::bounded_by(None));
            let Some(whole) = whole.unwrap() else {
                assert!(patches.iter().any(|(place, _)| *place > 57));
                continue;
            };
            let expected = patched_in_order(&patches);
            assert_eq!(whole.length(), expected.as_slice().length());
            for _ in 0..20 {
                let from = usize::try_from(below(125)).unwrap();
                let to = from + usize::try_from(below(125)).unwrap();
                let to = to.min(expected.len());
                let mut read = vec![0; to.saturating_sub(from)];
                whole
                    .read_at(u64::try_from(from).unwrap(), &mut read)
                    .unwrap();
                assert_eq!(read, expected[from..to.max(from)]);
            }
            assert!(whole.read_at(125, &mut [0]).is_err());
        }
    }

    #[test]
    fn what_changes_nothing_of_the_program_and_starts_with_no_header_is_no_uninstaller() {
        let unbounded = BoundedMemory::bounded_by(None);
        for patches in [
            vec![],
            vec![0; 4],
            list(&[(200, b"past the program".to_vec())]),
            vec![9, 0, 0, 0, 1, 0, 0, 0, b'x'],
        ] {
            assert!(uninstaller(patches, &unbounded).unwrap().is_none());
        }
        let one = list(&[(3, b"in it".to_vec())]);
        assert!(uninstaller(one, &unbounded).unwrap().is_some());
    }

    #[test]
    fn more_patches_than_the_memory_for_them_holds_are_refused() {
        let apart: Vec<(u32, Vec<u8>)> = (0..40).map(|at| (at * 2, vec![b'x'])).collect();
        let held_at_least = 40 * u64::try_from(size_of::<(u64, Patch)>()).unwrap();
        let memory = BoundedMemory::bounded_by(Some(held_at_least));
        assert!(uninstaller(list(&apart), &memory).is_err());
        let same = vec![(5, vec![b'x']); 4_000];
        assert!(uninstaller(list(&same), &memory).unwrap().is_some());
    }
}
