use debar_image::FoundBy;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes as _};

use crate::beyond_the_reference::contained_beyond_the_reference;
use crate::charged_list::ChargedList;
use crate::context::ModuleContext;
use crate::held_bytes::BoundedMemory;
use crate::limits::Limit;
use crate::module::{ModuleError, ObjectWindow};
use crate::nullsoft_installer::parts::HandedOn;
use crate::object::Object;

const FLAGS_BYTES: u64 = 4;
const BLOCKS_LISTED: u64 = 8;
const ENTRIES_ARE_LISTED_AS: u64 = 2;
const COUNT_BYTES: u64 = 4;
const ENTRY_BYTES: u64 = 28;
const ENTRY_WORDS_READ: usize = 4;
const BYTES_READ_BEHIND_A_WORD: usize = 12;
const WORD_BYTES: u64 = 4;
const WORDS_READ_AT_ONCE: usize = 1792;
const EXTRACTS_A_FILE: u32 = 20;
const WRITES_AN_UNINSTALLER: u32 = 62;
const MAY_WRITE_AN_UNINSTALLER: std::ops::RangeInclusive<u32> = 56..=80;
const FURTHEST_PLACE: u32 = 0x7fff_ffff;
const UNITS_FOR_A_PLACE: u64 = 1;
const WORDS_READ_FOR_A_UNIT: u64 = 7;
const STEPS_OF_PUTTING_IN_ORDER_FOR_A_UNIT: u64 = 4;
const PACKED_BYTES_READ_AT_ONCE: u64 = 16 * 1024;
const MOST_TIMES_OVERLAPPING_BYTES_ARE_READ: u64 = 4;
const BYTES_A_DECODER_HOLDS_READY: u64 = 8;

const fn may_take_a_file(command: u32) -> bool {
    command == EXTRACTS_A_FILE
        || (command >= *MAY_WRITE_AN_UNINSTALLER.start()
            && command <= *MAY_WRITE_AN_UNINSTALLER.end())
}

pub fn read_on_from(block: ObjectWindow, packed_bytes_used: u64) -> [u64; 3] {
    let after = |used: u64| {
        let pieces = used.div_ceil(PACKED_BYTES_READ_AT_ONCE);
        let read = pieces.saturating_mul(PACKED_BYTES_READ_AT_ONCE);
        block.offset.saturating_add(read.min(block.length))
    };
    [
        block.end(),
        after(packed_bytes_used),
        after(packed_bytes_used.saturating_sub(BYTES_A_DECODER_HOLDS_READY)),
    ]
}

pub fn taken_up_to(block: ObjectWindow, most: u32) -> [u64; 3] {
    let taken = block
        .offset
        .saturating_add(block.length.min(u64::from(most)));
    [block.end(), taken, taken]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pointers {
    Of32Bits,
    Of64Bits,
}

impl Pointers {
    const fn bytes(self) -> u64 {
        match self {
            Self::Of32Bits => 4,
            Self::Of64Bits => 8,
        }
    }

    fn entries_in(self, header: &Object<'_>) -> Result<Option<Entries>, InputError> {
        let listed_in = self.bytes().saturating_add(COUNT_BYTES);
        let listed_at = FLAGS_BYTES.saturating_add(ENTRIES_ARE_LISTED_AS.saturating_mul(listed_in));
        let list_ends_at = FLAGS_BYTES.saturating_add(BLOCKS_LISTED.saturating_mul(listed_in));
        if header.length() < list_ends_at {
            return Ok(None);
        }
        let mut pointer = [0; 8];
        let bytes = match self {
            Self::Of32Bits => pointer.first_chunk_mut::<4>().map(<[u8; 4]>::as_mut_slice),
            Self::Of64Bits => Some(pointer.as_mut_slice()),
        };
        header.read_at(listed_at, bytes.unwrap_or_default())?;
        let at = u64::from_le_bytes(pointer);
        let mut count = [0; 4];
        header.read_at(listed_at.saturating_add(self.bytes()), &mut count)?;
        let stated = u64::from(u32::from_le_bytes(count)).saturating_mul(ENTRY_BYTES);
        Ok(Some(Entries {
            at,
            end_as_stated: at.saturating_add(stated),
            lie_behind_the_lists: (list_ends_at..header.length()).contains(&at),
        }))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entries {
    at: u64,
    end_as_stated: u64,
    lie_behind_the_lists: bool,
}

impl Entries {
    const fn first_word_in_step(self) -> u64 {
        self.at % WORD_BYTES
    }

    const fn states_one_at(self, at: u64) -> bool {
        match at.checked_sub(self.at) {
            Some(behind) => at < self.end_as_stated && behind.is_multiple_of(ENTRY_BYTES),
            None => false,
        }
    }
}

pub fn holds_a_script_that_extracts(
    header: &Object<'_>,
    files_start_at: [u64; 3],
    context: &ModuleContext,
    mut holds_a_file_at: impl FnMut(u64) -> Result<bool, InputError>,
) -> Result<bool, InputError> {
    let mut named = NamedByTheScript::within(context.regenerated_reading());
    named.read(header, files_start_at)?;
    let first_files = named
        .goes_on_from_the_last_file
        .then_some(files_start_at)
        .into_iter()
        .flatten();
    let files = named.files.named.as_slice().iter().map(|file| file.at);
    let uninstallers = named.uninstallers.named.as_slice().iter();
    let patches = uninstallers.map(|uninstaller| uninstaller.patches_at);
    for at in first_files.chain(files).chain(patches) {
        if holds_a_file_at(at)? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct UninstallerNamed {
    pub patches_at: u64,
    pub patch_bytes: u32,
    pub known_by: KnownBy,
    pub is_walked: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum KnownBy {
    ItsCommand,
    TheInstallerBehindThePatches,
    Nothing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AfterAnUninstaller {
    NothingIsLeft,
    ItsBlocksMayBeFiles,
}

impl UninstallerNamed {
    pub fn may_have_patches_of(&self, bytes: u64) -> bool {
        self.known_by == KnownBy::ItsCommand || bytes == u64::from(self.patch_bytes)
    }

    pub fn after_none_of(&self, bytes: u64) -> AfterAnUninstaller {
        if self.is_walked || bytes != u64::from(self.patch_bytes) {
            AfterAnUninstaller::NothingIsLeft
        } else {
            AfterAnUninstaller::ItsBlocksMayBeFiles
        }
    }
}

pub struct ReadAtNamedPlaces {
    left: Option<u64>,
}

impl ReadAtNamedPlaces {
    pub const fn none_yet() -> Self {
        Self { left: None }
    }

    pub fn has_room_for(&mut self, more: u64, installer: &Object<'_>, decoded: u64) -> bool {
        let left = self.left.unwrap_or_else(|| {
            let program = installer.bytes_ahead_where_it_was_found();
            program
                .map_or(0, |program| program.length())
                .saturating_add(installer.length())
                .saturating_add(decoded)
                .saturating_mul(MOST_TIMES_OVERLAPPING_BYTES_ARE_READ)
        });
        let left_after = left.checked_sub(more);
        self.left = left_after.or(Some(left));
        left_after.is_some()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileNamed {
    pub at: u64,
    pub is_among_the_stated: bool,
}

trait NamedAgain: Copy + Ord {
    fn joined_with(&mut self, next: &Self) -> bool;
}

impl NamedAgain for FileNamed {
    fn joined_with(&mut self, next: &Self) -> bool {
        let is_the_same = self.at == next.at;
        self.is_among_the_stated |= is_the_same && next.is_among_the_stated;
        is_the_same
    }
}

impl NamedAgain for UninstallerNamed {
    fn joined_with(&mut self, next: &Self) -> bool {
        self == next
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct PatchBytes(u32);

impl NamedAgain for PatchBytes {
    fn joined_with(&mut self, next: &Self) -> bool {
        self == next
    }
}

struct Distinct<T> {
    named: ChargedList<T>,
    passed: usize,
    did_not_fit: bool,
}

impl<T: NamedAgain> Distinct<T> {
    fn within(memory: &BoundedMemory) -> Self {
        Self {
            named: ChargedList::within(memory),
            passed: 0,
            did_not_fit: false,
        }
    }

    fn add(&mut self, one: T, work: &WorkMeter) -> Result<(), InputError> {
        if self.did_not_fit {
            return Ok(());
        }
        if self.named.is_full() {
            self.put_in_order(work)?;
            let is_half_free = self.named.len() <= self.named.capacity() / 2;
            self.did_not_fit = !is_half_free && !self.named.grown();
        }
        self.did_not_fit = self.did_not_fit || !self.named.pushed(one);
        Ok(())
    }

    fn put_in_order(&mut self, work: &WorkMeter) -> Result<(), InputError> {
        let named = u64::try_from(self.named.len()).unwrap_or(u64::MAX);
        let halvings = u64::from(named.checked_ilog2().unwrap_or(0)).saturating_add(1);
        work.charge_within_the_budget(
            named
                .saturating_mul(halvings)
                .div_ceil(STEPS_OF_PUTTING_IN_ORDER_FOR_A_UNIT),
        )?;
        self.named.sort_unstable();
        self.named.join_neighbours(T::joined_with);
        Ok(())
    }
}

pub struct NamedByTheScript {
    files: Distinct<FileNamed>,
    files_not_walked: usize,
    uninstallers: Distinct<UninstallerNamed>,
    uninstallers_behind_the_last_file: Distinct<PatchBytes>,
    longest_patches_behind_the_last_file: u32,
    found_behind_the_last_file: Distinct<UninstallerNamed>,
    goes_on_from_the_last_file: bool,
    is_stated_to_go_on_from_it: bool,
    walked_last: u64,
    walked_before_it: u64,
    lengths_walked_last: [u64; 2],
    lengths_walked_before_it: [u64; 2],
}

impl NamedByTheScript {
    fn within(memory: &BoundedMemory) -> Self {
        Self {
            files: Distinct::within(memory),
            files_not_walked: 0,
            uninstallers: Distinct::within(memory),
            uninstallers_behind_the_last_file: Distinct::within(memory),
            longest_patches_behind_the_last_file: 0,
            found_behind_the_last_file: Distinct::within(memory),
            goes_on_from_the_last_file: false,
            is_stated_to_go_on_from_it: false,
            walked_last: 0,
            walked_before_it: 0,
            lengths_walked_last: [0; 2],
            lengths_walked_before_it: [0; 2],
        }
    }

    pub fn read_from(
        before: Option<Self>,
        header: Option<Object<'_>>,
        files_start_at: [u64; 3],
        context: &mut ModuleContext,
    ) -> Result<Option<Self>, ModuleError> {
        let (Some(header), Some(beyond)) = (header, context.beyond_the_reference()) else {
            return Ok(before);
        };
        let mut named = before.unwrap_or_else(|| Self::within(beyond.regenerated_reading()));
        let read = named
            .read(&header, files_start_at)
            .and_then(|()| named.every_entry_was_read(&header.work()));
        contained_beyond_the_reference(FoundBy::DebarAlone, read.map_err(Into::into), context)?;
        if named.files.did_not_fit
            || named.uninstallers.did_not_fit
            || named.uninstallers_behind_the_last_file.did_not_fit
        {
            context.reached_beyond_the_reference(Limit::ExtraSize);
        }
        if named.is_stated_to_go_on_from_it {
            context.reached_silently(Limit::DamagedStructure);
        }
        Ok(Some(named))
    }

    fn read(&mut self, header: &Object<'_>, files_start_at: [u64; 3]) -> Result<(), InputError> {
        let as_32_bits = Pointers::Of32Bits.entries_in(header)?;
        let as_64_bits = Pointers::Of64Bits.entries_in(header)?;
        let both = [as_32_bits, as_64_bits].into_iter().flatten();
        let stated = both
            .clone()
            .find(|entries| entries.lie_behind_the_lists)
            .or(as_32_bits);
        let mut read = [false; 4];
        for first in both.map(Entries::first_word_in_step) {
            let slot = usize::try_from(first)
                .ok()
                .and_then(|first| read.get_mut(first));
            if slot.is_some_and(|read| !std::mem::replace(read, true)) {
                self.read_words(header, first, stated, files_start_at)?;
            }
        }
        Ok(())
    }

    fn read_words(
        &mut self,
        header: &Object<'_>,
        first: u64,
        stated: Option<Entries>,
        files_start_at: [u64; 3],
    ) -> Result<(), InputError> {
        let work = header.work();
        let mut at = first;
        let mut held = Vec::new();
        loop {
            let left = usize::try_from(header.length().saturating_sub(at)).unwrap_or(usize::MAX);
            let words = left.div_euclid(4).min(WORDS_READ_AT_ONCE);
            if words == 0 {
                return Ok(());
            }
            let units = u64::try_from(words).unwrap_or(u64::MAX);
            work.charge_within_the_budget(units.div_ceil(WORDS_READ_FOR_A_UNIT))?;
            let bytes = words
                .saturating_mul(4)
                .saturating_add(BYTES_READ_BEHIND_A_WORD);
            held.clear();
            held.resize(bytes, 0);
            let present = held.get_mut(..bytes.min(left)).unwrap_or_default();
            header.read_at(at, present)?;
            for entry in held.windows(ENTRY_WORDS_READ.saturating_mul(4)).step_by(4) {
                let command = entry
                    .first_chunk()
                    .map_or(0, |word| u32::from_le_bytes(*word));
                if may_take_a_file(command) {
                    work.charge_within_the_budget(UNITS_FOR_A_PLACE)?;
                    let is_among_the_stated =
                        stated.is_some_and(|entries| entries.states_one_at(at));
                    self.read_entry(entry, is_among_the_stated, files_start_at, &work)?;
                }
                at = at.saturating_add(WORD_BYTES);
            }
        }
    }

    fn read_entry(
        &mut self,
        entry: &[u8],
        is_among_the_stated: bool,
        files_start_at: [u64; 3],
        work: &WorkMeter,
    ) -> Result<(), InputError> {
        let field = |at: usize| {
            entry
                .get(at.saturating_mul(4)..)
                .and_then(<[u8]>::first_chunk)
                .map_or(0, |word| u32::from_le_bytes(*word))
        };
        let (file_at, patch_bytes, known_by) = match field(0) {
            EXTRACTS_A_FILE => (field(3), 0, KnownBy::ItsCommand),
            WRITES_AN_UNINSTALLER => (field(2), field(3), KnownBy::ItsCommand),
            command if MAY_WRITE_AN_UNINSTALLER.contains(&command) && field(3) != 0 => {
                (field(2), field(3), KnownBy::Nothing)
            }
            _ => return Ok(()),
        };
        if file_at > FURTHEST_PLACE {
            if patch_bytes != 0 {
                let behind_the_last_file = PatchBytes(patch_bytes);
                self.uninstallers_behind_the_last_file
                    .add(behind_the_last_file, work)?;
            }
            if known_by == KnownBy::ItsCommand {
                self.goes_on_from_the_last_file = true;
                self.is_stated_to_go_on_from_it |= is_among_the_stated && patch_bytes == 0;
                self.longest_patches_behind_the_last_file =
                    self.longest_patches_behind_the_last_file.max(patch_bytes);
            }
            return Ok(());
        }
        let [first, second, third] = files_start_at;
        let others = [second, third];
        let apart = others.into_iter().enumerate().filter(|(before, start)| {
            *start != first && others.iter().take(*before).all(|other| other != start)
        });
        for start in std::iter::once(first).chain(apart.map(|(_, start)| start)) {
            let at = start.saturating_add(u64::from(file_at));
            if patch_bytes == 0 {
                let named = FileNamed {
                    at,
                    is_among_the_stated,
                };
                self.files.add(named, work)?;
            } else {
                let named = UninstallerNamed {
                    patches_at: at,
                    patch_bytes,
                    known_by,
                    is_walked: false,
                };
                self.uninstallers.add(named, work)?;
            }
        }
        Ok(())
    }

    fn every_entry_was_read(&mut self, work: &WorkMeter) -> Result<(), InputError> {
        self.files.put_in_order(work)?;
        self.uninstallers.put_in_order(work)?;
        self.uninstallers_behind_the_last_file.put_in_order(work)
    }

    pub fn the_walk_handed_on(
        &mut self,
        handed_on: &HandedOn,
        work: &WorkMeter,
    ) -> Result<bool, InputError> {
        if handed_on.last_length > 0 {
            if self.lengths_walked_last == [0; 2] {
                self.lengths_walked_last = [handed_on.first_length; 2];
            }
            let [_, last] = &mut self.lengths_walked_last;
            *last = handed_on.last_length;
        }
        if handed_on.is_an_installer {
            self.the_file_walked_last_is_an_installer(work)?;
        }
        Ok(!self.found_behind_the_last_file.did_not_fit)
    }

    fn the_file_walked_last_is_an_installer(&mut self, work: &WorkMeter) -> Result<(), InputError> {
        let patches_at = self.walked_before_it;
        let behind_another = self.uninstallers_behind_the_last_file.named.as_slice();
        let patch_bytes = self.lengths_walked_before_it.into_iter().find_map(|bytes| {
            let bytes = u32::try_from(bytes).ok()?;
            let is_named = behind_another.binary_search(&PatchBytes(bytes)).is_ok();
            is_named.then_some(bytes)
        });
        let longest = self.longest_patches_behind_the_last_file;
        if let Some(patch_bytes) = patch_bytes.or((longest > 0).then_some(longest)) {
            let known_by = if longest > 0 {
                KnownBy::ItsCommand
            } else {
                KnownBy::TheInstallerBehindThePatches
            };
            let found = UninstallerNamed {
                patches_at,
                patch_bytes,
                known_by,
                is_walked: true,
            };
            self.found_behind_the_last_file.add(found, work)?;
        }
        let uninstallers = self.uninstallers.named.as_mut_slice();
        let first = uninstallers.partition_point(|named| named.patches_at < patches_at);
        for named in uninstallers.iter_mut().skip(first) {
            if named.patches_at != patches_at {
                break;
            }
            if named.known_by == KnownBy::Nothing {
                named.known_by = KnownBy::TheInstallerBehindThePatches;
            }
        }
        Ok(())
    }

    pub fn a_file_was_walked_at(&mut self, at: u64) {
        self.walked_before_it = std::mem::replace(&mut self.walked_last, at);
        self.lengths_walked_before_it = std::mem::take(&mut self.lengths_walked_last);
        while let Some(&file) = self.files.named.as_slice().get(self.files.passed)
            && file.at <= at
        {
            if file.at < at
                && let Some(slot) = self.files.named.get_mut(self.files_not_walked)
            {
                *slot = file;
                self.files_not_walked = self.files_not_walked.saturating_add(1);
            }
            self.files.passed = self.files.passed.saturating_add(1);
        }
        while let Some(uninstaller) = self.uninstallers.named.get_mut(self.uninstallers.passed)
            && uninstaller.patches_at <= at
        {
            uninstaller.is_walked = uninstaller.patches_at == at;
            self.uninstallers.passed = self.uninstallers.passed.saturating_add(1);
        }
    }

    pub fn the_walk_is_over(mut self) -> LeftByTheWalk {
        self.files
            .named
            .remove_range(self.files_not_walked, self.files.passed);
        LeftByTheWalk {
            files: self.files.named,
            uninstallers: self.uninstallers.named,
            found_behind_the_last_file: self.found_behind_the_last_file.named,
            goes_on_from_the_last_file: self.goes_on_from_the_last_file,
            next_file: 0,
            next_uninstaller: 0,
            next_behind_the_last_file: 0,
        }
    }
}

pub struct LeftByTheWalk {
    files: ChargedList<FileNamed>,
    uninstallers: ChargedList<UninstallerNamed>,
    found_behind_the_last_file: ChargedList<UninstallerNamed>,
    goes_on_from_the_last_file: bool,
    next_file: usize,
    next_uninstaller: usize,
    next_behind_the_last_file: usize,
}

impl LeftByTheWalk {
    pub const fn may_go_on_from_a_file_left(&self) -> bool {
        self.goes_on_from_the_last_file
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Left {
    File(FileNamed),
    Uninstaller(UninstallerNamed),
}

impl Iterator for LeftByTheWalk {
    type Item = Left;

    fn next(&mut self) -> Option<Left> {
        if let Some(file) = self.files.as_slice().get(self.next_file) {
            self.next_file = self.next_file.saturating_add(1);
            return Some(Left::File(*file));
        }
        while let Some(named) = self.uninstallers.as_slice().get(self.next_uninstaller) {
            self.next_uninstaller = self.next_uninstaller.saturating_add(1);
            if named.known_by != KnownBy::Nothing {
                return Some(Left::Uninstaller(*named));
            }
        }
        let found = self.found_behind_the_last_file.as_slice();
        let named = found.get(self.next_behind_the_last_file)?;
        self.next_behind_the_last_file = self.next_behind_the_last_file.saturating_add(1);
        Some(Left::Uninstaller(*named))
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

    const FILES_START_AT: u64 = 1000;

    fn entry(words: [u32; 4]) -> Vec<u8> {
        let mut entry: Vec<u8> = words.into_iter().flat_map(u32::to_le_bytes).collect();
        entry.resize(28, 0);
        entry
    }

    fn header(pointers: Pointers, stated: u32, entries: &[[u32; 4]]) -> Object<'static> {
        let listed_in = pointers.bytes() + COUNT_BYTES;
        let list_ends_at = FLAGS_BYTES + BLOCKS_LISTED * listed_in;
        let mut header = vec![0; usize::try_from(list_ends_at).unwrap()];
        let at = usize::try_from(FLAGS_BYTES + ENTRIES_ARE_LISTED_AS * listed_in).unwrap();
        header[at] = u8::try_from(list_ends_at).unwrap();
        let count = at + usize::try_from(pointers.bytes()).unwrap();
        header[count..count + 4].copy_from_slice(&stated.to_le_bytes());
        header.extend(entries.iter().flat_map(|words| entry(*words)));
        Object::held(header, WorkMeter::unlimited())
    }

    fn named_in(header: &Object<'_>, memory: &BoundedMemory) -> NamedByTheScript {
        let mut named = NamedByTheScript::within(memory);
        named.read(header, [FILES_START_AT; 3]).unwrap();
        named.every_entry_was_read(&header.work()).unwrap();
        named
    }

    fn file(at: u64) -> Left {
        Left::File(FileNamed {
            at,
            is_among_the_stated: true,
        })
    }

    fn unbounded() -> BoundedMemory {
        BoundedMemory::bounded_by(None)
    }

    #[test]
    fn what_the_walk_passed_is_left_out_and_each_place_is_left_once() {
        let entries = [
            [EXTRACTS_A_FILE, 0, 7, 300],
            [EXTRACTS_A_FILE, 0, 7, 20],
            [1, 2, 3, 4],
            [EXTRACTS_A_FILE, 9, 7, 300],
            [EXTRACTS_A_FILE, 0, 7, 0],
            [WRITES_AN_UNINSTALLER, 5, 20, 99],
            [WRITES_AN_UNINSTALLER, 5, 21, 0],
            [WRITES_AN_UNINSTALLER, 5, 40, 99],
        ];
        for pointers in [Pointers::Of32Bits, Pointers::Of64Bits] {
            for stated in [8, 70_000] {
                let mut named = named_in(&header(pointers, stated, &entries), &unbounded());
                for walked in [1000, 1010, 1020, 1300] {
                    named.a_file_was_walked_at(walked);
                }
                let left: Vec<Left> = named.the_walk_is_over().collect();
                let uninstaller = |patches_at, is_walked| {
                    Left::Uninstaller(UninstallerNamed {
                        patches_at,
                        patch_bytes: 99,
                        known_by: KnownBy::ItsCommand,
                        is_walked,
                    })
                };
                assert_eq!(
                    left,
                    [
                        file(1021),
                        uninstaller(1020, true),
                        uninstaller(1040, false)
                    ],
                    "{pointers:?}"
                );
            }
        }
    }

    #[test]
    fn an_uninstaller_of_another_command_is_known_by_the_installer_behind_its_patches() {
        let entries = [
            [66, 5, 20, 99],
            [66, 5, 0, 99],
            [66, 5, 40, 99],
            [30, 5, 20, 99],
            [66, 5, u32::MAX, 99],
        ];
        let mut named = named_in(&header(Pointers::Of32Bits, 5, &entries), &unbounded());
        for walked in [1000, 1020, 1040] {
            named.a_file_was_walked_at(walked);
            if walked == 1040 {
                let work = WorkMeter::unlimited();
                named.the_file_walked_last_is_an_installer(&work).unwrap();
            }
        }
        assert!(!named.goes_on_from_the_last_file);
        let left: Vec<Left> = named.the_walk_is_over().collect();
        let uninstaller = UninstallerNamed {
            patches_at: 1020,
            patch_bytes: 99,
            known_by: KnownBy::TheInstallerBehindThePatches,
            is_walked: true,
        };
        assert_eq!(left, [Left::Uninstaller(uninstaller)]);
        assert!(uninstaller.may_have_patches_of(99));
        assert!(!uninstaller.may_have_patches_of(100));
    }

    #[test]
    fn a_file_named_behind_the_stated_entries_is_told_from_one_named_among_them() {
        let entries = [
            [EXTRACTS_A_FILE, 0, 7, 5],
            [EXTRACTS_A_FILE, 0, 7, 9],
            [EXTRACTS_A_FILE, 0, 7, 9],
            [EXTRACTS_A_FILE, 0, 7, 5],
            [EXTRACTS_A_FILE, 0, 7, u32::MAX],
        ];
        let named = named_in(&header(Pointers::Of32Bits, 1, &entries), &unbounded());
        assert!(!named.is_stated_to_go_on_from_it);
        let left: Vec<Left> = named.the_walk_is_over().collect();
        let behind = FileNamed {
            at: 1009,
            is_among_the_stated: false,
        };
        assert_eq!(left, [file(1005), Left::File(behind)]);
    }

    #[test]
    fn what_the_walk_never_came_to_is_left() {
        let entries = [[EXTRACTS_A_FILE, 0, 7, 5], [EXTRACTS_A_FILE, 0, 7, 9]];
        let mut named = named_in(&header(Pointers::Of32Bits, 2, &entries), &unbounded());
        named.a_file_was_walked_at(1005);
        let left: Vec<Left> = named.the_walk_is_over().collect();
        assert_eq!(left, [file(1009)]);
    }

    #[test]
    fn places_beyond_the_memory_for_them_are_told_of_and_equal_ones_take_none() {
        let memory = BoundedMemory::bounded_by(Some(4096));
        let same = vec![[EXTRACTS_A_FILE, 0, 7, 5]; 10_000];
        assert!(
            !named_in(&header(Pointers::Of32Bits, 1, &same), &memory)
                .files
                .did_not_fit
        );
        let apart: Vec<_> = (0..10_000).map(|at| [EXTRACTS_A_FILE, 0, 7, at]).collect();
        let named = named_in(&header(Pointers::Of32Bits, 1, &apart), &memory);
        assert!(named.files.did_not_fit);
        assert!(named.the_walk_is_over().count() >= 256);
    }

    #[test]
    fn a_header_that_holds_no_script_names_nothing() {
        for bytes in [vec![], vec![0; 50], vec![0xff; 5000], vec![b'a'; 5000]] {
            let header = Object::held(bytes, WorkMeter::unlimited());
            let named = named_in(&header, &unbounded());
            assert_eq!(named.the_walk_is_over().count(), 0);
        }
    }
}
