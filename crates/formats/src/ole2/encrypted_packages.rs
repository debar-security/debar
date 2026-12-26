use std::collections::{BTreeSet, VecDeque};
use std::rc::Rc;

use debar_platform::input::InputError;

use crate::context::ModuleContext;
use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::limits::Limit;
use crate::module::{ModuleOutput, PartBytes};
use crate::ole2::ciphered_blocks::BlockCipher;
use crate::ole2::deciphered_stream::{DecipheredStream, StatedLength, StreamsDeciphered, is_large};
use crate::ole2::default_password::{
    KeysOfTheDefaultPassword, Protection, end_of_the_stated_header, protection_the_format_states,
};
use crate::ole2::directory::{RawEntry, raw_entry};
use crate::ole2::directory_in_order::DirectoryInOrder;
use crate::ole2::protected_part::ProtectedPart;
use crate::ole2::sectors::Sectors;
use crate::ole2::stream_bytes::{ChainedStream, ReadAlone, StreamAlone, StreamChain, UnitsRead};
use crate::ole2::stream_decoding::child_owed;

const MOST_INFORMATION_TRIED: usize = 8;
const BYTES_SHOWING_THE_METHOD: u64 = 44;
const PART_NOTED_BYTES: u64 = 64;

pub struct PartsNamed {
    information: BTreeSet<StreamChain>,
    packages: BTreeSet<StreamChain>,
    held: GrowingRoom,
    every_part_is_noted: bool,
}

impl PartsNamed {
    pub fn none_yet(memory: &BoundedMemory) -> Self {
        Self {
            information: BTreeSet::new(),
            packages: BTreeSet::new(),
            held: memory.growing_room(),
            every_part_is_noted: true,
        }
    }

    pub fn note(&mut self, entry: &RawEntry, sectors: &Sectors<'_>) -> Option<ProtectedPart> {
        let part = entry.protected_part()?;
        let noted = match part {
            ProtectedPart::Information => &mut self.information,
            ProtectedPart::Package => &mut self.packages,
        };
        if !noted.contains(&entry.chain()) {
            if self.held.grown_by(PART_NOTED_BYTES) {
                noted.insert(entry.chain());
            } else {
                self.every_part_is_noted = false;
                sectors.note_reading_refused();
            }
        }
        Some(part)
    }

    pub fn note_those_in(
        &mut self,
        mut directory: DirectoryInOrder,
        sectors: &Sectors<'_>,
    ) -> Result<(), InputError> {
        while let Some(place) = directory.next_place(sectors)? {
            sectors.charge_an_entry_kept()?;
            match raw_entry(sectors, place.sector, place.slot)? {
                Some(entry) => {
                    self.note(&entry, sectors);
                }
                None => self.every_part_is_noted = false,
            }
        }
        self.every_part_is_noted &= !directory.ended_broken();
        Ok(())
    }
}

pub struct SectorsReadBothWays<'o> {
    pub as_the_format_does: Rc<Sectors<'o>>,
    pub by_the_headers_cutoff: Option<Rc<Sectors<'o>>>,
}

impl<'o> SectorsReadBothWays<'o> {
    fn that_place_apart(
        &self,
        chain: StreamChain,
    ) -> impl Iterator<Item = Rc<Sectors<'o>>> + use<'o> {
        let is_large_to_the_format = is_large(chain, self.as_the_format_does.geometry());
        let by_the_header = self
            .by_the_headers_cutoff
            .as_ref()
            .filter(|sectors| is_large(chain, sectors.geometry()) != is_large_to_the_format)
            .map(Rc::clone);
        [Some(Rc::clone(&self.as_the_format_does)), by_the_header]
            .into_iter()
            .flatten()
    }
}

pub struct EncryptedPackages<'o> {
    sectors: SectorsReadBothWays<'o>,
    parts: PartsNamed,
    ciphers: Vec<Rc<BlockCipher>>,
    information_tried: usize,
    every_part_was_opened: bool,
}

pub struct ReadBefore<'r, 'o> {
    pub deciphered: Option<&'r StreamsDeciphered>,
    pub otherwise: Option<&'r Sectors<'o>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageStep {
    On,
    Ended { every_part_was_opened: bool },
}

impl<'o> EncryptedPackages<'o> {
    pub fn of(sectors: SectorsReadBothWays<'o>, parts: PartsNamed) -> Self {
        Self {
            sectors,
            every_part_was_opened: parts.every_part_is_noted
                && !parts.information.is_empty()
                && !parts.packages.is_empty(),
            parts,
            ciphers: Vec::new(),
            information_tried: 0,
        }
    }

    pub fn next(
        &mut self,
        before: &ReadBefore<'_, 'o>,
        keys: &mut KeysOfTheDefaultPassword,
        units_read: &mut UnitsRead,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<PackageStep, InputError> {
        if let Some(chain) = self.parts.information.pop_first() {
            for sectors in self.sectors.that_place_apart(chain) {
                self.every_part_was_opened &=
                    self.is_opened_by(&sectors, chain, keys, units_read, context)?;
            }
            return Ok(PackageStep::On);
        }
        if !self.ciphers.is_empty()
            && let Some(chain) = self.parts.packages.pop_first()
        {
            for sectors in self.sectors.that_place_apart(chain) {
                let package = read_alone(&sectors, chain, before.otherwise, units_read, context)?;
                self.every_part_was_opened &= package
                    .as_ref()
                    .is_some_and(|package| package.is_read_whole);
                let Some(package) = package else { continue };
                for cipher in &self.ciphers {
                    self.every_part_was_opened &=
                        handed_over(&package, chain, cipher, before, context, pending)?;
                }
            }
            return Ok(PackageStep::On);
        }
        Ok(PackageStep::Ended {
            every_part_was_opened: self.every_part_was_opened,
        })
    }

    fn is_opened_by(
        &mut self,
        sectors: &Rc<Sectors<'o>>,
        chain: StreamChain,
        keys: &mut KeysOfTheDefaultPassword,
        units_read: &mut UnitsRead,
        context: &mut ModuleContext,
    ) -> Result<bool, InputError> {
        if self.information_tried >= MOST_INFORMATION_TRIED {
            return Ok(false);
        }
        let Some(beginning) = ChainedStream::beginning(sectors, chain, BYTES_SHOWING_THE_METHOD)?
        else {
            return Ok(false);
        };
        let Some(verifier_at) = end_of_the_stated_header(&beginning)? else {
            return Ok(false);
        };
        self.information_tried = self.information_tried.saturating_add(1);
        let Some(information) = read_alone(sectors, chain, None, units_read, context)? else {
            return Ok(false);
        };
        match protection_the_format_states(&information.stream, verifier_at, keys, &context.work())?
        {
            Protection::ByTheDefaultPassword(cipher) => {
                if !self.ciphers.iter().any(|known| Rc::ptr_eq(known, &cipher)) {
                    self.ciphers.push(cipher);
                }
                Ok(information.is_read_whole)
            }
            Protection::NotStated | Protection::ByAnotherPassword => Ok(false),
        }
    }
}

fn read_alone<'o>(
    sectors: &Rc<Sectors<'o>>,
    chain: StreamChain,
    otherwise: Option<&Sectors<'o>>,
    units_read: &mut UnitsRead,
    context: &mut ModuleContext,
) -> Result<Option<Box<StreamAlone<'o>>>, InputError> {
    let read =
        ChainedStream::read_alone(sectors, chain, units_read, otherwise, context.accounts())?;
    if sectors.take_reading_refused() {
        context.reached_silently(Limit::RegeneratedReadingMemory);
    }
    Ok(match read {
        ReadAlone::Read(read) => Some(read),
        ReadAlone::SharesMoreThanMayBeReadAgain => {
            context.reached_silently(Limit::ExtraSize);
            None
        }
        ReadAlone::WithoutMemory => None,
    })
}

fn handed_over<'o>(
    package: &StreamAlone<'o>,
    chain: StreamChain,
    cipher: &Rc<BlockCipher>,
    before: &ReadBefore<'_, 'o>,
    context: &ModuleContext,
    pending: &mut VecDeque<ModuleOutput<'o>>,
) -> Result<bool, InputError> {
    let Some(stream) = package.stream.read_apart() else {
        return Ok(false);
    };
    let cut = DecipheredStream::of(stream, cipher, context.accounts(), context.work())?;
    let whole = cut.with_what_its_length_leaves_out();
    let is_whole = match cut.stated_length() {
        StatedLength::Fits => true,
        StatedLength::LeavesBytesOut => whole.is_some(),
        StatedLength::PastTheEnd => false,
    };
    let lies_alike = before.otherwise.is_none() || package.lies_where_the_other_reading_puts_it;
    let was_given = lies_alike
        && before
            .deciphered
            .is_some_and(|given| given.gave_as_it_is(chain, &cut));
    for package in [(!was_given).then_some(cut), whole].into_iter().flatten() {
        pending.push_back(child_owed(
            PartBytes::Regenerable(Box::new(package)),
            context,
        ));
    }
    Ok(is_whole)
}
