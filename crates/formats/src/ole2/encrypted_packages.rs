use std::collections::BTreeSet;
use std::rc::Rc;

use debar_platform::input::InputError;

use crate::context::ModuleContext;
use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::limits::Limit;
use crate::module::PartBytes;
use crate::ole2::ciphered_blocks::BlockCipher;
use crate::ole2::deciphered_stream::{DecipheredStream, StreamsDeciphered, is_large};
use crate::ole2::default_password::{
    KeysOfTheDefaultPassword, cipher_the_format_states, end_of_the_stated_header,
};
use crate::ole2::directory::RawEntry;
use crate::ole2::pending_outputs::PendingOutputs;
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
}

impl PartsNamed {
    pub fn none_yet(memory: &BoundedMemory) -> Self {
        Self {
            information: BTreeSet::new(),
            packages: BTreeSet::new(),
            held: memory.growing_room(),
        }
    }

    pub fn note(&mut self, entry: &RawEntry, sectors: &Sectors<'_>) {
        let noted = match entry.protected_part() {
            Some(ProtectedPart::Information) => &mut self.information,
            Some(ProtectedPart::Package) => &mut self.packages,
            None => return,
        };
        if !noted.contains(&entry.chain()) {
            if self.held.grown_by(PART_NOTED_BYTES) {
                noted.insert(entry.chain());
            } else {
                sectors.note_reading_refused();
            }
        }
    }

    pub fn may_hold_a_package_to_open(&self) -> bool {
        !self.information.is_empty() && !self.packages.is_empty()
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
}

pub struct ReadBefore<'r, 'o> {
    pub deciphered: Option<&'r StreamsDeciphered>,
    pub otherwise: Option<&'r Sectors<'o>>,
}

impl<'o> EncryptedPackages<'o> {
    pub const fn of(sectors: SectorsReadBothWays<'o>, parts: PartsNamed) -> Self {
        Self {
            sectors,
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
        pending: &mut PendingOutputs<'o>,
    ) -> Result<bool, InputError> {
        if let Some(chain) = self.parts.information.pop_first() {
            for sectors in self.sectors.that_place_apart(chain) {
                self.try_information(&sectors, chain, keys, units_read, context)?;
                name_a_reading_refused(&sectors, context);
            }
            return Ok(true);
        }
        if !self.ciphers.is_empty()
            && let Some(chain) = self.parts.packages.pop_first()
        {
            for sectors in self.sectors.that_place_apart(chain) {
                let package = read_alone(&sectors, chain, before.otherwise, units_read, context)?;
                let Some(package) = package else { continue };
                for cipher in &self.ciphers {
                    hand_over(&package, chain, cipher, before, context, pending)?;
                }
                name_a_reading_refused(&sectors, context);
            }
            return Ok(true);
        }
        Ok(false)
    }

    fn try_information(
        &mut self,
        sectors: &Rc<Sectors<'o>>,
        chain: StreamChain,
        keys: &mut KeysOfTheDefaultPassword,
        units_read: &mut UnitsRead,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        if self.information_tried >= MOST_INFORMATION_TRIED {
            return Ok(());
        }
        let Some(beginning) = ChainedStream::beginning(sectors, chain, BYTES_SHOWING_THE_METHOD)?
        else {
            return Ok(());
        };
        let Some(verifier_at) = end_of_the_stated_header(&beginning)? else {
            return Ok(());
        };
        self.information_tried = self.information_tried.saturating_add(1);
        let Some(information) = read_alone(sectors, chain, None, units_read, context)? else {
            return Ok(());
        };
        if let Some(cipher) =
            cipher_the_format_states(&information.stream, verifier_at, keys, &context.work())?
            && !self.ciphers.iter().any(|known| Rc::ptr_eq(known, &cipher))
        {
            self.ciphers.push(cipher);
        }
        Ok(())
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
    name_a_reading_refused(sectors, context);
    Ok(match read {
        ReadAlone::Read(read) => Some(read),
        ReadAlone::SharesMoreThanMayBeReadAgain => {
            context.reached_silently(Limit::ExtraSize);
            None
        }
        ReadAlone::WithoutMemory => None,
    })
}

fn name_a_reading_refused(sectors: &Sectors<'_>, context: &mut ModuleContext) {
    if sectors.take_reading_refused() {
        context.reached_silently(Limit::RegeneratedReadingMemory);
    }
}

fn hand_over<'o>(
    package: &StreamAlone<'o>,
    chain: StreamChain,
    cipher: &Rc<BlockCipher>,
    before: &ReadBefore<'_, 'o>,
    context: &ModuleContext,
    pending: &mut PendingOutputs<'o>,
) -> Result<(), InputError> {
    let Some(stream) = package.stream.read_apart() else {
        return Ok(());
    };
    let cut = DecipheredStream::of(stream, cipher, context.accounts(), context.work())?;
    let whole = cut.with_what_its_length_leaves_out();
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
    Ok(())
}
