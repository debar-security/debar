use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::Rc;

use debar_platform::input::InputError;

use crate::context::ModuleContext;
use crate::held_bytes::GrowingRoom;
use crate::limits::Limit;
use crate::module::{ModuleOutput, PartBytes};
use crate::ole2::ciphered_blocks::BlockCipher;
use crate::ole2::deciphered_stream::{DecipheredStream, StatedLength, StreamsDeciphered};
use crate::ole2::default_password::{
    KeysOfTheDefaultPassword, Protection, end_of_the_stated_header, protection_the_format_states,
};
use crate::ole2::directory_in_order::DirectoryInOrder;
use crate::ole2::findings::{ENCRYPTED_PACKAGE_STREAM, ENCRYPTION_INFORMATION_STREAM};
use crate::ole2::sectors::Sectors;
use crate::ole2::stream_bytes::{ChainedStream, ReadAlone, StreamAlone, StreamChain, UnitsRead};
use crate::ole2::stream_decoding::child_owed;
use crate::ole2::streams_by_folder::{Folder, streams_by_folder};

const MOST_INFORMATION_TRIED: usize = 8;
const BYTES_SHOWING_THE_METHOD: u64 = 44;

pub struct EncryptedPackages<'o> {
    sectors: Rc<Sectors<'o>>,
    units_read: UnitsRead,
    folders: BTreeMap<Folder, ProtectedStreams>,
    opened: Option<OpenedFolder>,
    information_tried: usize,
    every_package_was_opened: bool,
    _held: GrowingRoom,
}

#[derive(Default)]
struct ProtectedStreams {
    information: BTreeSet<StreamChain>,
    packages: BTreeSet<StreamChain>,
}

struct OpenedFolder {
    ciphers: Vec<Rc<BlockCipher>>,
    packages: BTreeSet<StreamChain>,
}

pub struct ReadBefore<'r, 'o> {
    pub deciphered: Option<&'r StreamsDeciphered>,
    pub otherwise: Option<&'r Sectors<'o>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageStep {
    On { was_read_whole: bool },
    Ended { every_package_was_opened: bool },
}

impl<'o> EncryptedPackages<'o> {
    pub fn found_in(
        sectors: &Rc<Sectors<'o>>,
        directory: DirectoryInOrder,
        units_read: UnitsRead,
    ) -> Result<Option<Self>, InputError> {
        let mut held = sectors.memory().growing_room();
        let Some(everywhere) = streams_by_folder(sectors, directory, &mut held)? else {
            sectors.note_reading_refused();
            return Ok(None);
        };
        let mut folders: BTreeMap<Folder, ProtectedStreams> = BTreeMap::new();
        for stream in everywhere {
            let of_its_folder = match stream.name.as_str() {
                ENCRYPTION_INFORMATION_STREAM => {
                    &mut folders.entry(stream.folder).or_default().information
                }
                ENCRYPTED_PACKAGE_STREAM => &mut folders.entry(stream.folder).or_default().packages,
                _ => continue,
            };
            of_its_folder.insert(stream.chain);
        }
        folders.retain(|_, streams| !streams.packages.is_empty());
        Ok(Some(Self {
            sectors: Rc::clone(sectors),
            units_read,
            every_package_was_opened: !folders.is_empty(),
            folders,
            opened: None,
            information_tried: 0,
            _held: held,
        }))
    }

    pub fn next(
        &mut self,
        before: &ReadBefore<'_, 'o>,
        keys: &mut KeysOfTheDefaultPassword,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<PackageStep, InputError> {
        let opened = match self.opened.take() {
            Some(opened) => Some(opened),
            None => match self.folders.pop_first() {
                Some((_, streams)) => self.opened_by_its_information(streams, keys, context)?,
                None => {
                    return Ok(PackageStep::Ended {
                        every_package_was_opened: self.every_package_was_opened,
                    });
                }
            },
        };
        let mut was_read_whole = true;
        if let Some(mut opened) = opened
            && let Some(chain) = opened.packages.pop_first()
        {
            match self.read_alone(chain, before.otherwise, context)? {
                Some(package) => {
                    was_read_whole = package.is_read_whole;
                    for cipher in &opened.ciphers {
                        let is_whole =
                            handed_over(&package, chain, cipher, before, context, pending)?;
                        self.every_package_was_opened &= is_whole;
                    }
                }
                None => self.every_package_was_opened = false,
            }
            self.opened = Some(opened);
        }
        Ok(PackageStep::On { was_read_whole })
    }

    fn opened_by_its_information(
        &mut self,
        streams: ProtectedStreams,
        keys: &mut KeysOfTheDefaultPassword,
        context: &mut ModuleContext,
    ) -> Result<Option<OpenedFolder>, InputError> {
        let mut ciphers: Vec<Rc<BlockCipher>> = Vec::new();
        self.every_package_was_opened &= !streams.information.is_empty();
        for chain in streams.information {
            match self.protection_stated_in(chain, keys, context)? {
                Protection::ByTheDefaultPassword(cipher) => {
                    if !ciphers.iter().any(|known| Rc::ptr_eq(known, &cipher)) {
                        ciphers.push(cipher);
                    }
                }
                Protection::NotStated | Protection::ByAnotherPassword => {
                    self.every_package_was_opened = false;
                }
            }
        }
        Ok((!ciphers.is_empty()).then_some(OpenedFolder {
            ciphers,
            packages: streams.packages,
        }))
    }

    fn protection_stated_in(
        &mut self,
        chain: StreamChain,
        keys: &mut KeysOfTheDefaultPassword,
        context: &mut ModuleContext,
    ) -> Result<Protection, InputError> {
        if self.information_tried >= MOST_INFORMATION_TRIED {
            return Ok(Protection::NotStated);
        }
        let Some(beginning) =
            ChainedStream::beginning(&self.sectors, chain, BYTES_SHOWING_THE_METHOD)?
        else {
            return Ok(Protection::NotStated);
        };
        let Some(verifier_at) = end_of_the_stated_header(&beginning)? else {
            return Ok(Protection::NotStated);
        };
        self.information_tried = self.information_tried.saturating_add(1);
        match self.read_alone(chain, None, context)? {
            Some(whole) => {
                protection_the_format_states(&whole.stream, verifier_at, keys, &context.work())
            }
            None => Ok(Protection::NotStated),
        }
    }

    fn read_alone(
        &mut self,
        chain: StreamChain,
        otherwise: Option<&Sectors<'o>>,
        context: &mut ModuleContext,
    ) -> Result<Option<Box<StreamAlone<'o>>>, InputError> {
        let read = ChainedStream::read_alone(
            &self.sectors,
            chain,
            &mut self.units_read,
            otherwise,
            context.accounts(),
        )?;
        Ok(match read {
            ReadAlone::Read(read) => Some(read),
            ReadAlone::SharesMoreThanMayBeReadAgain => {
                context.reached_silently(Limit::ExtraSize);
                None
            }
            ReadAlone::WithoutMemory => None,
        })
    }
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
