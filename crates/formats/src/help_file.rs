mod chain;
mod compressed;
mod header;
mod index;
mod intervals;
mod left_out;
mod listing;
mod members;
mod numbers;
mod section;
mod stood_aside;

use debar_image::ObjectKind;
use debar_platform::input::InputError;

use crate::accounts::{
    Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse, everything_in,
};
use crate::context::ModuleContext;
use crate::formats::Format;
use crate::help_file::header::{Header, HeaderRead, header_of};
use crate::help_file::listing::{Chunks, Listed, Listing};
use crate::help_file::members::HelpFileMembers;
use crate::module::{FormatModule, ModuleError, ObjectWindow, PartSource, Stage};
use crate::object::Object;
use crate::where_it_ends::WhereItEnds;

pub struct HelpFiles;

pub static HELP_FILES: HelpFiles = HelpFiles;

pub const FORMAT: Format = Format {
    name: "help_file",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&HELP_FILES],
    ends: WhereItEnds::ItsModuleReadsOrNamesWhatFollows,
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::MicrosoftHelp];

impl FormatModule for HelpFiles {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsPartsAndItsBytesInUse(self)
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(HelpFileMembers::of(object)))
    }
}

impl StatesBytesInUse for HelpFiles {
    fn bytes_in_use(
        &self,
        file: &Object<'_>,
        _: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        match header_of(file)? {
            HeaderRead::OfAnotherFile => {}
            HeaderRead::Damaged => {
                each(everything_in(file));
            }
            HeaderRead::Holds(header) => {
                if let Directory::Read { chunks } =
                    each_unused_space_of_the_directory(file, &header, each)?
                {
                    let _ = header.each_window_beside_the_structure(
                        everything_in(file).length,
                        &chunks,
                        &mut |window| match each(window) {
                            AfterTheWindow::GoOn => Ok(()),
                            AfterTheWindow::Stop => Err(()),
                        },
                    );
                }
            }
        }
        Ok(BytesInUse::Stated)
    }
}

enum Directory {
    Read { chunks: Vec<ObjectWindow> },
    StoppedBefore,
}

fn each_unused_space_of_the_directory(
    file: &Object<'_>,
    header: &Header,
    each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
) -> Result<Directory, InputError> {
    let mut read = Vec::new();
    for chunks in [Chunks::TheReferenceReads, Chunks::BesideThem] {
        let mut listing = Listing::starting(chunks, header)
            .read_again()
            .telling_the_unused_space();
        loop {
            match listing.next(file, header)? {
                Listed::UnusedSpace(window) => {
                    if each(window) == AfterTheWindow::Stop {
                        return Ok(Directory::StoppedBefore);
                    }
                }
                Listed::Entry { .. }
                | Listed::RestOfTheChunkUnreadable
                | Listed::ChunkNotAsItSays => {}
                Listed::ChunkCutShort | Listed::Ended => break,
            }
        }
        read.extend_from_slice(listing.chunks_read());
    }
    Ok(Directory::Read { chunks: read })
}

const DECODER_STATE_HELD_BYTES: usize = 64 * 1024;
const DECODERS_HELD: usize = 2;

pub(crate) const WALK_STATE_HELD_BYTES: usize =
    header::LARGEST_CHUNK_BYTES + DECODERS_HELD * DECODER_STATE_HELD_BYTES;
