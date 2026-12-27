mod block_by_block;
mod block_stream;
mod compression;
mod first_header;
mod in_place;
mod kept_run;
mod length_words;
mod lzma_block;
mod one_block;
mod one_stream;
mod packed;
mod parts;
mod read_ahead;
mod script;
mod sought_in_a_program;
mod the_references_end;
mod uninstaller;

use std::collections::VecDeque;

use debar_image::{EngineFeature, FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes as _};

use crate::accounts::{Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse};
use crate::beyond_the_reference::contained_beyond_the_reference;
use crate::context::ModuleContext;
use crate::facts::LeftByASwitch;
use crate::formats::Format;
use crate::held_bytes::BoundedMemory;
use crate::limits::Limit;
use crate::module::{
    FeatureSwitch, FormatModule, ModuleError, ModuleOutput, ObjectWindow, PartSource, Stage,
};
use crate::nullsoft_installer::block_by_block::{
    BlockByBlock, coding_at, first_block_holds_a_script,
};
use crate::nullsoft_installer::compression::{
    COMPRESSED, Coding, Layout, guessed_as_the_reference_does,
};
use crate::nullsoft_installer::first_header::{FirstHeader, starts_with_a_first_header};
use crate::nullsoft_installer::length_words::LengthWords;
use crate::nullsoft_installer::one_stream::{OneStream, ReadBy, StreamWalk};
use crate::nullsoft_installer::parts::{HeaderBlock, Ready};
pub use crate::nullsoft_installer::sought_in_a_program::a_program_holds_an_unopened_installer;
use crate::object::Object;
use crate::where_it_ends::WhereItEnds;

pub const FORMAT: Format = Format {
    name: "nullsoft_installer",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&NULLSOFT_INSTALLERS],
    ends: WhereItEnds::WhereItsStructureEnds(end_the_first_header_states),
    marked_away_from_its_first_byte: Some(kind_of_an_installer),
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::NullsoftInstaller];

fn kind_of_an_installer(object: &Object<'_>) -> Result<Option<ObjectKind>, InputError> {
    Ok(starts_with_a_first_header(object)?.then_some(ObjectKind::NullsoftInstaller))
}

fn end_the_first_header_states(
    object: &Object<'_>,
    _: &BoundedMemory,
) -> Result<Vec<u64>, InputError> {
    if !starts_with_a_first_header(object)? {
        return Ok(Vec::new());
    }
    Ok(FirstHeader::read(object)?
        .filter(|header| header.may_state_blocks() && !header.is_cut_short())
        .map(|header| header.end())
        .into_iter()
        .collect())
}

pub struct NullsoftInstallers;

pub static NULLSOFT_INSTALLERS: NullsoftInstallers = NullsoftInstallers;

#[expect(
    clippy::unnecessary_wraps,
    reason = "the type of the switch asks for it"
)]
const fn left_unopened(_: &Object<'_>) -> Result<Option<LeftByASwitch>, InputError> {
    Ok(Some(LeftByASwitch::NullsoftInstaller))
}

impl FormatModule for NullsoftInstallers {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsPartsAndItsBytesInUse(self)
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        Some(FeatureSwitch {
            feature: EngineFeature::ArchiveNsis,
            left_unopened_when_off: left_unopened,
        })
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(InstallerParts {
            header: FirstHeader::read(&object)?,
            installer: object,
            header_block: None,
            walks: Walks::NotChosen,
            ready: VecDeque::new(),
        }))
    }
}

impl StatesBytesInUse for NullsoftInstallers {
    fn bytes_in_use(
        &self,
        installer: &Object<'_>,
        _: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        if let Some(header) = FirstHeader::read(installer)?
            && is_an_installer(installer, &header)?
        {
            let _ = each(header.blocks());
        }
        Ok(BytesInUse::Stated)
    }
}

struct InstallerParts<'o> {
    installer: Object<'o>,
    header: Option<FirstHeader>,
    header_block: Option<HeaderBlock>,
    walks: Walks<'o>,
    ready: Ready<'o>,
}

enum Walks<'o> {
    NotChosen,
    Chosen(VecDeque<Walk<'o>>),
}

enum Walk<'o> {
    BlockByBlock(Box<BlockByBlock>),
    OneStream(Box<OneStream<'o>>),
}

impl<'o> PartSource<'o> for InstallerParts<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            if let Some(output) = self.ready.pop_front() {
                return Ok(Some(output));
            }
            let Some(header) = self.header else {
                context.reached_silently(Limit::DamagedStructure);
                self.header = None;
                return Ok(None);
            };
            let Walks::Chosen(walks) = &mut self.walks else {
                let starts_as_one =
                    header.has_only_known_flags() && starts_with_a_first_header(&self.installer)?;
                let is_one = is_an_installer(&self.installer, &header)?
                    || (starts_as_one
                        && is_installed_from_blocks(&self.installer, &header, context)?);
                let is_sound =
                    is_one && starts_as_one && header.may_state_blocks() && !header.is_cut_short();
                let is_a_find = self.installer.bytes_ahead_where_it_was_found().is_some();
                let is_none_for_all_it_shows = is_a_find
                    && !is_one
                    && !(starts_as_one
                        && holds_a_header_in_one_stream(&self.installer, &header, context)?);
                if !is_sound && !is_none_for_all_it_shows {
                    context.reached_silently(Limit::DamagedStructure);
                }
                self.walks = Walks::Chosen(if is_one {
                    chosen(&self.installer, header, context)?
                } else {
                    let guessed = guessed_as_the_reference_does(&self.installer, &header)?;
                    let walk = as_guessed(&self.installer, header, guessed, context)?;
                    walk.into_iter().collect()
                });
                continue;
            };
            let goes_on = match walks.front_mut() {
                None => return Ok(None),
                Some(Walk::BlockByBlock(walk)) => walk.goes_on(
                    &self.installer,
                    &mut self.header_block,
                    context,
                    &mut self.ready,
                )?,
                Some(Walk::OneStream(walk)) => {
                    match walk.goes_on(
                        &self.installer,
                        &header,
                        &mut self.header_block,
                        context,
                        &mut self.ready,
                    )? {
                        StreamWalk::GoesOn => true,
                        StreamWalk::Over => false,
                        StreamWalk::OverButForAnotherReading(again) => {
                            walks.push_back(Walk::OneStream(again));
                            false
                        }
                    }
                }
            };
            if !goes_on {
                walks.pop_front();
            }
        }
    }
}

fn chosen<'o>(
    installer: &Object<'o>,
    header: FirstHeader,
    context: &mut ModuleContext,
) -> Result<VecDeque<Walk<'o>>, ModuleError> {
    let guessed = guessed_as_the_reference_does(installer, &header)?;
    let written = as_written(installer, header, guessed, context)?;
    let blocks = |walk| Walk::BlockByBlock(Box::new(walk));
    let stream = |walk| Walk::OneStream(Box::new(walk));
    let mut walks = VecDeque::new();
    match (guessed, written) {
        (Some(Layout::BlockByBlock(coding)), Written::BlockByBlock) => {
            walks.push_back(blocks(BlockByBlock::as_both_read(coding, header)));
        }
        (None, Written::BlockByBlock) => {
            walks.push_back(blocks(BlockByBlock::as_written(header)));
        }
        (_, Written::OneStreamTheReferenceReads(both)) => walks.push_back(stream(both)),
        (_, Written::BlocksTheReferenceTakesForAStream(guess)) => {
            walks.push_back(stream(guess.read_by_the_reference_alone()));
            walks.push_back(blocks(BlockByBlock::as_written(header)));
        }
        (guessed, written) => {
            walks.extend(as_guessed(installer, header, guessed, context)?);
            match written {
                Written::OneStream(own) => walks.push_back(stream(own)),
                _ => walks.push_back(blocks(BlockByBlock::as_written(header))),
            }
        }
    }
    walks.extend(as_the_other_layout(installer, header, &walks, context)?);
    Ok(walks)
}

fn as_the_other_layout<'o>(
    installer: &Object<'o>,
    header: FirstHeader,
    walks: &VecDeque<Walk<'o>>,
    context: &mut ModuleContext,
) -> Result<Option<Walk<'o>>, ModuleError> {
    let is_read_in_blocks = walks
        .iter()
        .any(|walk| matches!(walk, Walk::BlockByBlock(walk) if walk.is_as_written()));
    if !is_read_in_blocks {
        return Ok(is_installed_from_blocks(installer, &header, context)?
            .then(|| Walk::BlockByBlock(Box::new(BlockByBlock::as_written(header)))));
    }
    if first_word(installer, &header)? != Some(header.header_length) {
        return Ok(None);
    }
    let coding = coding_at(installer, header.blocks())?;
    let read_by = ReadBy::DebarAlone;
    let stream = OneStream::starting(installer, &header, coding, read_by, context)?;
    let Some(mut stream) = stream else {
        return Ok(None);
    };
    let starts_as_one = stream.starts_with(installer, &header, context)?;
    Ok(starts_as_one.then(|| Walk::OneStream(Box::new(stream))))
}

fn holds_a_header_in_one_stream(
    installer: &Object<'_>,
    header: &FirstHeader,
    context: &mut ModuleContext,
) -> Result<bool, ModuleError> {
    let coding = coding_at(installer, header.blocks())?;
    let stream = OneStream::starting(installer, header, coding, ReadBy::DebarAlone, context)?;
    match stream {
        Some(mut stream) => stream.starts_with(installer, header, context),
        None => Ok(false),
    }
}

fn is_installed_from_blocks(
    installer: &Object<'_>,
    header: &FirstHeader,
    context: &mut ModuleContext,
) -> Result<bool, ModuleError> {
    let holds_a_script = first_block_holds_a_script(installer, header, context);
    let is_one = contained_beyond_the_reference(FoundBy::DebarAlone, holds_a_script, context)?;
    Ok(is_one == Some(true))
}

fn as_guessed<'o>(
    installer: &Object<'o>,
    header: FirstHeader,
    guessed: Option<Layout>,
    context: &mut ModuleContext,
) -> Result<Option<Walk<'o>>, ModuleError> {
    Ok(match guessed {
        Some(Layout::BlockByBlock(coding)) => Some(Walk::BlockByBlock(Box::new(
            BlockByBlock::as_the_reference_reads(coding, header),
        ))),
        Some(Layout::OneStream(coding)) => {
            let read_by = ReadBy::TheReferenceAlone;
            OneStream::starting(installer, &header, coding, read_by, context)?
                .map(|walk| Walk::OneStream(Box::new(walk)))
        }
        None => None,
    })
}

fn is_an_installer(installer: &Object<'_>, header: &FirstHeader) -> Result<bool, InputError> {
    if header.has_only_known_flags() && header.may_state_blocks() {
        return Ok(true);
    }
    let blocks = header.blocks();
    let Some(word) = first_word(installer, header)? else {
        return Ok(false);
    };
    let length = u64::from(word & !COMPRESSED);
    let may_be_a_block = length > 0 && length < blocks.length;
    let is_a_block = word & COMPRESSED != 0 || word == header.header_length;
    Ok((may_be_a_block && is_a_block) || matches!(coding_at(installer, blocks)?, Coding::Lzma(_)))
}

fn first_word(installer: &Object<'_>, header: &FirstHeader) -> Result<Option<u32>, InputError> {
    let blocks = header.blocks();
    let read = |at, into: &mut [u8]| installer.read_at(at, into);
    LengthWords::none_read().at(blocks.offset, blocks.end(), read)
}

enum Written<'o> {
    BlockByBlock,
    OneStream(OneStream<'o>),
    OneStreamTheReferenceReads(OneStream<'o>),
    BlocksTheReferenceTakesForAStream(OneStream<'o>),
}

fn as_written<'o>(
    installer: &Object<'o>,
    header: FirstHeader,
    guessed: Option<Layout>,
    context: &mut ModuleContext,
) -> Result<Written<'o>, ModuleError> {
    let blocks = header.blocks();
    let word = first_word(installer, &header)?;
    let Some(word) = word.filter(|word| *word != header.header_length) else {
        return Ok(Written::BlockByBlock);
    };
    let coding = coding_at(installer, blocks)?;
    let may_be_a_length = word & COMPRESSED != 0 && !matches!(coding, Coding::Lzma(_));
    let is_guessed_alike =
        matches!(guessed, Some(Layout::OneStream(guess)) if guess.is_the_same_form_as(coding));
    let read_by = if is_guessed_alike {
        ReadBy::Both
    } else {
        ReadBy::DebarAlone
    };
    let Some(mut stream) = OneStream::starting(installer, &header, coding, read_by, context)?
    else {
        return Ok(Written::BlockByBlock);
    };
    if is_guessed_alike {
        let is_blocks = may_be_a_length && !stream.starts_with(installer, &header, context)?;
        return Ok(if is_blocks {
            Written::BlocksTheReferenceTakesForAStream(stream)
        } else {
            Written::OneStreamTheReferenceReads(stream)
        });
    }
    let guessed_in_blocks = matches!(guessed, Some(Layout::BlockByBlock(_)));
    let is_doubtful = may_be_a_length || guessed_in_blocks;
    if is_doubtful && !stream.starts_with(installer, &header, context)? {
        return Ok(Written::BlockByBlock);
    }
    Ok(Written::OneStream(stream))
}
