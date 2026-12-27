mod bytes;
mod contents;
mod file_data;
mod nodes;
mod object_space;
mod package;
mod property_sets;
mod section;

use debar_image::{EngineFeature, FoundBy, ObjectKind};
use debar_platform::input::InputError;

use crate::accounts::{Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse};
use crate::charged_list::ChargedList;
use crate::context::ModuleContext;
use crate::facts::{Fact, LeftByASwitch, Unsupported};
use crate::formats::Format;
use crate::limits::Limit;
use crate::module::{
    FeatureSwitch, FormatModule, ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes,
    PartRole, PartSource, Stage,
};
use crate::object::Object;
use crate::onenote::bytes::{Read, Unread};
use crate::onenote::contents::{Contents, Written};
use crate::onenote::file_data::SearchOfTheReference;
use crate::onenote::object_space::charge_an_ordering;
use crate::onenote::section::{FilesOfASection, files_of_a_section};
use crate::where_it_ends::WhereItEnds;

pub struct OneNoteSections;

pub static ONENOTE_SECTIONS: OneNoteSections = OneNoteSections;

pub const FORMAT: Format = Format {
    name: "onenote",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&ONENOTE_SECTIONS],
    ends: WhereItEnds::ItsModuleReadsOrNamesWhatFollows,
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::OneNote];

impl FormatModule for OneNoteSections {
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
            feature: EngineFeature::ArchiveSis,
            left_unopened_when_off: a_section_left_unopened,
        })
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Section {
            given: ChargedList::within(context.regenerated_reading()),
            object,
            next: Next::WhatTheReferenceReads,
        }))
    }
}

#[expect(clippy::unnecessary_wraps)]
const fn a_section_left_unopened(_: &Object<'_>) -> Result<Option<LeftByASwitch>, InputError> {
    Ok(Some(LeftByASwitch::OneNoteSection))
}

impl StatesBytesInUse for OneNoteSections {
    fn bytes_in_use(
        &self,
        object: &Object<'_>,
        accounts: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        match Contents::of(object, accounts.memory()) {
            Ok(contents) => {
                for window in contents.as_slice() {
                    if each(*window) == AfterTheWindow::Stop {
                        break;
                    }
                }
                Ok(BytesInUse::Stated)
            }
            Err(Unread::Input(error)) => Err(error),
            Err(
                Unread::NoRoom
                | Unread::NotAsTheFormatHasIt
                | Unread::TheSameTooOften
                | Unread::LeavesTheReferenceWithoutAnAnswer,
            ) => Ok(BytesInUse::NotLearnedForWantOfRoom),
        }
    }
}

enum Next {
    WhatTheReferenceReads,
    FilesOfTheSection { files: FilesOfASection, at: usize },
    FilesTheReferenceSearchesFor(SearchOfTheReference),
    EverythingElse,
    OfEverythingElse { contents: Contents, at: usize },
    WhatADiskSectionHoldsBeside,
    Nothing,
}

struct Section<'o> {
    object: Object<'o>,
    given: ChargedList<ObjectWindow>,
    next: Next,
}

impl<'o> PartSource<'o> for Section<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            match &mut self.next {
                Next::WhatTheReferenceReads => {
                    let read = files_of_a_section(&self.object, context.regenerated_reading());
                    self.next = after_the_section_was_read(read, context)?;
                }
                Next::FilesOfTheSection { files, at } => {
                    if let Some(window) = files.window(*at) {
                        *at = at.saturating_add(1);
                        return Ok(Some(self.given_to_the_reference(window, context)));
                    }
                    self.next = Next::EverythingElse;
                }
                Next::FilesTheReferenceSearchesFor(search) => match search.next(&self.object) {
                    Ok(Some(window)) => {
                        return Ok(Some(self.given_to_the_reference(window, context)));
                    }
                    Err(Unread::Input(error)) => return Err(error.into()),
                    Ok(None)
                    | Err(
                        Unread::NoRoom
                        | Unread::NotAsTheFormatHasIt
                        | Unread::TheSameTooOften
                        | Unread::LeavesTheReferenceWithoutAnAnswer,
                    ) => self.next = Next::EverythingElse,
                },
                Next::EverythingElse => {
                    self.next = self.everything_else(context)?;
                }
                Next::OfEverythingElse { contents, at } => {
                    let Some(window) = contents.as_slice().get(*at).copied() else {
                        self.next = if contents.written == Written::ToBeKeptOnADisk {
                            Next::WhatADiskSectionHoldsBeside
                        } else {
                            Next::Nothing
                        };
                        continue;
                    };
                    *at = at.saturating_add(1);
                    let given = self
                        .given
                        .as_slice()
                        .binary_search_by_key(&(window.offset, window.length), |given| {
                            (given.offset, given.length)
                        })
                        .is_ok();
                    if !given {
                        return Ok(Some(
                            context
                                .content_owed()
                                .handed_on_as(child(window, FoundBy::DebarAlone)),
                        ));
                    }
                }
                Next::WhatADiskSectionHoldsBeside => {
                    self.next = Next::Nothing;
                    return Ok(Some(context.content_owed().named_by(Fact::Unsupported(
                        Unsupported::OneNoteSectionKeptOnADisk,
                    ))));
                }
                Next::Nothing => return Ok(None),
            }
        }
    }
}

fn after_the_section_was_read(
    read: Read<FilesOfASection>,
    context: &mut ModuleContext,
) -> Result<Next, ModuleError> {
    Ok(match read {
        Ok(files) => Next::FilesOfTheSection { files, at: 0 },
        Err(Unread::NotAsTheFormatHasIt) => {
            Next::FilesTheReferenceSearchesFor(SearchOfTheReference::from_the_start())
        }
        Err(Unread::LeavesTheReferenceWithoutAnAnswer) => Next::EverythingElse,
        Err(Unread::TheSameTooOften) => {
            context.reached_silently(Limit::DamagedStructure);
            Next::EverythingElse
        }
        Err(Unread::NoRoom) => {
            context.reached_silently(Limit::RegeneratedReadingMemory);
            Next::EverythingElse
        }
        Err(Unread::Input(error)) => return Err(error.into()),
    })
}

impl<'o> Section<'o> {
    fn given_to_the_reference(
        &mut self,
        window: ObjectWindow,
        context: &ModuleContext,
    ) -> ModuleOutput<'o> {
        if !self.given.pushed(window) {
            self.given.clear();
        }
        context
            .content_owed()
            .handed_on_as(child(window, FoundBy::TheReference))
    }

    fn everything_else(&mut self, context: &mut ModuleContext) -> Result<Next, ModuleError> {
        let Some(mut beyond) = context.beyond_the_reference() else {
            return Ok(Next::Nothing);
        };
        let object = self.object.clone().read_again_and_metered_by(beyond.work());
        let read = match beyond.no_place_beyond_the_reference() {
            Some(limit) => Err(limit),
            None => match self.contents_of(&object, &beyond) {
                Ok(contents) => Ok(contents),
                Err(Unread::NoRoom) => Err(Limit::RegeneratedReadingMemory),
                Err(Unread::Input(InputError::WorkSpent)) if !context.scan_stopped() => {
                    Err(Limit::AddedScanTime)
                }
                Err(Unread::Input(error)) => return Err(error.into()),
                Err(
                    Unread::NotAsTheFormatHasIt
                    | Unread::TheSameTooOften
                    | Unread::LeavesTheReferenceWithoutAnAnswer,
                ) => Err(Limit::DamagedStructure),
            },
        };
        let next = match read {
            Ok(contents) => {
                for (met, limit) in [
                    (contents.damaged, Limit::DamagedStructure),
                    (contents.encrypted, Limit::Encrypted),
                    (contents.in_pieces, Limit::NotBuilt),
                ] {
                    if met {
                        beyond.reached_silently(limit);
                    }
                }
                Next::OfEverythingElse { contents, at: 0 }
            }
            Err(limit) => {
                let owed = beyond.content_owed();
                beyond.left_out_under(limit).settles(owed);
                Next::Nothing
            }
        };
        context.name_what_was_left_out_of(beyond);
        Ok(next)
    }

    fn contents_of(&mut self, object: &Object<'o>, beyond: &ModuleContext) -> Read<Contents> {
        let contents = Contents::of(object, beyond.regenerated_reading())?;
        charge_an_ordering(
            &object.work(),
            self.given.len().saturating_add(contents.as_slice().len()),
        )?;
        self.given.sort_by_key(|given| (given.offset, given.length));
        Ok(contents)
    }
}

const fn child<'o>(window: ObjectWindow, found_by: FoundBy) -> Part<'o> {
    Part {
        bytes: PartBytes::Window {
            offset: window.offset,
            length: window.length,
        },
        role: PartRole::Child {
            kind: None,
            found_by,
        },
    }
}
