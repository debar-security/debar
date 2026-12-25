mod packed_data;

use std::collections::VecDeque;

use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{AccountsForItself, ContentOwed, DecodingEnd, ReadFrom, WhereItLies};
use crate::active_mime::packed_data::unpack_into;
use crate::beyond_the_reference::{hand_on_beyond_the_reference, refused};
use crate::byte_store::released_unfinished;
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext};
use crate::formats::Format;
use crate::limits::Limit;
use crate::module::{
    FormatModule, ModuleError, ModuleOutput, ObjectWindow, OpenedByAMarkAlone, Part, PartBytes,
    PartRole, PartSource, Stage,
};
use crate::object::Object;
use crate::unpacking::{UnpackingEnd, name_the_end};

pub struct ActiveMimeFiles;

pub static ACTIVE_MIME_FILES: ActiveMimeFiles = ActiveMimeFiles;

pub const FORMAT: Format = Format {
    name: "active_mime",
    kinds: &[],
    found_inside: &[],
    opened_by: &[&ACTIVE_MIME_FILES],
};

const MARK: &[u8; 10] = b"ActiveMime";

impl FormatModule for ActiveMimeFiles {
    fn kinds(&self) -> &[ObjectKind] {
        &[]
    }

    fn stage(&self) -> Stage {
        Stage::AfterOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsParts
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(WhatAFilePacks {
            file: object,
            next: Next::ItsPackedData,
            ready: VecDeque::new(),
        }))
    }
}

impl OpenedByAMarkAlone for ActiveMimeFiles {
    fn is_marked(&self, object: &Object<'_>) -> Result<bool, InputError> {
        let mut start = [0u8; MARK.len()];
        if object.length() <= start.length() {
            return Ok(false);
        }
        object.read_at(0, &mut start)?;
        Ok(start == *MARK)
    }
}

enum Next {
    ItsPackedData,
    WhatFollows(ObjectWindow),
    Nothing,
}

struct WhatAFilePacks<'o> {
    file: Object<'o>,
    next: Next,
    ready: VecDeque<ModuleOutput<'o>>,
}

impl<'o> PartSource<'o> for WhatAFilePacks<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            if let Some(output) = self.ready.pop_front() {
                return Ok(Some(output));
            }
            match std::mem::replace(&mut self.next, Next::Nothing) {
                Next::ItsPackedData => self.unpack(context)?,
                Next::WhatFollows(window) => self.hand_on(context, |_| {
                    Ok(Some(Part {
                        bytes: PartBytes::Window {
                            offset: window.offset,
                            length: window.length,
                        },
                        role: FOUND_BY_DEBAR_ALONE,
                    }))
                })?,
                Next::Nothing => return Ok(None),
            }
        }
    }
}

const FOUND_BY_DEBAR_ALONE: PartRole = PartRole::Child {
    kind: None,
    found_by: FoundBy::DebarAlone,
};

impl<'o> WhatAFilePacks<'o> {
    fn unpack(&mut self, context: &mut ModuleContext) -> Result<(), ModuleError> {
        let file = self.file.clone();
        let mut what_follows = None;
        self.hand_on(context, |beyond| {
            let (part, behind_it) = unpacked(file, beyond)?;
            what_follows = behind_it;
            Ok(part)
        })?;
        if let Some(window) = what_follows {
            self.next = Next::WhatFollows(window);
        }
        Ok(())
    }

    fn hand_on(
        &mut self,
        context: &mut ModuleContext,
        read: impl FnOnce(&mut ModuleContext) -> Result<Option<Part<'o>>, ModuleError>,
    ) -> Result<(), ModuleError> {
        let it_is_a_text = |owed: ContentOwed| {
            owed.was_never_of_this_format("a text that starts with the word ActiveMime");
        };
        hand_on_beyond_the_reference(context, &mut self.ready, it_is_a_text, read)
    }
}

type Unpacked<'o> = (Option<Part<'o>>, Option<ObjectWindow>);

fn unpacked<'o>(file: Object<'o>, beyond: &mut ModuleContext) -> Result<Unpacked<'o>, ModuleError> {
    let file = file.read_again_and_metered_by(beyond.work());
    let may_be_a_text = goes_on_as_a_text(&file)?;
    let mut production = beyond.produce()?;
    let packed = unpack_into(&file, beyond.largest_file(), production.as_mut())?;
    let Some(packed) = packed.filter(|packed| !may_be_a_text || is_sound(packed.ended)) else {
        released_unfinished(production);
        return if may_be_a_text {
            Ok((None, None))
        } else {
            Err(refused(Limit::DamagedStructure))
        };
    };
    name_the_end(packed.ended, beyond);
    let mut lies = WhereItLies::noted_in(beyond.accounts());
    lies.read_on_from(packed.lies);
    let part = Part {
        bytes: PartBytes::Decoded {
            kept: production.finished(),
            from: ReadFrom::TheObject(Box::new(lies)),
            ended: DecodingEnd::WhereTheFormatEndsIt,
        },
        role: FOUND_BY_DEBAR_ALONE,
    };
    let behind_it = ObjectWindow {
        offset: packed.lies.end(),
        length: file.length().saturating_sub(packed.lies.end()),
    };
    let is_scanned = packed.ended == UnpackingEnd::AsTheFormatEndsIt
        && behind_it.length > LARGEST_OBJECT_LEFT_UNSCANNED;
    Ok((Some(part), is_scanned.then_some(behind_it)))
}

fn is_sound(ended: UnpackingEnd) -> bool {
    match ended {
        UnpackingEnd::AsTheFormatEndsIt | UnpackingEnd::PastTheMostWritten => true,
        UnpackingEnd::Damaged | UnpackingEnd::InputRanOut => false,
    }
}

fn goes_on_as_a_text(file: &Object<'_>) -> Result<bool, InputError> {
    let mut behind_the_mark = [0u8; 1];
    file.read_at(MARK.length(), &mut behind_the_mark)?;
    Ok(behind_the_mark != [0])
}
