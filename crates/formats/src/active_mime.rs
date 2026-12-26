mod packed_data;
mod records;

use std::collections::VecDeque;

use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{AccountsForItself, ContentOwed, DecodingEnd, ReadFrom, WhereItLies};
use crate::active_mime::packed_data::unpack_into;
use crate::active_mime::records::{Place, PlacesOfPackedData};
use crate::beyond_the_reference::{
    contained_beyond_the_reference, hand_on_beyond_the_reference, read_beyond_the_reference,
};
use crate::byte_store::released_unfinished;
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext};
use crate::formats::Format;
use crate::limits::Limit;
use crate::module::{
    FormatModule, ModuleError, ModuleOutput, OpenedByAMarkAlone, Part, PartBytes, PartRole,
    PartSource, Stage,
};
use crate::object::Object;
use crate::unpacking::{UnpackingEnd, name_the_end};
use crate::where_it_ends::WhereItEnds;

pub struct ActiveMimeFiles;

pub static ACTIVE_MIME_FILES: ActiveMimeFiles = ActiveMimeFiles;

pub const FORMAT: Format = Format {
    name: "active_mime",
    kinds: &[],
    found_inside: &[],
    opened_by: &[&ACTIVE_MIME_FILES],
    ends: WhereItEnds::ItsModuleReadsOrNamesWhatFollows,
    marked_away_from_its_first_byte: None,
};

const MARK: &[u8; 10] = b"ActiveMime";
const UNITS_TO_BEGIN_A_PART: u64 = 2_000;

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
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let file = read_beyond_the_reference(&object, context);
        let places = if context.content_the_reference_passes_over_is_scanned() {
            let read = PlacesOfPackedData::of(&file, MARK.length()).map_err(ModuleError::Input);
            contained_beyond_the_reference(FoundBy::DebarAlone, read, context)?
        } else {
            None
        };
        Ok(Box::new(WhatAFilePacks {
            file,
            places,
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

    fn its_first_bytes_are_its_mark(&self) -> bool {
        true
    }
}

struct WhatAFilePacks<'o> {
    file: Object<'o>,
    places: Option<PlacesOfPackedData>,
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
            let Some(mut places) = self.places.take() else {
                return Ok(None);
            };
            let read = places.next(&self.file).map_err(ModuleError::Input);
            match contained_beyond_the_reference(FoundBy::DebarAlone, read, context)?.flatten() {
                Some(place) => {
                    self.unpack(&place, &mut places, context)?;
                    self.places = Some(places);
                }
                None => self.end(&places, context)?,
            }
        }
    }
}

const FOUND_BY_DEBAR_ALONE: PartRole = PartRole::Child {
    kind: None,
    found_by: FoundBy::DebarAlone,
};

impl WhatAFilePacks<'_> {
    fn unpack(
        &mut self,
        place: &Place,
        places: &mut PlacesOfPackedData,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let file = self.file.clone();
        hand_on_beyond_the_reference(context, &mut self.ready, it_is_no_packed_data, |beyond| {
            file.work()
                .charge_within_the_budget(UNITS_TO_BEGIN_A_PART)?;
            let mut production = beyond.produce()?;
            let packed = unpack_into(
                &file,
                place.starts_at,
                beyond.largest_file(),
                production.as_mut(),
            )?;
            let is_sound = packed.ended == UnpackingEnd::AsTheFormatEndsIt;
            places.unpacked(place, packed.lies, is_sound);
            if place.is_said_by_a_record || packed.ended == UnpackingEnd::PastTheMostWritten {
                name_the_end(packed.ended, beyond);
            } else if production.length() == 0 {
                released_unfinished(production);
                return Ok(None);
            }
            let mut lies = WhereItLies::noted_in(beyond.accounts());
            lies.read_on_from(packed.lies);
            Ok(Some(Part {
                bytes: PartBytes::Decoded {
                    kept: production.finished(),
                    from: ReadFrom::TheObject(Box::new(lies)),
                    ended: DecodingEnd::WhereTheFormatEndsIt,
                },
                role: FOUND_BY_DEBAR_ALONE,
            }))
        })
    }

    fn end(
        &mut self,
        places: &PlacesOfPackedData,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        if places.leave_something_unread() {
            context.reached_beyond_the_reference(Limit::DamagedStructure);
        }
        let read = places
            .bytes_of_no_record(&self.file)
            .map_err(ModuleError::Input);
        let Some(window) = contained_beyond_the_reference(FoundBy::DebarAlone, read, context)?
            .flatten()
            .filter(|window| window.length > LARGEST_OBJECT_LEFT_UNSCANNED)
        else {
            return Ok(());
        };
        hand_on_beyond_the_reference(context, &mut self.ready, it_is_no_packed_data, |_| {
            Ok(Some(Part {
                bytes: PartBytes::Window {
                    offset: window.offset,
                    length: window.length,
                },
                role: FOUND_BY_DEBAR_ALONE,
            }))
        })
    }
}

fn it_is_no_packed_data(owed: ContentOwed) {
    owed.was_never_of_this_format("bytes that only look like the start of packed data");
}
