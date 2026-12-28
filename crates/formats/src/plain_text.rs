mod normalised_text;

use debar_image::ObjectKind;
use debar_platform::input::ObjectBytes;

use crate::accounts::AccountsForItself;
use crate::byte_store::released_unfinished;
use crate::context::{ModuleContext, NormalisedText, TextsFoundToBePages, ViewSizeBound};
use crate::facts::LeftByASwitch;
use crate::formats::Format;
use crate::module::{
    FormatModule, ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource, Stage, ViewOf,
};
use crate::object::Object;
use crate::plain_text::normalised_text::{PieceLength, made_again_from_places, normalise};
use crate::where_it_ends::WhereItEnds;

pub struct PlainText;

pub static PLAIN_TEXT: PlainText = PlainText;

pub struct ScriptText;

pub static SCRIPT_TEXT: ScriptText = ScriptText;

pub const FORMAT: Format = Format {
    name: "plain_text",
    kinds: &[
        ObjectKind::Text,
        ObjectKind::TextUtf8,
        ObjectKind::TextUtf16LittleEndian,
        ObjectKind::TextUtf16BigEndian,
        ObjectKind::Script,
    ],
    found_inside: &[],
    opened_by: &[&PLAIN_TEXT, &SCRIPT_TEXT],
    ends: WhereItEnds::NotTold {
        because: "a text is read to the end of the object",
    },
    marked_away_from_its_first_byte: None,
};

const TEXT_KINDS: [ObjectKind; 4] = [
    ObjectKind::Text,
    ObjectKind::TextUtf8,
    ObjectKind::TextUtf16LittleEndian,
    ObjectKind::TextUtf16BigEndian,
];

const SCRIPT_KINDS: [ObjectKind; 1] = [ObjectKind::Script];

impl FormatModule for PlainText {
    fn kinds(&self) -> &[ObjectKind] {
        &TEXT_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::AfterOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet {
            listed_as: "plain text",
        }
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        match context.current_kind() {
            ObjectKind::Html
                if context.content_switches().texts_found_to_be_pages
                    == TextsFoundToBePages::MatchedAsPagesAlone =>
            {
                Ok(Box::new(TextView::Finished))
            }
            ObjectKind::Mail => Ok(Box::new(TextView::PendingThenMatchedAsMail(object))),
            _ => Ok(Box::new(TextView::Pending(object))),
        }
    }
}

impl FormatModule for ScriptText {
    fn kinds(&self) -> &[ObjectKind] {
        &SCRIPT_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet {
            listed_as: "script",
        }
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(TextView::Pending(object)))
    }
}

enum TextView<'o> {
    PendingThenMatchedAsMail(Object<'o>),
    Pending(Object<'o>),
    MatchedAsMail { length: u64 },
    Finished,
}

impl<'o> PartSource<'o> for TextView<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let object = match std::mem::replace(self, TextView::Finished) {
            TextView::Pending(object) => object,
            TextView::PendingThenMatchedAsMail(object) => {
                *self = TextView::MatchedAsMail {
                    length: object.length(),
                };
                object
            }
            TextView::MatchedAsMail { length } => {
                return Ok(Some(ModuleOutput::Part(Part {
                    bytes: PartBytes::Window { offset: 0, length },
                    role: PartRole::View {
                        matched_as: ObjectKind::Mail,
                        of: ViewOf::TheObject,
                    },
                })));
            }
            TextView::Finished => return Ok(None),
        };
        let of = match context.content_switches().normalised_text {
            NormalisedText::MatchedAsAnObjectOfItsOwn => ViewOf::TheObject,
            NormalisedText::MatchedInItsText => ViewOf::TheObjectMatchedInIt,
            NormalisedText::LeftOut => {
                return Ok(Some(ModuleOutput::SwitchedOff(
                    LeftByASwitch::NormalisedText,
                )));
            }
        };
        let Some(piece) = context
            .text_normalised_in_pieces_of()
            .and_then(PieceLength::of_raw_bytes)
        else {
            return self.next(context);
        };
        if context
            .admit_a_view_bounded_by(ViewSizeBound::NormalisedText, object.length())
            .is_err()
        {
            return self.next(context);
        }
        let mut production = context.produce()?;
        let normalised = normalise(
            &object,
            piece,
            production.as_mut(),
            context.most_written_before_admission(),
        );
        let (length, bytes) = match normalised {
            Ok(length) => (length, PartBytes::Kept(production.finished())),
            Err(refused) => {
                released_unfinished(production);
                let Some(memory) = context.places_kept_where_extra_content_did_not_fit(&refused)
                else {
                    return Err(refused);
                };
                let Some(text) = made_again_from_places(&object, piece, &memory)? else {
                    return Err(refused);
                };
                (text.length(), PartBytes::Regenerable(Box::new(text)))
            }
        };
        if context.admit_a_view(length).is_err() {
            return self.next(context);
        }
        Ok(Some(ModuleOutput::Part(Part {
            bytes,
            role: PartRole::View {
                matched_as: ObjectKind::Text,
                of,
            },
        })))
    }
}
