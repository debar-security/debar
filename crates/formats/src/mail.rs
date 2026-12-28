mod accounts;
mod boundaries;
mod content_left;
mod decoded_text;
mod encoded_blocks;
mod encodings_known;
mod generous_headers;
mod generous_reader;
mod handed_on;
mod header_text;
mod headers;
mod left_out;
mod line_decoding;
mod line_work;
mod lines;
mod mailbox_separator;
mod marker_lines;
mod message;
mod message_start;
mod messages_opened;
mod named_parts;
mod notable_lines;
mod open_sections;
mod output;
mod places_once_decoded;
mod room_for_headers;
mod similarity;
mod stated_boundaries;
mod stored;

mod text_lines;
mod typed_bounces;
mod walk;
mod written_encodings;

use crate::accounts::AccountsForItself;
use crate::byte_store::StoreError;
use crate::charged_list::ChargedItems;

use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::InputError;

use crate::context::{ContentBeingScanned, ModuleContext, NamesOfMailParts, OpenedAs};
use crate::formats::Format;
use crate::held_bytes::BoundedMemory;
use crate::limits::Limit;
use crate::lines_read::LinesRead;
use crate::mail::generous_reader::GenerousReader;
use crate::mail::handed_on::HandedOn;
use crate::mail::lines::Reading;
use crate::mail::message::{MailboxSeparators, Opened, open_message_file};
use crate::mail::message_start::{may_begin_a_message, message_an_ordinary_reader_opens};
use crate::mail::messages_opened::{OpenedBefore, StatedContent};
use crate::mail::named_parts::{PartName, entry_of_a_part};
use crate::mail::output::{Output, Planned, Written, produce, produced_whole};
use crate::mail::stored::{StoredLines, UuencodedBlocks};
use crate::mail::typed_bounces::LineTyping;
use crate::mail::walk::{Plan, Walker};
use crate::module::{
    FormatModule, ModuleError, ModuleOutput, OpenedByItsBeginning, Part, PartBytes, PartRole,
    PartSource, ReadAgainAs, Stage,
};
use crate::object::Object;
use crate::where_it_ends::WhereItEnds;

pub const DEEPEST_MIME_NESTING: u32 = 64;
const LARGEST_TEXT_READ_AS_A_PAGE: usize = 100 * 1024;

pub struct MailMessages;

pub static MAIL_MESSAGES: MailMessages = MailMessages;

pub const FORMAT: Format = Format {
    name: "mail",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&MAIL_MESSAGES],
    ends: WhereItEnds::NotTold {
        because: "a text is read to the end of the object",
    },
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 2] = [ObjectKind::Mail, ObjectKind::Mhtml];

impl OpenedByItsBeginning for MailMessages {
    fn may_be_found_by_its_beginning(&self, first_bytes: &[u8]) -> bool {
        may_begin_a_message(first_bytes)
    }

    fn found_by_its_beginning_beyond_the_reference(
        &self,
        object: &Object<'_>,
    ) -> Result<Option<ReadAgainAs>, ModuleError> {
        Ok(
            message_an_ordinary_reader_opens(object)?.map(|starts_at| ReadAgainAs {
                kind: ObjectKind::Mail,
                starts_at,
            }),
        )
    }
}

impl FormatModule for MailMessages {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet { listed_as: "mail" }
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(MessageParts {
            object,
            handed_on: context.reading_beyond_the_reference().map(HandedOn::within),
            after_its_entry: None,
            state: State::Unread,
        }))
    }
}

pub use messages_opened::MessagesOpened;
pub use places_once_decoded::{
    BytesBefore, PlacesOnceDecoded, base64_is_the_same_once_decoded_up_to,
    without_blanks_at_the_end,
};

struct MessageParts<'o> {
    object: Object<'o>,
    handed_on: Option<HandedOn>,
    after_its_entry: Option<PartHandedOn<'o>>,
    state: State<'o>,
}

enum State<'o> {
    Unread,
    Yielding {
        outputs: Box<PlannedOutputs>,
        finding: Option<Box<StoredLines<'o>>>,
        limit: Option<Limit>,
    },
    ReadingGenerously(Box<GenerousReader<'o>>),
    Finished,
}

impl<'o> PartSource<'o> for MessageParts<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if let Some(part) = self.after_its_entry.take() {
            return Ok(Some(part.output_noted_in(context)));
        }
        loop {
            match &mut self.state {
                State::Unread => self.state = self.once_read(context)?,
                State::Yielding {
                    outputs,
                    finding,
                    limit,
                } => {
                    let Some(planned) = outputs.next() else {
                        if let Some(limit) = limit.take() {
                            context.reached(limit);
                        }
                        self.state = self.reading_generously(context);
                        continue;
                    };
                    let (output, name) = match planned {
                        PlannedOutput::WithAnEntry(output, name) => (output, Some(name)),
                        PlannedOutput::WithoutAnEntry(Planned::Output(output)) => (output, None),
                        PlannedOutput::WithoutAnEntry(Planned::TextReadAsAPage(text)) => {
                            let most = LARGEST_TEXT_READ_AS_A_PAGE;
                            match produced_whole(&self.object, text, most)? {
                                Some(text) => return Ok(Some(ModuleOutput::TextReadAsAPage(text))),
                                None => continue,
                            }
                        }
                        PlannedOutput::WithoutAnEntry(Planned::UuencodedBlocks(blocks)) => {
                            let Some(from) = next_uuencoded_block(
                                &self.object,
                                blocks,
                                finding,
                                context.regenerated_reading(),
                            )?
                            else {
                                continue;
                            };
                            if from < blocks.last {
                                outputs.resume(blocks);
                            }
                            (Output::Uudecoded { from }, None)
                        }
                    };
                    let made = match self.bytes_of(&output, context) {
                        Err(ModuleError::Store(StoreError::Refused(_)))
                            if self.is_left_to_the_reading_after_this_one(&output, context) =>
                        {
                            continue;
                        }
                        made => made?,
                    };
                    let (bytes, length) = match made {
                        Produced::Nothing => (None, 0),
                        Produced::PastALimitNamed(written) => {
                            self.record(&output, written);
                            (None, written.length)
                        }
                        Produced::Bytes(bytes, written) => {
                            self.record(&output, written);
                            (Some(bytes), written.length)
                        }
                    };
                    let part = bytes.map(|bytes| PartHandedOn {
                        bytes,
                        lines: output.lines_read(),
                    });
                    if context.content_being_scanned() == ContentBeingScanned::Required
                        && let Some(name) = name
                    {
                        self.after_its_entry = part;
                        return Ok(Some(ModuleOutput::Entry(entry_of_a_part(name, length))));
                    }
                    if let Some(part) = part {
                        return Ok(Some(part.output_noted_in(context)));
                    }
                }
                State::ReadingGenerously(reader) => {
                    let output = reader.next(context)?;
                    if output.is_none() {
                        if reader.handed_any_part_on()
                            && context.opened_as() == OpenedAs::TheKindItIsTypedAs
                        {
                            self.note_that_it_was_opened(context);
                        }
                        self.state = State::Finished;
                    }
                    return Ok(output);
                }
                State::Finished => return Ok(None),
            }
        }
    }
}

struct PartHandedOn<'o> {
    bytes: PartBytes<'o>,
    lines: Option<LinesRead>,
}

impl<'o> PartHandedOn<'o> {
    fn output_noted_in(self, context: &mut ModuleContext) -> ModuleOutput<'o> {
        context.hands_on_lines(self.lines);
        ModuleOutput::Part(Part {
            bytes: self.bytes,
            role: PartRole::Child {
                kind: None,
                found_by: FoundBy::TheReference,
            },
        })
    }
}

enum Produced<'o> {
    Nothing,
    PastALimitNamed(Written),
    Bytes(PartBytes<'o>, Written),
}

fn plan_outputs<'o>(plan: Plan) -> State<'o> {
    let folder = plan.folder_scanned.then_some(plan.folder);
    State::Yielding {
        outputs: Box::new(PlannedOutputs {
            resumed: None,
            at_once: plan.at_once,
            names: plan.names,
            folder,
        }),
        finding: None,
        limit: plan.limit,
    }
}

struct PlannedOutputs {
    resumed: Option<UuencodedBlocks>,
    at_once: ChargedItems<Planned>,
    names: Option<ChargedItems<PartName>>,
    folder: Option<ChargedItems<Planned>>,
}

enum PlannedOutput {
    WithAnEntry(Output, Option<PartName>),
    WithoutAnEntry(Planned),
}

impl PlannedOutputs {
    fn next(&mut self) -> Option<PlannedOutput> {
        if let Some(blocks) = self.resumed.take() {
            return Some(PlannedOutput::WithoutAnEntry(Planned::UuencodedBlocks(
                blocks,
            )));
        }
        match self.at_once.next() {
            Some(Planned::Output(output)) => {
                let name = self.names.as_mut().and_then(Iterator::next);
                Some(PlannedOutput::WithAnEntry(output, name))
            }
            Some(planned) => Some(PlannedOutput::WithoutAnEntry(planned)),
            None => self
                .folder
                .as_mut()?
                .next()
                .map(PlannedOutput::WithoutAnEntry),
        }
    }

    const fn resume(&mut self, blocks: UuencodedBlocks) {
        self.resumed = Some(blocks);
    }
}

fn next_uuencoded_block<'o>(
    object: &Object<'o>,
    blocks: UuencodedBlocks,
    finding: &mut Option<Box<StoredLines<'o>>>,
    memory: &BoundedMemory,
) -> Result<Option<u64>, ModuleError> {
    let lines = finding.get_or_insert_with(|| {
        let lines = StoredLines::new(object, blocks.lines, Reading::Again);
        Box::new(lines.reading_ahead_within(memory))
    });
    let found = lines.next_uuencoded_block()?;
    if found.is_none_or(|from| from >= blocks.last) {
        *finding = None;
    }
    Ok(found)
}

fn deepest_mime_nesting(context: &ModuleContext) -> u32 {
    match context.deepest_level() {
        0 => DEEPEST_MIME_NESTING,
        deepest => deepest.min(DEEPEST_MIME_NESTING),
    }
}

impl<'o> MessageParts<'o> {
    fn stated_content(&self, context: &ModuleContext) -> Option<Result<StatedContent, InputError>> {
        let work = context.work_beyond_the_reference()?;
        let object = self.object.clone().read_again_and_metered_by(work);
        Some(StatedContent::of(&object))
    }

    fn once_read(&mut self, context: &mut ModuleContext) -> Result<State<'o>, ModuleError> {
        if context.opened_as() == OpenedAs::AKindItsBeginningShows {
            return Ok(self.reading_generously(context));
        }
        if self.was_opened_before(context)? {
            return Ok(State::Finished);
        }
        let plan = self.planned(context)?;
        for limit in plan.iter().flat_map(|plan| &plan.limits_reached_silently) {
            context.reached_silently(*limit);
        }
        Ok(match plan {
            Some(plan) => plan_outputs(plan),
            None => self.reading_generously(context),
        })
    }

    fn was_opened_before(&self, context: &mut ModuleContext) -> Result<bool, ModuleError> {
        if context.content_being_scanned() == ContentBeingScanned::Required {
            return Ok(false);
        }
        let (Some(opened), Some(stated)) =
            (context.messages_opened(), self.stated_content(context))
        else {
            return Ok(false);
        };
        let stated = stated.map_err(ModuleError::Input)?;
        context.content_starts_at(stated.from());
        let before = opened.opened_before_or_now(stated, context.opening());
        if let OpenedBefore::As(Some(before)) = before {
            context.is_the_same_message_as(before);
        }
        Ok(before != OpenedBefore::Not)
    }

    fn note_that_it_was_opened(&self, context: &mut ModuleContext) {
        if let (Some(opened), Some(Ok(stated))) =
            (context.messages_opened(), self.stated_content(context))
        {
            opened.opened_before_or_now(stated, context.opening());
            context.content_starts_at(stated.from());
        }
    }

    fn reading_generously(&mut self, context: &mut ModuleContext) -> State<'o> {
        let memory = context.reading_beyond_the_reference().cloned();
        let (Some(handed_on), Some(memory)) = (self.handed_on.take(), memory) else {
            return State::Finished;
        };
        let Some(handed_on) = handed_on.sorted() else {
            context.reached_beyond_the_reference(Limit::ExtraSize);
            return State::Finished;
        };
        State::ReadingGenerously(Box::new(GenerousReader::new(
            &self.object,
            handed_on,
            memory,
            deepest_mime_nesting(context),
            context,
        )))
    }

    fn record(&mut self, output: &Output, written: Written) {
        if let Some(handed_on) = &mut self.handed_on {
            handed_on.record(output, written.given);
        }
    }

    fn planned(&self, context: &ModuleContext) -> Result<Option<Plan>, ModuleError> {
        let line_typing = match context.type_magic() {
            Some(magic) => Some(LineTyping::charged_to(&self.object, magic)?),
            None => None,
        };
        let mut walker = self.walker(context, line_typing);
        let mut message = match open_message_file(&self.object)? {
            Opened::Nothing => return Ok(None),
            Opened::Mailbox => {
                let mut separators = MailboxSeparators::new(&self.object);
                return Ok(Some(walker.walk_mailbox(&mut separators)?));
            }
            Opened::Message(message) => message,
        };
        let mut uuencoded = None;
        if let Some(body) = message.body {
            let mut lines = StoredLines::new(&self.object, body, Reading::First);
            walker.note_the_lines_of(&mut lines)?;
            if lines.ended_at_the_line_fold_limit() {
                message.headers.reached(Limit::EmailLineFolds);
            }
            uuencoded = lines.take_uuencoded_blocks();
        }
        Ok(Some(walker.walk(message, uuencoded)?))
    }

    fn is_left_to_the_reading_after_this_one(
        &mut self,
        output: &Output,
        context: &ModuleContext,
    ) -> bool {
        context.content_being_scanned() == ContentBeingScanned::Extra
            && self
                .handed_on
                .as_mut()
                .is_some_and(|handed_on| handed_on.records_left_out(output))
    }

    fn walker<'w>(
        &'w self,
        context: &ModuleContext,
        line_typing: Option<LineTyping<'w>>,
    ) -> Walker<'w, 'o> {
        Walker::new(
            &self.object,
            line_typing,
            context.most_files(),
            deepest_mime_nesting(context),
            context.texts_in_mail(),
            match context.content_being_scanned() {
                ContentBeingScanned::Required => context.names_of_mail_parts(),
                ContentBeingScanned::Extra => NamesOfMailParts::NotTested,
            },
            context.regenerated_reading(),
        )
    }

    fn bytes_of(
        &self,
        output: &Output,
        context: &mut ModuleContext,
    ) -> Result<Produced<'o>, ModuleError> {
        let mut production = context.produce()?;
        let written = produce(
            &self.object,
            output,
            production.as_mut(),
            context.most_written_before_admission(),
        )?;
        if written.length == 0 {
            return Ok(Produced::Nothing);
        }
        if context.admit_a_part(written.length).is_err() {
            return Ok(Produced::PastALimitNamed(written));
        }
        Ok(Produced::Bytes(
            PartBytes::Kept(production.finished()),
            written,
        ))
    }
}
