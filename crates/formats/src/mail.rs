mod accounts;
mod boundaries;
mod content_left;
mod decoded_text;
mod encoded_blocks;
mod generous_headers;
mod generous_reader;
mod handed_on;
mod header_text;
mod headers;
mod line_decoding;
mod line_work;
mod lines;
mod mailbox_separator;
mod marker_lines;
mod message;
mod message_start;
mod messages_opened;
mod notable_lines;
mod open_sections;
mod output;
mod similarity;
mod stated_boundaries;
mod stored;

mod text_lines;
mod typed_bounces;
mod walk;
mod what_is_opened;
mod written_encodings;

use std::rc::Rc;

use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::AccountsForItself;
use crate::charged_list::ChargedItems;
use crate::context::{ContentBeingScanned, ModuleContext, OpenedAs};
use crate::limits::Limit;
use crate::mail::content_left::{
    BlocksSearchedFor, ContentLeft, Decoded, announces_an_encoded_block, first_line_of,
};
use crate::mail::generous_reader::GenerousReader;
use crate::mail::handed_on::HandedOn;
use crate::mail::headers::HeaderReading;
use crate::mail::line_decoding::Decoding;
use crate::mail::lines::Reading;
use crate::mail::message::{FirstLineEnds, MailboxSeparators, Opened, open_message_file};
use crate::mail::message_start::{may_begin_a_message, message_an_ordinary_reader_opens};
use crate::mail::messages_opened::StatedContent;
use crate::mail::output::{Output, Planned, Written, produce, produced_whole};
use crate::mail::stored::{StoredLines, UuencodedBlocks};
use crate::mail::typed_bounces::LineTyping;
use crate::mail::walk::{Plan, Standing, Walker};
use crate::module::{
    FormatModule, ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource, ReadAgainAs,
    Stage,
};
use crate::object::Object;

pub const DEEPEST_MIME_NESTING: u32 = 64;
const LARGEST_TEXT_CHECKED_FOR_LINKS: usize = 100 * 1024;

pub struct MailMessages;

pub static MAIL_MESSAGES: MailMessages = MailMessages;

const CLAIMED_KINDS: [ObjectKind; 2] = [ObjectKind::Mail, ObjectKind::Mhtml];

impl FormatModule for MailMessages {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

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
            state: State::Unread,
        }))
    }
}

pub use messages_opened::MessagesOpened;

struct MessageParts<'o> {
    object: Object<'o>,
    handed_on: Option<HandedOn>,
    state: State<'o>,
}

enum State<'o> {
    Unread,
    Yielding {
        outputs: Box<PlannedOutputs>,
        finding: Option<Box<StoredLines<'o>>>,
        limit: Option<Limit>,
        again_as_mail: Option<Output>,
    },
    ReadingGenerously(Box<GenerousReader<'o>>),
    Finished,
}

impl<'o> PartSource<'o> for MessageParts<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            match &mut self.state {
                State::Unread => {
                    if self.was_opened_before(context)? {
                        self.state = State::Finished;
                        continue;
                    }
                    let plan = self.planned(context)?;
                    for limit in plan.iter().flat_map(|plan| &plan.limits_reached_silently) {
                        context.reached_silently(*limit);
                    }
                    self.state = match plan {
                        Some(plan) => plan_outputs(plan),
                        None => self.reading_generously(context),
                    };
                }
                State::Yielding {
                    outputs,
                    finding,
                    limit,
                    again_as_mail,
                } => {
                    if let Some(output) = again_as_mail.take() {
                        if let Produced::Bytes(bytes, _) = self.bytes_of(&output, context)? {
                            return Ok(Some(ModuleOutput::Part(Part {
                                bytes: PartBytes::Kept(bytes),
                                role: PartRole::Child {
                                    kind: Some(ObjectKind::Mail),
                                    found_by: FoundBy::TheReference,
                                },
                            })));
                        }
                        continue;
                    }
                    if let Some(text) = outputs.texts_with_links.next() {
                        let most = LARGEST_TEXT_CHECKED_FOR_LINKS;
                        match produced_whole(&self.object, text, most)? {
                            Some(text) => return Ok(Some(ModuleOutput::TextWithLinks(text))),
                            None => continue,
                        }
                    }
                    let Some(planned) = outputs.next() else {
                        if let Some(limit) = limit.take() {
                            context.reached(limit);
                        }
                        self.state = self.reading_generously(context);
                        continue;
                    };
                    let output = match planned {
                        Planned::Output(output) => output,
                        Planned::UuencodedBlocks(blocks) => {
                            let Some(from) = next_uuencoded_block(&self.object, blocks, finding)?
                            else {
                                continue;
                            };
                            if from < blocks.last {
                                outputs.resume(blocks);
                            }
                            Output::Uudecoded { from }
                        }
                    };
                    let (bytes, written) = match self.bytes_of(&output, context)? {
                        Produced::Nothing => continue,
                        Produced::PastALimitNamed(written) => (None, written),
                        Produced::Bytes(bytes, written) => (Some(bytes), written),
                    };
                    if let Some(handed_on) = &mut self.handed_on {
                        handed_on.record(&output, written.given);
                    }
                    if let Some(bytes) = bytes {
                        if context.opened_as() == OpenedAs::AKindItsBeginningShows
                            && self.holds_blocks_only_mail_opens(&output, &bytes, context)?
                        {
                            self.state.hand_on_again_as_mail(output);
                        }
                        return Ok(Some(ModuleOutput::Part(Part {
                            bytes: PartBytes::Kept(bytes),
                            role: PartRole::Child {
                                kind: None,
                                found_by: FoundBy::TheReference,
                            },
                        })));
                    }
                }
                State::ReadingGenerously(reader) => {
                    let output = reader.next(context)?;
                    if output.is_none() {
                        if reader.handed_any_part_on() {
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

enum Produced {
    Nothing,
    PastALimitNamed(Written),
    Bytes(Rc<dyn ObjectBytes>, Written),
}

impl State<'_> {
    fn hand_on_again_as_mail(&mut self, output: Output) {
        if let Self::Yielding { again_as_mail, .. } = self {
            *again_as_mail = Some(output);
        }
    }
}

fn plan_outputs<'o>(plan: Plan) -> State<'o> {
    let folder = plan.folder_scanned.then_some(plan.folder);
    State::Yielding {
        outputs: Box::new(PlannedOutputs {
            texts_with_links: plan.texts_with_links,
            resumed: None,
            at_once: plan.at_once,
            folder,
        }),
        finding: None,
        limit: plan.limit,
        again_as_mail: None,
    }
}

struct PlannedOutputs {
    texts_with_links: ChargedItems<Output>,
    resumed: Option<UuencodedBlocks>,
    at_once: ChargedItems<Output>,
    folder: Option<ChargedItems<Planned>>,
}

impl PlannedOutputs {
    fn next(&mut self) -> Option<Planned> {
        if let Some(blocks) = self.resumed.take() {
            return Some(Planned::UuencodedBlocks(blocks));
        }
        if let Some(output) = self.at_once.next() {
            return Some(Planned::Output(output));
        }
        self.folder.as_mut()?.next()
    }

    const fn resume(&mut self, blocks: UuencodedBlocks) {
        self.resumed = Some(blocks);
    }
}

fn next_uuencoded_block<'o>(
    object: &Object<'o>,
    blocks: UuencodedBlocks,
    finding: &mut Option<Box<StoredLines<'o>>>,
) -> Result<Option<u64>, ModuleError> {
    let lines = finding
        .get_or_insert_with(|| Box::new(StoredLines::new(object, blocks.lines, Reading::Again)));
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

    fn was_opened_before(&self, context: &ModuleContext) -> Result<bool, ModuleError> {
        if context.content_being_scanned() == ContentBeingScanned::Required
            || context.opened_as() == OpenedAs::AKindItsBeginningShows
        {
            return Ok(false);
        }
        if self.object.mail_in_it_was_opened() {
            return Ok(true);
        }
        let (Some(opened), Some(stated)) =
            (context.messages_opened(), self.stated_content(context))
        else {
            return Ok(false);
        };
        Ok(!opened.is_the_first_to_open(stated.map_err(ModuleError::Input)?))
    }

    fn note_that_it_was_opened(&self, context: &ModuleContext) {
        if let (Some(opened), Some(Ok(stated))) =
            (context.messages_opened(), self.stated_content(context))
        {
            opened.is_the_first_to_open(stated);
        }
    }

    fn reading_generously(&mut self, context: &mut ModuleContext) -> State<'o> {
        if context.opened_as() == OpenedAs::AKindItsBeginningShows {
            return State::Finished;
        }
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

    fn planned(&self, context: &ModuleContext) -> Result<Option<Plan>, ModuleError> {
        let line_typing = match context.type_magic() {
            Some(magic) => Some(LineTyping::charged_to(&self.object, magic)?),
            None => None,
        };
        let mut walker = self.walker(context, line_typing);
        let (first_line_ends, header_reading) = match context.opened_as() {
            OpenedAs::TheKindItIsTypedAs => {
                (FirstLineEnds::AtALineFeed, HeaderReading::WithItsQuirks)
            }
            OpenedAs::AKindItsBeginningShows => {
                (FirstLineEnds::AtAnyLineEnd, HeaderReading::AsMailReadersDo)
            }
        };
        let mut message = match open_message_file(&self.object, first_line_ends, header_reading)? {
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
            context.links_in_mail(),
            match context.opened_as() {
                OpenedAs::TheKindItIsTypedAs => Standing::Part,
                OpenedAs::AKindItsBeginningShows => Standing::OwnTextOfTheObject,
            },
            context.regenerated_reading(),
        )
    }

    fn bytes_of(
        &self,
        output: &Output,
        context: &mut ModuleContext,
    ) -> Result<Produced, ModuleError> {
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
        Ok(Produced::Bytes(production.finished(), written))
    }

    fn holds_blocks_only_mail_opens(
        &self,
        output: &Output,
        decoded: &Rc<dyn ObjectBytes>,
        context: &ModuleContext,
    ) -> Result<bool, InputError> {
        let decoded = Object::kept(Rc::clone(decoded), self.object.work());
        let announces = match output {
            Output::Lines {
                decoding: Decoding::AsWritten,
                ..
            } => false,
            Output::Lines {
                lines,
                decoding: Decoding::QuotedPrintable,
            } => announces_an_encoded_block(
                &self.object,
                &ContentLeft {
                    from: lines.from.position,
                    to: lines.to,
                    decoded: Decoded::QuotedPrintable,
                    ..ContentLeft::the_whole_of(&self.object)
                },
                BlocksSearchedFor::ThoseTheLinesAsWrittenDoNotGive,
            )?,
            _ => announces_an_encoded_block(
                &decoded,
                &ContentLeft::the_whole_of(&decoded),
                BlocksSearchedFor::Any,
            )?,
        };
        Ok(announces
            && message_an_ordinary_reader_opens(&decoded)?.is_none()
            && !self.is_typed_as_mail(&decoded, context)?)
    }

    fn is_typed_as_mail(
        &self,
        decoded: &Object<'_>,
        context: &ModuleContext,
    ) -> Result<bool, InputError> {
        let Some(magic) = context.type_magic() else {
            return Ok(false);
        };
        let first_line = first_line_of(decoded, &ContentLeft::the_whole_of(decoded))?;
        LineTyping::charged_to(&self.object, magic)?.types_as_mail(&self.object, &first_line)
    }
}
