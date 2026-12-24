mod boundaries;
mod header_text;
mod headers;
mod line_decoding;
mod lines;
mod marker_lines;
mod message;
mod message_start;
mod notable_lines;
mod output;
mod similarity;
mod stored;
mod text_lines;
mod typed_bounces;
mod walk;
mod what_is_opened;
mod written_encodings;

use crate::accounts::AccountsForItself;
use crate::charged_list::ChargedItems;

use debar_image::{FoundBy, ObjectKind};

use crate::context::{ModuleContext, OpenedAs};
use crate::limits::Limit;
use crate::mail::headers::HeaderReading;
use crate::mail::lines::Reading;
use crate::mail::message::{FirstLineEnds, MailboxSeparators, Opened, open_message_file};
use crate::mail::message_start::{may_begin_a_message, message_an_ordinary_reader_opens};
use crate::mail::output::{Output, Planned, produce, produced_whole};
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
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(MessageParts {
            object,
            state: State::Unread,
        }))
    }
}

struct MessageParts<'o> {
    object: Object<'o>,
    state: State<'o>,
}

enum State<'o> {
    Unread,
    Yielding {
        outputs: Box<PlannedOutputs>,
        finding: Option<Box<StoredLines<'o>>>,
        limit: Option<Limit>,
    },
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
                    let plan = self.planned(context)?;
                    for limit in plan.iter().flat_map(|plan| &plan.limits_reached_silently) {
                        context.reached_silently(*limit);
                    }
                    self.state = plan_outputs(plan);
                }
                State::Yielding {
                    outputs,
                    finding,
                    limit,
                } => {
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
                        self.state = State::Finished;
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
                    if let Some(bytes) = self.bytes_of(&output, context)? {
                        return Ok(Some(ModuleOutput::Part(Part {
                            bytes,
                            role: PartRole::Child {
                                kind: None,
                                found_by: FoundBy::TheReference,
                            },
                        })));
                    }
                }
                State::Finished => return Ok(None),
            }
        }
    }
}

fn plan_outputs<'o>(plan: Option<Plan>) -> State<'o> {
    let Some(plan) = plan else {
        return State::Finished;
    };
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

impl<'o> MessageParts<'o> {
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
        let deepest = match context.deepest_level() {
            0 => DEEPEST_MIME_NESTING,
            deepest => deepest.min(DEEPEST_MIME_NESTING),
        };
        Walker::new(
            &self.object,
            line_typing,
            context.most_files(),
            deepest,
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
    ) -> Result<Option<PartBytes<'o>>, ModuleError> {
        let mut production = context.produce()?;
        let length = produce(
            &self.object,
            output,
            production.as_mut(),
            context.most_written_before_admission(),
        )?;
        if length == 0 || context.admit_a_part(length).is_err() {
            return Ok(None);
        }
        Ok(Some(PartBytes::Kept(production.finished())))
    }
}
