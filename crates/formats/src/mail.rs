mod boundaries;
mod header_text;
mod headers;
mod line_decoding;
mod lines;
mod message;
mod output;
mod similarity;
mod stored;
mod text_lines;
mod typed_bounces;
mod walk;

use std::collections::VecDeque;

use debar_image::{FoundBy, ObjectKind};

use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::mail::lines::Reading;
use crate::mail::message::{Opened, open_message_file};
use crate::mail::output::{Output, produce};
use crate::mail::stored::StoredLines;
use crate::mail::typed_bounces::LineTyping;
use crate::mail::walk::{Plan, Walker};
use crate::module::{
    FormatModule, ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource, Stage,
};
use crate::object::Object;

pub const DEEPEST_MIME_NESTING: u32 = 64;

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
    state: State,
}

enum State {
    Unread,
    Yielding {
        outputs: VecDeque<Output>,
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
                State::Yielding { outputs, limit } => {
                    let Some(output) = outputs.pop_front() else {
                        if let Some(limit) = limit.take() {
                            context.reached(limit);
                        }
                        self.state = State::Finished;
                        continue;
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

fn plan_outputs(plan: Option<Plan>) -> State {
    let Some(plan) = plan else {
        return State::Finished;
    };
    let mut outputs: VecDeque<Output> = plan.at_once.into();
    if plan.folder_scanned {
        outputs.extend(plan.folder);
    }
    State::Yielding {
        outputs,
        limit: plan.limit,
    }
}

impl<'o> MessageParts<'o> {
    fn planned(&self, context: &ModuleContext) -> Result<Option<Plan>, ModuleError> {
        let line_typing = context.type_magic().map(LineTyping::new);
        let walker = self.walker(context, line_typing.as_ref());
        let mut message = match open_message_file(&self.object)? {
            Opened::Nothing => return Ok(None),
            Opened::Mailbox(separators) => {
                return Ok(Some(walker.walk_mailbox(&separators)?));
            }
            Opened::Message(message) => message,
        };
        let mut uuencoded = Vec::new();
        if let Some(body) = message.body {
            let mut lines = StoredLines::new(&self.object, body, Reading::First);
            while lines.next_line()?.is_some() {}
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
        line_typing: Option<&'w LineTyping<'w>>,
    ) -> Walker<'w, 'o> {
        let deepest = match context.deepest_level() {
            0 => DEEPEST_MIME_NESTING,
            deepest => deepest.min(DEEPEST_MIME_NESTING),
        };
        Walker::new(&self.object, line_typing, context.most_files(), deepest)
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
