use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{ContentOwed, DecodedRun, DecodingEnd, ReadFrom, WhereItLies, everything_in};
use crate::binhex::between_streams::holds_only_blanks_and_notices;
use crate::binhex::characters::{Characters, Colon, HeldText, Reading, Stop};
use crate::binhex::stream_layout::{Checks, Header};
use crate::byte_store::{Production, released_unfinished};
use crate::context::{ModuleContext, PartOutcome};
use crate::limits::Limit;
use crate::module::{
    ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
};
use crate::object::{Object, ReadingCharged};

const DECODED_AT_ONCE: usize = 8192 - 256;
const BLOCK_BYTES: usize = DECODED_AT_ONCE + 255;
const SHORTEST_RESOURCE_FORK_TAKEN: u64 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Header,
    DataFork { left: u64 },
    CheckOfTheDataFork { left: usize },
    ResourceFork { left: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Block {
    ReadThrough,
    Decoded,
    TheLast,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Reading,
    ReadToItsEnd,
    LeftUnread,
    Finished,
}

pub struct StreamAsTheReferenceReads<'o> {
    object: Object<'o>,
    characters: Option<Characters<'o>>,
    starts_at: u64,
    block: Vec<u8>,
    _block_held: Option<ReadingCharged>,
    block_is: Block,
    phase: Phase,
    step: Step,
    checks: Option<Checks>,
    header: Option<Header>,
    run: Option<DecodedRun>,
    production: Option<(ContentOwed, Box<dyn Production>)>,
    awaiting_a_fork: bool,
    leaves_content_out: bool,
}

fn opening(text: &mut HeldText<'_>) -> Result<Option<u64>, InputError> {
    let is_a_line_end = |byte: u8| matches!(byte, b'\r' | b'\n');
    let Some(first_line_ends) = text.position_from(0, is_a_line_end)? else {
        return Ok(None);
    };
    let mut is_a_colon = false;
    let opening = text.position_from(first_line_ends, |byte| {
        is_a_colon = byte == b':';
        !is_a_line_end(byte)
    })?;
    Ok(opening.filter(|_| is_a_colon))
}

impl<'o> StreamAsTheReferenceReads<'o> {
    pub fn opened(object: Object<'o>, context: &mut ModuleContext) -> Result<Self, ModuleError> {
        let mut text = HeldText::of(object.clone());
        let block_bytes = u64::try_from(BLOCK_BYTES).unwrap_or(u64::MAX);
        let with_room = opening(&mut text)?
            .and_then(|opening| Some((opening, context.regenerated_reading_charged(block_bytes)?)));
        let (opening, block_held) = with_room.unzip();
        Ok(Self {
            object,
            characters: opening.map(|at| {
                Characters::from(text, at.saturating_add(1), Reading::AsTheReferenceReads)
            }),
            starts_at: opening.unwrap_or(0),
            block: match block_held {
                Some(_) => Vec::with_capacity(BLOCK_BYTES),
                None => Vec::new(),
            },
            _block_held: block_held,
            block_is: Block::ReadThrough,
            phase: Phase::Header,
            step: match opening {
                Some(_) => Step::Reading,
                None => Step::LeftUnread,
            },
            checks: None,
            header: None,
            run: None,
            production: None,
            awaiting_a_fork: false,
            leaves_content_out: false,
        })
    }

    fn decode_a_block(&mut self) -> Result<Stop, ModuleError> {
        let Some(characters) = &mut self.characters else {
            return Ok(Stop::AtNoCharacter);
        };
        let already = self.block.len();
        let stop = characters.decode_until(&mut self.block, DECODED_AT_ONCE)?;
        if self.header.is_none()
            && let Some(header) = Header::at_the_start_of(&self.block)
        {
            self.header = Some(header);
            self.checks = Some(Checks::of(header));
        }
        if let Some(checks) = &mut self.checks {
            let decoded = self.block.get(already..).unwrap_or_default();
            characters.checked(decoded)?;
            checks.read_on(decoded);
        }
        Ok(stop)
    }

    fn read_on(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if std::mem::take(&mut self.awaiting_a_fork)
            && matches!(context.last_part(), Some(PartOutcome::Refused(_)))
        {
            self.step = Step::LeftUnread;
            return Ok(None);
        }
        if self.block_is == Block::ReadThrough {
            self.block_is = match self.decode_a_block()? {
                Stop::AtNoCharacter | Stop::AtAColon => {
                    self.step = Step::LeftUnread;
                    return Ok(None);
                }
                Stop::AtTheEnd => Block::TheLast,
                Stop::EnoughDecoded => Block::Decoded,
            };
        }
        if self.block.is_empty() {
            if self.block_is == Block::Decoded {
                self.block_is = Block::ReadThrough;
                return Ok(None);
            }
            self.step = Step::ReadToItsEnd;
            self.leaves_content_out = true;
            context.reached_beyond_the_reference(Limit::DamagedStructure);
            return Ok(self.fork_handed_on(DecodingEnd::BeforeIt, context));
        }
        match self.phase {
            Phase::Header => {
                self.read_the_header(context)?;
                Ok(None)
            }
            Phase::DataFork { left } => {
                let left = self.written(left)?;
                self.phase = Phase::DataFork { left };
                if left > 0 {
                    return Ok(None);
                }
                self.phase = Phase::CheckOfTheDataFork { left: 2 };
                Ok(self.fork_handed_on(DecodingEnd::WhereTheFormatEndsIt, context))
            }
            Phase::CheckOfTheDataFork { left } => {
                let resource_fork = self.resource_fork_taken();
                if resource_fork < SHORTEST_RESOURCE_FORK_TAKEN {
                    self.step = Step::ReadToItsEnd;
                    return Ok(None);
                }
                let skipped = left.min(self.block.len());
                self.block.drain(..skipped);
                let left = left.saturating_sub(skipped);
                self.phase = if left == 0 {
                    Phase::ResourceFork {
                        left: resource_fork,
                    }
                } else {
                    Phase::CheckOfTheDataFork { left }
                };
                Ok(None)
            }
            Phase::ResourceFork { left } => {
                if self.production.is_none() {
                    self.production = Some((context.content_owed(), context.produce()?));
                }
                let left = self.written(left)?;
                self.phase = Phase::ResourceFork { left };
                if left > 0 {
                    return Ok(None);
                }
                self.step = Step::ReadToItsEnd;
                Ok(self.fork_handed_on(DecodingEnd::WhereTheFormatEndsIt, context))
            }
        }
    }

    fn resource_fork_taken(&self) -> u64 {
        if self.leaves_content_out {
            return 0;
        }
        self.header
            .map_or(0, |header| u64::from(header.resource_fork))
    }

    fn read_the_header(&mut self, context: &mut ModuleContext) -> Result<(), ModuleError> {
        let Some(header) = self
            .header
            .filter(|header| self.block.len() > header.length)
        else {
            self.step = Step::LeftUnread;
            return Ok(());
        };
        if context
            .admit_a_declared_size(Some(u64::from(header.data_fork)))
            .is_err()
        {
            self.step = Step::LeftUnread;
            return Ok(());
        }
        self.leaves_content_out = context
            .admit_a_declared_size(Some(u64::from(header.resource_fork)))
            .is_err();
        self.block.drain(..header.length);
        self.run = Some(context.decoded_run(header.stream_bytes()));
        self.production = Some((context.content_owed(), context.produce()?));
        self.phase = Phase::DataFork {
            left: u64::from(header.data_fork),
        };
        Ok(())
    }

    fn written(&mut self, left: u64) -> Result<u64, ModuleError> {
        let taken = usize::try_from(left)
            .unwrap_or(usize::MAX)
            .min(self.block.len());
        if let Some((_, production)) = &mut self.production {
            production.write(self.block.get(..taken).unwrap_or_default())?;
        }
        self.block.drain(..taken);
        Ok(left.saturating_sub(u64::try_from(taken).unwrap_or(u64::MAX)))
    }

    fn fork_handed_on(
        &mut self,
        ended: DecodingEnd,
        context: &mut ModuleContext,
    ) -> Option<ModuleOutput<'o>> {
        let (owed, production) = self.production.take()?;
        let (Some(header), Some(run)) = (self.header, &self.run) else {
            return None;
        };
        let length = production.length();
        if length == 0 {
            owed.was_never_of_this_format("a fork of no bytes");
            released_unfinished(production);
            return None;
        }
        if context.admit_a_part(length).is_err() {
            read_again_with_the_whole_file(owed);
            released_unfinished(production);
            self.step = Step::LeftUnread;
            return None;
        }
        let fork = match self.phase {
            Phase::ResourceFork { .. } => header.resource_window(),
            Phase::Header | Phase::DataFork { .. } | Phase::CheckOfTheDataFork { .. } => {
                header.data_window()
            }
        };
        self.awaiting_a_fork = true;
        Some(owed.handed_on_as(Part {
            bytes: PartBytes::Decoded {
                kept: production.finished(),
                from: ReadFrom::ARun {
                    run: run.clone(),
                    window: ObjectWindow {
                        offset: fork.offset,
                        length,
                    },
                },
                ended,
            },
            role: PartRole::Child {
                kind: None,
                found_by: FoundBy::TheReference,
            },
        }))
    }

    fn closed(&mut self) -> Result<Option<Colon>, ModuleError> {
        loop {
            let Some(characters) = &self.characters else {
                return Ok(None);
            };
            if characters.first_colon().is_some() {
                return Ok(characters.first_colon());
            }
            let ended = Colon {
                at: self.object.length(),
                decoded_before: characters.decoded(),
            };
            self.block.clear();
            match self.decode_a_block()? {
                Stop::AtTheEnd if self.block.is_empty() => return Ok(Some(ended)),
                Stop::EnoughDecoded | Stop::AtTheEnd => {}
                Stop::AtAColon | Stop::AtNoCharacter => {
                    return Ok(self.characters.as_ref().and_then(Characters::first_colon));
                }
            }
        }
    }

    fn everything_was_read(&mut self, context: &mut ModuleContext) -> Result<bool, ModuleError> {
        let Some(closed) = self.closed()? else {
            return Ok(false);
        };
        let (Some(header), Some(checks)) = (self.header, &self.checks) else {
            return Ok(false);
        };
        let before = ObjectWindow {
            offset: 0,
            length: self.starts_at,
        };
        let after = ObjectWindow {
            offset: closed.at.saturating_add(1),
            length: self
                .object
                .length()
                .saturating_sub(closed.at.saturating_add(1)),
        };
        if self.leaves_content_out
            || !checks.were_all_reached()
            || closed.decoded_before != header.stream_bytes()
            || !holds_only_blanks_and_notices(&self.object, before)?
            || !holds_only_blanks_and_notices(&self.object, after)?
        {
            return Ok(false);
        }
        if checks.one_failed() {
            context.reached_silently(Limit::DamagedStructure);
        }
        if let Some(accounts) = context.accounts() {
            accounts.scanned_window(before);
            accounts.scanned_window(after);
        }
        if let Some(run) = self.run.take() {
            let data = header.data_window();
            let resource = header.resource_window();
            let beside_the_forks = |offset: u64, end: u64| ObjectWindow {
                offset,
                length: end.saturating_sub(offset),
            };
            run.is_free(
                beside_the_forks(0, data.offset),
                "the header names the forks and their lengths",
            );
            run.is_free(
                beside_the_forks(data.end(), resource.offset),
                "a check of two bytes follows the data fork",
            );
            if resource.length < SHORTEST_RESOURCE_FORK_TAKEN {
                run.is_free(resource, "a fork this short is no object to scan");
            }
            run.is_free(
                beside_the_forks(resource.end(), header.stream_bytes()),
                "a check of two bytes follows the resource fork",
            );
            let mut lies = WhereItLies::noted_in(context.accounts());
            lies.read_on_from(ObjectWindow {
                offset: self.starts_at,
                length: after.offset.saturating_sub(self.starts_at),
            });
            run.was_decoded_from(lies, DecodingEnd::WhereTheFormatEndsIt);
        }
        Ok(true)
    }

    fn read_again_as_the_format_defines(&mut self) -> ModuleOutput<'o> {
        if let (Some(run), Some(header)) = (self.run.take(), self.header) {
            run.is_free(
                ObjectWindow {
                    offset: 0,
                    length: header.stream_bytes(),
                },
                "the whole file is read again as extra content",
            );
        }
        let whole = everything_in(&self.object);
        ModuleOutput::Part(Part {
            bytes: PartBytes::Window {
                offset: whole.offset,
                length: whole.length,
            },
            role: PartRole::Child {
                kind: Some(ObjectKind::BinHex),
                found_by: FoundBy::DebarAlone,
            },
        })
    }
}

impl<'o> PartSource<'o> for StreamAsTheReferenceReads<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            let output = match self.step {
                Step::Reading => self.read_on(context)?,
                Step::ReadToItsEnd | Step::LeftUnread => {
                    if let Some((owed, production)) = self.production.take() {
                        read_again_with_the_whole_file(owed);
                        released_unfinished(production);
                    }
                    let is_left_unread = self.step == Step::LeftUnread
                        || matches!(context.last_part(), Some(PartOutcome::Refused(_)));
                    self.step = Step::Finished;
                    if !context.content_the_reference_passes_over_is_scanned()
                        || !is_left_unread && self.everything_was_read(context)?
                    {
                        return Ok(None);
                    }
                    Some(self.read_again_as_the_format_defines())
                }
                Step::Finished => return Ok(None),
            };
            if output.is_some() {
                return Ok(output);
            }
        }
    }
}

fn read_again_with_the_whole_file(owed: ContentOwed) {
    owed.was_never_of_this_format("a fork read again with the whole file");
}
