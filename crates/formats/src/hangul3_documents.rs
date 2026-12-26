mod information_blocks;
mod paragraphs;
mod reading_ahead;

use std::collections::VecDeque;
use std::rc::Rc;

use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{
    Accounts, AccountsForItself, AfterTheWindow, BytesInUse, DecodedRun, DecodingEnd, ReadFrom,
    StatesBytesInUse, WhereItLies,
};
use crate::byte_store::released_unfinished;
use crate::context::ModuleContext;
use crate::facts::{EncryptedContent, Fact};
use crate::formats::Format;
use crate::hangul3_documents::information_blocks::{
    Block, BlocksBehindTheText, InformationBlocks, Links,
};
use crate::hangul3_documents::paragraphs::{Found, Paragraphs};
use crate::hangul3_documents::reading_ahead::ReadingAhead;
use crate::kept_window::KeptWindow;
use crate::limits::{Extent, Limit};
use crate::module::{
    FormatModule, ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
    Stage,
};
use crate::object::Object;
use crate::raw_deflate_stream::{self, AfterTheStep, StopsAt};
use crate::where_it_ends::WhereItEnds;

pub struct Hangul3Documents;

pub static HANGUL_3_DOCUMENTS: Hangul3Documents = Hangul3Documents;

pub const FORMAT: Format = Format {
    name: "hangul3_documents",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&HANGUL_3_DOCUMENTS],
    ends: WhereItEnds::ItsModuleReadsOrNamesWhatFollows,
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::Hangul3];
const IDENTITY_BYTES: u64 = 30;
const DOCUMENT_INFORMATION_BYTES: usize = 128;
const HEADERS_END_AT: u64 = 1166;
const PASSWORD_AT: usize = 96;
const COMPRESSED_AT: usize = 124;
const FIRST_BLOCK_LENGTH_AT: usize = 126;
const CHECKSUM_AND_LENGTH_BYTES: u64 = 8;
const LENGTH_BEHIND_THE_CHECKSUM: u64 = 4;

impl FormatModule for Hangul3Documents {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsPartsAndItsBytesInUse(self)
    }

    fn open<'o>(
        &self,
        file: Object<'o>,
        _: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(DocumentParts {
            file,
            step: Step::Headers,
            pending: VecDeque::new(),
        }))
    }
}

impl StatesBytesInUse for Hangul3Documents {
    fn bytes_in_use(
        &self,
        file: &Object<'_>,
        _: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        each(onward_from(IDENTITY_BYTES, file.length()));
        Ok(BytesInUse::Stated)
    }
}

const fn onward_from(offset: u64, end: u64) -> ObjectWindow {
    ObjectWindow {
        offset,
        length: end.saturating_sub(offset),
    }
}

fn read_otherwise(
    blocks: &InformationBlocks,
    context: &ModuleContext,
) -> Option<InformationBlocks> {
    context
        .beyond_the_reference()
        .and_then(|_| blocks.the_reference_reads_otherwise())
}

struct DocumentParts<'o> {
    file: Object<'o>,
    step: Step<'o>,
    pending: VecDeque<ModuleOutput<'o>>,
}

enum Step<'o> {
    Headers,
    Body(BodyStated),
    Paragraphs(Body<'o>, Paragraphs),
    Blocks(Body<'o>, InformationBlocks),
    Links(Body<'o>, InformationBlocks, Links),
    BehindTheText(Body<'o>, BlocksBehindTheText),
    BehindTheBody(BehindTheBody<'o>, BlocksBehindTheText),
    Finished,
}

struct BehindTheBody<'o> {
    starts_at: u64,
    reading: ReadingAhead<'o>,
}

struct BodyStated {
    starts_at: u64,
    compressed: bool,
}

struct Body<'o> {
    bytes: BodyBytes,
    reading: ReadingAhead<'o>,
    whole_still_to_hand_on: bool,
    read_by_the_reference: bool,
    scanned_up_to: Option<u64>,
}

impl Body<'_> {
    fn passed_over_before(&mut self, scanned: ObjectWindow) -> Option<ObjectWindow> {
        let up_to = self.scanned_up_to.as_mut()?;
        let passed_over = onward_from(*up_to, scanned.offset);
        *up_to = scanned.end().max(*up_to);
        (passed_over.length > 0).then_some(passed_over)
    }
}

enum BodyBytes {
    InTheFile {
        starts_at: u64,
    },
    Inflated {
        kept: Rc<dyn ObjectBytes>,
        run: DecodedRun,
        ended: DecodingEnd,
        ends_at: u64,
    },
}

impl BodyBytes {
    fn part<'o>(&self, window: ObjectWindow) -> Option<PartBytes<'o>> {
        Some(match self {
            Self::InTheFile { starts_at } => PartBytes::Window {
                offset: starts_at.saturating_add(window.offset),
                length: window.length,
            },
            Self::Inflated {
                kept, run, ended, ..
            } => PartBytes::Decoded {
                kept: Rc::new(KeptWindow::of(kept, window.offset, window.length)?),
                from: ReadFrom::ARun {
                    run: run.clone(),
                    window,
                },
                ended: *ended,
            },
        })
    }
}

impl Body<'_> {
    fn whole(&self) -> ObjectWindow {
        onward_from(0, self.reading.length())
    }
}

impl<'o> PartSource<'o> for DocumentParts<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            if let Some(output) = self.pending.pop_front() {
                return Ok(Some(output));
            }
            self.step = match std::mem::replace(&mut self.step, Step::Finished) {
                Step::Headers => self.headers(context)?,
                Step::Body(stated) => self.body(&stated, context)?,
                Step::Paragraphs(body, paragraphs) => self.paragraphs(body, paragraphs, context)?,
                Step::Blocks(body, blocks) => self.blocks(body, blocks, context)?,
                Step::Links(mut body, blocks, mut links) => match links.next() {
                    Some(link) => {
                        let found_by = blocks.found_by(FoundBy::TheReference);
                        self.hand_on_what_is_passed_over_before(link, &mut body, context);
                        self.hand_on_from_the_body(&body, link, found_by, context);
                        Step::Links(body, blocks, links)
                    }
                    None => Step::Blocks(body, blocks),
                },
                Step::BehindTheText(body, blocks) => self.behind_the_text(body, blocks, context)?,
                Step::BehindTheBody(mut behind, mut blocks) => {
                    let Some(block) = blocks.next_found(&mut behind.reading)? else {
                        Self::name_what_is_no_block(&mut behind.reading, &blocks, context)?;
                        return Ok(None);
                    };
                    self.hand_on_as_extra(
                        ObjectWindow {
                            offset: behind.starts_at.saturating_add(block.offset),
                            length: block.length,
                        },
                        context,
                    );
                    Step::BehindTheBody(behind, blocks)
                }
                Step::Finished => return Ok(None),
            };
        }
    }
}

impl<'o> DocumentParts<'o> {
    fn hand_on(&mut self, bytes: PartBytes<'o>, found_by: FoundBy, context: &ModuleContext) {
        let wanted = found_by == FoundBy::TheReference
            || context.content_the_reference_passes_over_is_scanned();
        if wanted && bytes.length() > 0 {
            let role = PartRole::Child {
                kind: None,
                found_by,
            };
            self.pending
                .push_back(context.content_owed().handed_on_as(Part { bytes, role }));
        }
    }

    fn hand_on_as_extra(&mut self, window: ObjectWindow, context: &ModuleContext) {
        let ObjectWindow { offset, length } = window;
        self.hand_on(
            PartBytes::Window { offset, length },
            FoundBy::DebarAlone,
            context,
        );
    }

    fn hand_on_from_the_body(
        &mut self,
        body: &Body<'_>,
        window: ObjectWindow,
        found_by: FoundBy,
        context: &ModuleContext,
    ) {
        let found_by = if body.read_by_the_reference {
            found_by
        } else {
            FoundBy::DebarAlone
        };
        if let Some(bytes) = body.bytes.part(window) {
            self.hand_on(bytes, found_by, context);
        }
    }

    fn headers(&mut self, context: &mut ModuleContext) -> Result<Step<'o>, ModuleError> {
        let file_end = self.file.length();
        if file_end <= HEADERS_END_AT {
            context.reached_silently(Limit::DamagedStructure);
            self.hand_on_as_extra(onward_from(IDENTITY_BYTES, file_end), context);
            return Ok(Step::Finished);
        }
        self.hand_on_as_extra(onward_from(IDENTITY_BYTES, HEADERS_END_AT), context);
        let mut information = [0u8; DOCUMENT_INFORMATION_BYTES];
        self.file.read_at(IDENTITY_BYTES, &mut information)?;
        let u16_at = |at: usize| {
            information
                .get(at..)
                .and_then(<[u8]>::first_chunk)
                .map_or(0, |bytes| u16::from_le_bytes(*bytes))
        };
        if u16_at(PASSWORD_AT) != 0 {
            if context.records_wanted() || context.facts_wanted() {
                self.pending.push_back(ModuleOutput::Fact(Fact::Encrypted {
                    content: EncryptedContent::Document,
                    decryptable: false,
                }));
            }
            return Ok(Step::Finished);
        }
        let starts_at = HEADERS_END_AT.saturating_add(u64::from(u16_at(FIRST_BLOCK_LENGTH_AT)));
        self.hand_on_as_extra(
            onward_from(HEADERS_END_AT, starts_at.min(file_end)),
            context,
        );
        if starts_at >= file_end {
            context.reached_silently(Limit::DamagedStructure);
            return Ok(Step::Finished);
        }
        Ok(Step::Body(BodyStated {
            starts_at,
            compressed: information
                .get(COMPRESSED_AT)
                .is_some_and(|flag| *flag != 0),
        }))
    }

    fn body(
        &mut self,
        stated: &BodyStated,
        context: &mut ModuleContext,
    ) -> Result<Step<'o>, ModuleError> {
        let starts_at = stated.starts_at;
        let Some(source) = self.file.onward_from(starts_at) else {
            return Ok(Step::Finished);
        };
        let body = if stated.compressed {
            self.inflated(starts_at, &source, context)?
        } else {
            Some(Body {
                bytes: BodyBytes::InTheFile { starts_at },
                reading: ReadingAhead::of(source),
                whole_still_to_hand_on: true,
                read_by_the_reference: true,
                scanned_up_to: None,
            })
        };
        let Some(mut body) = body else {
            return Ok(Step::Finished);
        };
        match Paragraphs::after_the_fonts_and_styles(&mut body.reading)? {
            Some(paragraphs) => Ok(Step::Paragraphs(body, paragraphs)),
            None => self.not_as_the_format_says(&body, context),
        }
    }

    fn inflated(
        &mut self,
        starts_at: u64,
        compressed: &Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<Body<'o>>, ModuleError> {
        let left = context.scan_bytes_left();
        let cut = match (context.largest_file(), left) {
            (Some(largest), Some(left)) => Some(largest.min(left)),
            (largest, left) => largest.or(left),
        };
        let mut production = context.produce()?;
        let stops_at = if context.beyond_the_reference().is_some() {
            StopsAt::TheEndOfWhatWasRead
        } else {
            StopsAt::TheLastByteRead
        };
        let inflated = raw_deflate_stream::inflate(compressed, stops_at, cut, production.as_mut())?;
        let read = ObjectWindow {
            offset: starts_at,
            length: inflated.read,
        };
        let ends_as_stated = match (&inflated.extent, inflated.ended) {
            (
                Extent::Cut {
                    dropped_bytes_end_at,
                },
                _,
            ) => {
                context.reached(if left.is_some_and(|left| *dropped_bytes_end_at > left) {
                    Limit::LargestScan
                } else {
                    Limit::LargestFile
                });
                true
            }
            (Extent::Whole, AfterTheStep::Ended | AfterTheStep::More) => inflated.produced > 0,
            (Extent::Whole, AfterTheStep::CutShort | AfterTheStep::Damaged) => false,
        };
        if !ends_as_stated {
            context.reached_silently(Limit::DamagedStructure);
        }
        if inflated.produced == 0 {
            released_unfinished(production);
            let owed = context.content_owed();
            context
                .left_out_under(Limit::DamagedStructure)
                .settles(owed);
            self.hand_on_as_extra(onward_from(starts_at, self.file.length()), context);
            return Ok(None);
        }
        let read_by_the_reference = matches!(
            (&inflated.extent, inflated.ended),
            (
                Extent::Whole,
                AfterTheStep::Ended | AfterTheStep::More | AfterTheStep::CutShort
            )
        );
        let ended = if ends_as_stated {
            DecodingEnd::WhereTheFormatEndsIt
        } else {
            DecodingEnd::BeforeIt
        };
        let kept = production.finished();
        let run = context.decoded_run(inflated.produced);
        let mut lies = WhereItLies::noted_in(context.accounts());
        lies.read_on_from(read);
        run.was_decoded_from(lies, ended);
        let body = Body {
            reading: ReadingAhead::of(Object::kept(Rc::clone(&kept), context.work())),
            bytes: BodyBytes::Inflated {
                kept,
                run,
                ended,
                ends_at: read.end(),
            },
            whole_still_to_hand_on: read_by_the_reference,
            read_by_the_reference,
            scanned_up_to: None,
        };
        if let Some(whole) = body
            .bytes
            .part(body.whole())
            .filter(|_| !read_by_the_reference)
        {
            self.hand_on(whole, FoundBy::TheReference, context);
        }
        Ok(Some(body))
    }

    fn paragraphs(
        &mut self,
        mut body: Body<'o>,
        mut paragraphs: Paragraphs,
        context: &mut ModuleContext,
    ) -> Result<Step<'o>, ModuleError> {
        match paragraphs.next_found(&mut body.reading)? {
            Found::Data(data) => {
                self.hand_on_from_the_body(&body, data, FoundBy::DebarAlone, context);
                Ok(Step::Paragraphs(body, paragraphs))
            }
            Found::TheEnd { at } => {
                if !paragraphs.are_as_stated() && context.beyond_the_reference().is_some() {
                    context.reached_silently(Limit::DamagedStructure);
                }
                let blocks = InformationBlocks::as_the_reference_reads_them(at);
                Ok(Step::Blocks(body, blocks))
            }
            Found::NotAsTheFormatSays => self.not_as_the_format_says(&body, context),
        }
    }

    fn blocks(
        &mut self,
        mut body: Body<'o>,
        mut blocks: InformationBlocks,
        context: &mut ModuleContext,
    ) -> Result<Step<'o>, ModuleError> {
        match blocks.next_found(&mut body.reading)? {
            Block::Data(data, found_by) => {
                let found_by = blocks.found_by(found_by);
                self.hand_on_what_is_passed_over_before(data, &mut body, context);
                self.hand_on_from_the_body(&body, data, found_by, context);
                Ok(Step::Blocks(body, blocks))
            }
            Block::Links(links) => Ok(Step::Links(body, blocks, links)),
            Block::ScannedByTheReference { data, alike } => {
                self.hand_on_what_is_passed_over_before(data, &mut body, context);
                if !alike {
                    context.reached_silently(Limit::DamagedStructure);
                }
                Ok(Step::Blocks(body, blocks))
            }
            Block::TheEnd { at } => {
                if body.whole_still_to_hand_on {
                    self.hand_on_from_the_body(
                        &body,
                        onward_from(0, at),
                        FoundBy::TheReference,
                        context,
                    );
                    body.scanned_up_to = Some(at);
                    body.whole_still_to_hand_on = false;
                }
                if let Some(as_the_format_states) = read_otherwise(&blocks, context) {
                    return Ok(Step::Blocks(body, as_the_format_states));
                }
                self.hand_on_what_is_left(&mut body, context);
                Ok(Step::BehindTheText(body, BlocksBehindTheText::from(at)))
            }
            Block::NotAsTheFormatSays => {
                let Some(as_the_format_states) = read_otherwise(&blocks, context) else {
                    self.hand_on_what_is_left(&mut body, context);
                    return self.not_as_the_format_says(&body, context);
                };
                if std::mem::take(&mut body.whole_still_to_hand_on) {
                    let whole = body.whole();
                    self.hand_on_from_the_body(&body, whole, FoundBy::DebarAlone, context);
                }
                Ok(Step::Blocks(body, as_the_format_states))
            }
        }
    }

    fn hand_on_what_is_left(&mut self, body: &mut Body<'o>, context: &ModuleContext) {
        let the_end = onward_from(body.reading.length(), body.reading.length());
        self.hand_on_what_is_passed_over_before(the_end, body, context);
    }

    fn hand_on_what_is_passed_over_before(
        &mut self,
        scanned: ObjectWindow,
        body: &mut Body<'o>,
        context: &ModuleContext,
    ) {
        if let Some(passed_over) = body.passed_over_before(scanned) {
            self.hand_on_from_the_body(body, passed_over, FoundBy::DebarAlone, context);
        }
    }

    fn behind_the_text(
        &mut self,
        mut body: Body<'o>,
        mut blocks: BlocksBehindTheText,
        context: &mut ModuleContext,
    ) -> Result<Step<'o>, ModuleError> {
        if let Some(block) = blocks.next_found(&mut body.reading)? {
            self.hand_on_from_the_body(&body, block, FoundBy::DebarAlone, context);
            return Ok(Step::BehindTheText(body, blocks));
        }
        Self::name_what_is_no_block(&mut body.reading, &blocks, context)?;
        self.behind_the_body(&body, context)
    }

    fn name_what_is_no_block(
        reading: &mut ReadingAhead<'o>,
        blocks: &BlocksBehindTheText,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        if context.beyond_the_reference().is_some() && !blocks.leave_nothing_unread(reading)? {
            context.reached_silently(Limit::DamagedStructure);
        }
        Ok(())
    }

    fn not_as_the_format_says(
        &mut self,
        body: &Body<'o>,
        context: &mut ModuleContext,
    ) -> Result<Step<'o>, ModuleError> {
        context.reached_silently(Limit::DamagedStructure);
        if body.whole_still_to_hand_on {
            self.hand_on_from_the_body(body, body.whole(), FoundBy::DebarAlone, context);
        }
        self.behind_the_body(body, context)
    }

    fn behind_the_body(
        &mut self,
        body: &Body<'o>,
        context: &ModuleContext,
    ) -> Result<Step<'o>, ModuleError> {
        let BodyBytes::Inflated { kept, ends_at, .. } = &body.bytes else {
            return Ok(Step::Finished);
        };
        let Some(behind) = self.file.onward_from(*ends_at) else {
            return Ok(Step::Finished);
        };
        self.hand_on_as_extra(onward_from(*ends_at, self.file.length()), context);
        let mut reading = ReadingAhead::of(behind);
        let states_the_length = reading
            .u32_at(LENGTH_BEHIND_THE_CHECKSUM)?
            .is_some_and(|stated| u64::from(stated) == kept.length() & u64::from(u32::MAX));
        let at = if states_the_length {
            CHECKSUM_AND_LENGTH_BYTES
        } else {
            0
        };
        Ok(Step::BehindTheBody(
            BehindTheBody {
                starts_at: *ends_at,
                reading,
            },
            BlocksBehindTheText::from(at),
        ))
    }
}
