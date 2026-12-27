mod embedded_objects;
mod end;
mod groups;
mod package;
mod stored_native;
mod tokens;

use debar_image::{EngineFeature, FoundBy, ObjectKind};
use debar_matching::{RichTextWork, SetupWork};
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::AccountsForItself;
use crate::context::ModuleContext;
use crate::facts::{Fact, LeftByASwitch, Unsupported};
use crate::formats::Format;
use crate::held_bytes::GrowingRoom;
use crate::limits::Limit;
use crate::module::{
    FeatureSwitch, FormatModule, ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource,
    Stage,
};
use crate::object::Object;
use crate::ole1_package::whole_blocks_of;
use crate::rtf::embedded_objects::{FinishedObject, NativeKind, ObjectClass, Progress};
use crate::rtf::groups::{AfterTheClose, GroupRefused, Groups, PausedObject};
use crate::rtf::package::{PackagedFile, packaged_file};
use crate::rtf::stored_native::{ChildBytes, ProductionBudget, StoredNative};
use crate::rtf::tokens::{Token, Tokeniser, WINDOW_BYTES};
use crate::where_it_ends::WhereItEnds;

pub struct RtfDocuments;

pub static RTF_DOCUMENTS: RtfDocuments = RtfDocuments;

pub const FORMAT: Format = Format {
    name: "rtf",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&RTF_DOCUMENTS],
    ends: WhereItEnds::WhereItsStructureEnds(end::end_of_a_document),
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::RichText];
const RTF_SIGNATURE: &[u8; 4] = b"{\\rt";
pub const DEFAULT_DEEPEST_RTF_OBJECT_DATA: u64 = 65_536;

impl FormatModule for RtfDocuments {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet { listed_as: "RTF" }
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        Some(FeatureSwitch {
            feature: EngineFeature::DocumentRtf,
            left_unopened_when_off: rtf_document_left_unopened,
        })
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let signed = signed(&object)?;
        let mut objects = EmbeddedObjectsOfAnRtf::new(object, context);
        if !signed {
            objects.step = Step::Finished;
        }
        Ok(Box::new(objects))
    }
}

struct EmbeddedObjectsOfAnRtf<'o> {
    source: Object<'o>,
    room_for_the_window: GrowingRoom,
    window: Vec<u8>,
    window_start: u64,
    read_in_window: usize,
    tokeniser: Tokeniser,
    groups: Groups,
    decoded_run: Vec<u8>,
    taken_from_run: usize,
    budget: ProductionBudget,
    step: Step,
    content_outside_object_data: ContentOutsideObjectData,
    reading_ended_by_a_limit: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContentOutsideObjectData {
    NotSeen,
    ToReport,
    Reported,
}

enum NextWindow {
    Read,
    NothingLeft,
    DoesNotFit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Reading,
    FinishingPausedObjects,
    Finished,
}

impl<'o> PartSource<'o> for EmbeddedObjectsOfAnRtf<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        context.keep_beyond_a_handed_on_part(0);
        loop {
            if self.content_outside_object_data == ContentOutsideObjectData::ToReport {
                self.content_outside_object_data = ContentOutsideObjectData::Reported;
                return Ok(Some(ModuleOutput::Fact(Fact::Unsupported(
                    Unsupported::RtfContentOutsideObjectData,
                ))));
            }
            let finished = match self.step {
                Step::Reading => self.read_on(context)?,
                Step::FinishingPausedObjects => self.finish_a_paused_object(),
                Step::Finished => return Ok(None),
            };
            let Some(finished) = finished else {
                continue;
            };
            match self.outcome_of(finished, context)? {
                ObjectOutcome::Child {
                    bytes,
                    kept_beyond_the_window,
                } => {
                    self.groups.close_the_open_production();
                    context.keep_beyond_a_handed_on_part(kept_beyond_the_window);
                    return Ok(Some(ModuleOutput::Part(Part {
                        bytes,
                        role: PartRole::Child {
                            kind: None,
                            found_by: FoundBy::TheReference,
                        },
                    })));
                }
                ObjectOutcome::NothingInIt => {}
                ObjectOutcome::NoPackagedFile => context.reached_silently(Limit::DamagedStructure),
                ObjectOutcome::PackagedFileBeyondWhatIsKept { cut_by } => {
                    context.reached_silently(cut_by);
                }
                ObjectOutcome::NotWhollyKept { length } => {
                    context.charge_noting_any_refusal(length);
                }
            }
        }
    }
}

impl<'o> EmbeddedObjectsOfAnRtf<'o> {
    fn new(source: Object<'o>, context: &ModuleContext) -> Self {
        let tokeniser = Tokeniser::paid_through(source.work());
        Self {
            source,
            room_for_the_window: context.regenerated_reading().growing_room(),
            window: Vec::new(),
            window_start: 0,
            read_in_window: 0,
            tokeniser,
            groups: Groups::within(context.regenerated_reading()),
            decoded_run: Vec::new(),
            taken_from_run: 0,
            budget: ProductionBudget::default(),
            step: Step::Reading,
            content_outside_object_data: ContentOutsideObjectData::NotSeen,
            reading_ended_by_a_limit: false,
        }
    }

    fn read_on(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<FinishedObject>, ModuleError> {
        loop {
            if let Some(finished) = self.take_from_the_decoded_run(context)? {
                return Ok(Some(finished));
            }
            if self.read_in_window == self.window.len() {
                match self.next_window()? {
                    NextWindow::Read => {}
                    NextWindow::NothingLeft => {
                        self.step = Step::FinishingPausedObjects;
                        return Ok(self.groups.finish_the_current_object());
                    }
                    NextWindow::DoesNotFit => {
                        return Ok(self.ended_by(Limit::RegeneratedReadingMemory, context));
                    }
                }
            }
            let Some(token) = self
                .tokeniser
                .next_token(&self.window, &mut self.read_in_window)?
            else {
                continue;
            };
            if token == Token::GroupOpened
                && let Err(limit) = self.open_a_group(context)?
            {
                return Ok(self.ended_by(limit, context));
            }
            if let Some(finished) = self.follow(token, context)? {
                return Ok(Some(finished));
            }
        }
    }

    fn ended_by(&mut self, limit: Limit, context: &mut ModuleContext) -> Option<FinishedObject> {
        context.reached_silently(limit);
        self.reading_ended_by_a_limit = true;
        self.step = Step::FinishingPausedObjects;
        self.groups.finish_the_current_object()
    }

    fn holds_a_window_of(&mut self, length: usize) -> bool {
        if length <= self.window.capacity() {
            return true;
        }
        let most_decoded = (length / 2).saturating_add(1);
        if !self
            .room_for_the_window
            .grown_by(u64::try_from(length.saturating_add(most_decoded)).unwrap_or(u64::MAX))
        {
            return false;
        }
        self.window.reserve_exact(length);
        self.decoded_run.reserve_exact(most_decoded);
        true
    }

    fn next_window(&mut self) -> Result<NextWindow, ModuleError> {
        let next_start = self.window_start.saturating_add(self.window.length());
        let left = self.source_length().saturating_sub(next_start);
        if left == 0 {
            return Ok(NextWindow::NothingLeft);
        }
        let length = usize::try_from(left)
            .unwrap_or(WINDOW_BYTES)
            .min(WINDOW_BYTES);
        if !self.holds_a_window_of(length) {
            return Ok(NextWindow::DoesNotFit);
        }
        self.window.resize(length, 0);
        self.source.read_at(next_start, &mut self.window)?;
        self.window_start = next_start;
        self.read_in_window = 0;
        Ok(NextWindow::Read)
    }

    fn source_length(&self) -> u64 {
        self.source.length()
    }

    fn open_a_group(&mut self, context: &ModuleContext) -> Result<Result<(), Limit>, InputError> {
        if self.groups.opening_a_group_keeps_a_record() {
            self.source
                .work()
                .charge_setup_within_the_budget(SetupWork::RichText(RichTextWork::GroupKeptOpen))?;
        }
        Ok(self.opened_a_paid_group(context))
    }

    fn opened_a_paid_group(&mut self, context: &ModuleContext) -> Result<(), Limit> {
        self.groups
            .open_a_group(context.deepest_rtf_object_data())
            .map_err(|refused| match refused {
                GroupRefused::TooManyInsideObjectData => Limit::RtfObjectDataDepth,
                GroupRefused::ItsRecordDoesNotFit => Limit::RegeneratedReadingMemory,
            })
    }

    fn follow(
        &mut self,
        token: Token,
        context: &mut ModuleContext,
    ) -> Result<Option<FinishedObject>, ModuleError> {
        match token {
            Token::GroupOpened => Ok(None),
            Token::ControlWordDropped => {
                context.reached_silently(Limit::DamagedStructure);
                Ok(None)
            }
            Token::DestinationLeftUnextracted => {
                self.note_content_outside_object_data(context);
                Ok(None)
            }
            Token::GroupClosed => Ok(match self.groups.close_a_group() {
                AfterTheClose::Finished(finished) => Some(finished),
                AfterTheClose::NothingFinished => None,
            }),
            Token::ObjectWord => Ok(self.groups.object_word()),
            Token::ObjectDataWord => {
                if !self.groups.object_data_words_start_object_data() {
                    self.note_content_outside_object_data(context);
                }
                Ok(self.groups.object_data_word())
            }
            Token::Text { start, end } => {
                let Some(objects) = self.groups.object_data_being_read() else {
                    return Ok(None);
                };
                let run = self.window.get(start..end).unwrap_or_default();
                self.source
                    .work()
                    .charge_setup_within_the_budget(SetupWork::RichText(
                        RichTextWork::ObjectData { bytes: run.len() },
                    ))?;
                objects.decode_run(run, &mut self.decoded_run);
                self.taken_from_run = 0;
                self.source.charge_decoded(self.decoded_run.len())?;
                Ok(None)
            }
        }
    }

    fn note_content_outside_object_data(&mut self, context: &ModuleContext) {
        let wanted = context.records_wanted() || context.facts_wanted();
        if wanted
            && !self.groups.inside_object_data()
            && self.content_outside_object_data == ContentOutsideObjectData::NotSeen
        {
            self.content_outside_object_data = ContentOutsideObjectData::ToReport;
        }
    }

    fn take_from_the_decoded_run(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<FinishedObject>, ModuleError> {
        if self.taken_from_run == self.decoded_run.len() {
            return Ok(None);
        }
        let (objects, open_production) = self
            .groups
            .object_data_being_read_beside_the_open_production();
        let Some(objects) = objects else {
            self.taken_from_run = self.decoded_run.len();
            return Ok(None);
        };
        let progress = objects.take(
            &self.decoded_run,
            &mut self.taken_from_run,
            &mut self.budget.writer(context, open_production),
        )?;
        self.groups.note_the_open_production();
        Ok(match progress {
            Progress::Finished(finished) => Some(finished),
            Progress::RunUsedUp => None,
        })
    }

    fn finish_a_paused_object(&mut self) -> Option<FinishedObject> {
        match self.groups.finish_the_innermost_paused_object() {
            PausedObject::Finished(finished) => Some(finished),
            PausedObject::NothingFinished => None,
            PausedObject::NoneLeft => {
                self.step = Step::Finished;
                None
            }
        }
    }

    fn outcome_of(
        &mut self,
        finished: FinishedObject,
        context: &mut ModuleContext,
    ) -> Result<ObjectOutcome<'o>, ModuleError> {
        self.source
            .work()
            .charge_setup_within_the_budget(SetupWork::RichText(RichTextWork::ObjectEnded))?;
        let native = finished.native;
        self.budget.released(native.held(), context);
        let written = native.written();
        if written < u64::from(finished.declared) && !self.reading_ended_by_a_limit {
            context.reached_silently(Limit::DamagedStructure);
        }
        let (start, length) = match finished.kind {
            NativeKind::Absent => return Ok(ObjectOutcome::NothingInIt),
            NativeKind::Compound => (0, written),
            NativeKind::Packaged(class) => {
                match class {
                    ObjectClass::Package => {}
                    ObjectClass::Other => context.reached_silently(Limit::NotBuilt),
                }
                match self.packaged_range(&native, finished.declared, context)? {
                    Ok(range) => range,
                    Err(outcome) => return Ok(outcome),
                }
            }
        };
        Ok(match native.child(start, length) {
            ChildBytes::Kept {
                bytes,
                kept_beyond_the_window,
            } => ObjectOutcome::Child {
                bytes: PartBytes::Kept(bytes),
                kept_beyond_the_window,
            },
            ChildBytes::Empty => ObjectOutcome::NothingInIt,
            ChildBytes::NotKept { length } => ObjectOutcome::NotWhollyKept { length },
        })
    }

    fn packaged_range(
        &self,
        native: &StoredNative,
        declared: u32,
        context: &mut ModuleContext,
    ) -> Result<Result<(u64, u64), ObjectOutcome<'o>>, ModuleError> {
        let written = native.written();
        if written < u64::from(declared) {
            return Ok(Ok((0, in_whole_blocks(written, context))));
        }
        Ok(match packaged_file(&native.kept_bytes(), &self.source)? {
            PackagedFile::At {
                start,
                declared_length,
            } => {
                let there = written.saturating_sub(start);
                let length = if declared_length <= there {
                    declared_length
                } else {
                    context.reached_silently(Limit::DamagedStructure);
                    in_whole_blocks(there, context)
                };
                Ok((start, length))
            }
            PackagedFile::Absent => Err(ObjectOutcome::NoPackagedFile),
            PackagedFile::BeyondWhatIsKept => match native.cut_by() {
                Some(cut_by) => Err(ObjectOutcome::PackagedFileBeyondWhatIsKept { cut_by }),
                None => Err(ObjectOutcome::NoPackagedFile),
            },
        })
    }
}

enum ObjectOutcome<'o> {
    Child {
        bytes: PartBytes<'o>,
        kept_beyond_the_window: u64,
    },
    NothingInIt,
    NoPackagedFile,
    PackagedFileBeyondWhatIsKept {
        cut_by: Limit,
    },
    NotWhollyKept {
        length: u64,
    },
}

fn rtf_document_left_unopened(object: &Object<'_>) -> Result<Option<LeftByASwitch>, InputError> {
    Ok(signed(object)?.then_some(LeftByASwitch::RtfDocument))
}

fn signed(object: &Object<'_>) -> Result<bool, InputError> {
    let mut start = [0u8; RTF_SIGNATURE.len()];
    if object.length() < start.length() {
        return Ok(false);
    }
    object.read_at(0, &mut start)?;
    Ok(start == *RTF_SIGNATURE)
}

fn in_whole_blocks(bytes: u64, context: &mut ModuleContext) -> u64 {
    let whole_blocks = whole_blocks_of(bytes);
    if whole_blocks < bytes {
        context.reached_silently(Limit::DamagedStructure);
    }
    whole_blocks
}
