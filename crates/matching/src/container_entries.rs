use std::fmt;

use debar_image::{
    AutomatonMalformed, ContainerSignatureRecord, EntryNameAutomaton, EntryNameExpression, Image,
    ImageError, InPlaceAutomaton, Indicator, KindCondition, ObjectKind, automaton_in_place,
    compile_text_for_one_search,
};
use debar_platform::input::InputError;
use regex_automata::Anchored;
use zerocopy::IntoBytes;

use crate::expression_search::{
    ExpressionSearchFailure, HeldSubject, matches_in_place, matches_lazily,
};
use crate::held_lists::{HELD_BESIDE_EACH_ALLOCATION, ROOM_A_GROWN_LIST_TAKES};
use crate::pattern_scan::PatternDetection;
use crate::plug_in_matching::aligned_copy;
use crate::searched_work::SearchedWork;
use crate::work_meter::{EntryWork, ExpressionWork, WorkMeter};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContainerEntry<'e> {
    pub container: ObjectKind,
    pub container_size: u64,
    pub name: Option<&'e [u8]>,
    pub compressed_size: u64,
    pub real_size: u64,
    pub encrypted: bool,
    pub position: u64,
    pub stated_check: Option<u32>,
}

#[derive(Debug)]
pub enum ContainerEntryError {
    Image(ImageError),
    EntryNameExpression,
    Input(InputError),
}

impl fmt::Display for ContainerEntryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Image(error) => write!(formatter, "{error}"),
            Self::Input(error) => write!(formatter, "{error}"),
            Self::EntryNameExpression => {
                formatter.write_str("a container signature's entry name expression is malformed")
            }
        }
    }
}

impl std::error::Error for ContainerEntryError {}

impl From<ImageError> for ContainerEntryError {
    fn from(error: ImageError) -> Self {
        Self::Image(error)
    }
}

impl From<InputError> for ContainerEntryError {
    fn from(error: InputError) -> Self {
        Self::Input(error)
    }
}

impl From<AutomatonMalformed> for ContainerEntryError {
    fn from(AutomatonMalformed: AutomatonMalformed) -> Self {
        Self::EntryNameExpression
    }
}

impl From<ExpressionSearchFailure> for ContainerEntryError {
    fn from(failure: ExpressionSearchFailure) -> Self {
        match failure {
            ExpressionSearchFailure::Unsearchable => Self::EntryNameExpression,
            ExpressionSearchFailure::Input(error) => Self::Input(error),
        }
    }
}

#[derive(Debug)]
pub struct EntryTested {
    pub detections: Vec<PatternDetection>,
    pub ended: Result<(), ContainerEntryError>,
}

pub struct ContainerSignatureTests<'i, 'm> {
    image: &'i Image<'m>,
    in_test_order: Option<Vec<SignatureTest<'m>>>,
}

struct SignatureTest<'m> {
    record: ContainerSignatureRecord<'m>,
    opened: Option<Box<InPlaceAutomaton<'m>>>,
}

#[must_use]
pub(crate) fn container_tests_held_bytes(signatures: u64) -> u64 {
    let held_for_each = size_of::<SignatureTest<'_>>()
        .saturating_add(size_of::<InPlaceAutomaton<'_>>())
        .saturating_add(HELD_BESIDE_EACH_ALLOCATION)
        .saturating_add(ROOM_A_GROWN_LIST_TAKES.saturating_mul(size_of::<PatternDetection>()));
    signatures.saturating_mul(u64::try_from(held_for_each).unwrap_or(u64::MAX))
}

impl<'i, 'm> ContainerSignatureTests<'i, 'm> {
    #[must_use]
    pub const fn of(image: &'i Image<'m>) -> Self {
        Self {
            image,
            in_test_order: None,
        }
    }

    pub fn of_entry(
        &mut self,
        entry: &ContainerEntry<'_>,
        every_match: bool,
        work: &WorkMeter,
    ) -> EntryTested {
        let mut detections = Vec::new();
        let ended = self.every_signature_tested(entry, every_match, work, &mut detections);
        EntryTested { detections, ended }
    }

    pub fn test_a_name_in(
        &mut self,
        containers: &[ObjectKind],
        work: &WorkMeter,
    ) -> Result<bool, ContainerEntryError> {
        let tests = self.read(work)?;
        work.charge_entry_within_the_budget(EntryWork::SignaturesTested {
            signatures: tests.len(),
        })?;
        Ok(tests.iter().any(|test| {
            test.record.entry_name.is_some()
                && match test.record.container {
                    KindCondition::AnyKind => true,
                    KindCondition::Kind(kind) => containers.contains(&kind),
                }
        }))
    }

    fn read(
        &mut self,
        work: &WorkMeter,
    ) -> Result<&mut Vec<SignatureTest<'m>>, ContainerEntryError> {
        Ok(match &mut self.in_test_order {
            Some(tests) => tests,
            unread => unread.insert(read_from(self.image, work)?),
        })
    }

    fn every_signature_tested(
        &mut self,
        entry: &ContainerEntry<'_>,
        every_match: bool,
        work: &WorkMeter,
        detections: &mut Vec<PatternDetection>,
    ) -> Result<(), ContainerEntryError> {
        let image = self.image;
        let tests = self.read(work)?;
        work.charge_entry_within_the_budget(EntryWork::SignaturesTested {
            signatures: tests.len(),
        })?;
        for test in tests {
            if !test.holds(image, entry, work)? {
                continue;
            }
            let indicator = image.signature_indicator(test.record.name)?;
            let strong = indicator == Indicator::Strong;
            detections.push(PatternDetection {
                name: test.record.name,
                indicator,
            });
            if strong && !every_match {
                break;
            }
        }
        Ok(())
    }
}

fn read_from<'m>(
    image: &Image<'m>,
    work: &WorkMeter,
) -> Result<Vec<SignatureTest<'m>>, ContainerEntryError> {
    let Some(signatures) = image.container_signatures()? else {
        return Ok(Vec::new());
    };
    work.charge_entry_within_the_budget(EntryWork::SignaturesRead {
        signatures: signatures.count(),
    })?;
    let mut tests = Vec::with_capacity(signatures.count());
    for record in signatures.in_test_order() {
        tests.push(SignatureTest {
            record: record.map_err(|_| ImageError::ContainerSignaturesMalformed)?,
            opened: None,
        });
    }
    Ok(tests)
}

impl<'m> SignatureTest<'m> {
    fn holds(
        &mut self,
        image: &Image<'m>,
        entry: &ContainerEntry<'_>,
        work: &WorkMeter,
    ) -> Result<bool, ContainerEntryError> {
        let record = &self.record;
        let container_holds = match record.container {
            KindCondition::AnyKind => true,
            KindCondition::Kind(kind) => kind == entry.container,
        };
        let facts_hold = container_holds
            && record
                .encrypted
                .is_none_or(|encrypted| encrypted == entry.encrypted)
            && record.container_size.holds(entry.container_size)
            && record.compressed_size.holds(entry.compressed_size)
            && record.real_size.holds(entry.real_size)
            && record.position.holds(entry.position)
            && record
                .stated_check
                .is_none_or(|check| entry.stated_check == Some(check.get()));
        if !facts_hold {
            return Ok(false);
        }
        match (record.entry_name, entry.name) {
            (None, _) => Ok(true),
            (Some(_), None) => Ok(false),
            (Some(expression), Some(name)) => self.name_matches(image, &expression, name, work),
        }
    }

    fn name_matches(
        &mut self,
        image: &Image<'m>,
        expression: &EntryNameExpression<'m>,
        name: &[u8],
        work: &WorkMeter,
    ) -> Result<bool, ContainerEntryError> {
        match expression.automaton {
            EntryNameAutomaton::MatchesTheSame(automaton) => {
                self.automaton_matches(image, automaton, name, work)
            }
            EntryNameAutomaton::MatchesMore(automaton) => Ok(self
                .automaton_matches(image, automaton, name, work)?
                && compiled_text_matches(expression, name, work)?),
            EntryNameAutomaton::TooLarge => compiled_text_matches(expression, name, work),
        }
    }

    fn automaton_matches(
        &mut self,
        image: &Image<'m>,
        bytes: &'m [u8],
        name: &[u8],
        work: &WorkMeter,
    ) -> Result<bool, ContainerEntryError> {
        work.charge_expression_within_the_budget(ExpressionWork::SearchStarted)?;
        if self.opened.is_none() {
            work.charge_expression_within_the_budget(ExpressionWork::AutomatonOpened)?;
            self.opened = image.validated_automaton(bytes).ok().map(Box::new);
        }
        if let Some(opened) = &self.opened {
            return found_in(opened, name, work);
        }
        work.charge_expression_within_the_budget(ExpressionWork::AutomatonCopied {
            bytes: bytes.len(),
        })?;
        let copy = aligned_copy(bytes);
        found_in(&automaton_in_place(copy.as_bytes())?, name, work)
    }
}

fn found_in(
    automaton: &InPlaceAutomaton<'_>,
    name: &[u8],
    work: &WorkMeter,
) -> Result<bool, ContainerEntryError> {
    Ok(matches_in_place(
        automaton,
        &mut HeldSubject(name),
        0,
        Anchored::No,
        &SearchedWork::charging(work),
    )?)
}

fn compiled_text_matches(
    expression: &EntryNameExpression<'_>,
    name: &[u8],
    work: &WorkMeter,
) -> Result<bool, ContainerEntryError> {
    work.charge_expression_within_the_budget(ExpressionWork::TextCompiled {
        states: expression.states,
    })?;
    let text = expression
        .text()
        .map_err(|_| ImageError::ContainerSignaturesMalformed)?;
    work.charge_expression_within_the_budget(ExpressionWork::TextParsed { bytes: text.len() })?;
    Ok(matches_lazily(
        &compile_text_for_one_search(text)?,
        &mut HeldSubject(name),
        &SearchedWork::charging(work),
    )?)
}
