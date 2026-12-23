use std::fmt;

use debar_image::{
    AutomatonMalformed, ContainerSignatureRecord, EntryNameAutomaton, EntryNameExpression, Image,
    ImageError, InPlaceAutomaton, Indicator, KindCondition, ObjectKind, automaton_in_place,
    compile_text_for_one_search,
};
use debar_platform::input::InputError;
use regex_automata::Input;
use regex_automata::dfa::Automaton;
use zerocopy::IntoBytes;

use crate::pattern_scan::PatternDetection;
use crate::plug_in_matching::aligned_copy;
use crate::work_meter::{EntryWork, WorkMeter};

const HELD_BESIDE_EACH_ALLOCATION: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContainerEntry<'e> {
    pub container: ObjectKind,
    pub container_size: u64,
    pub name: Option<&'e [u8]>,
    pub compressed_size: u64,
    pub real_size: u64,
    pub encrypted: bool,
    pub position: u64,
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

#[derive(Debug)]
pub struct EntryTested {
    pub detections: Vec<PatternDetection>,
    pub ended: Result<(), ContainerEntryError>,
}

#[derive(Default)]
pub struct ContainerSignatureTests<'m> {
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
        .saturating_add(HELD_BESIDE_EACH_ALLOCATION);
    signatures.saturating_mul(u64::try_from(held_for_each).unwrap_or(u64::MAX))
}

impl<'m> ContainerSignatureTests<'m> {
    pub fn of_entry(
        &mut self,
        image: &Image<'m>,
        entry: &ContainerEntry<'_>,
        every_match: bool,
        work: &WorkMeter,
    ) -> EntryTested {
        let mut detections = Vec::new();
        let ended = self.every_signature_tested(image, entry, every_match, work, &mut detections);
        EntryTested { detections, ended }
    }

    fn every_signature_tested(
        &mut self,
        image: &Image<'m>,
        entry: &ContainerEntry<'_>,
        every_match: bool,
        work: &WorkMeter,
        detections: &mut Vec<PatternDetection>,
    ) -> Result<(), ContainerEntryError> {
        let tests = match &mut self.in_test_order {
            Some(tests) => tests,
            unread => unread.insert(read_from(image, work)?),
        };
        work.charge_entry_within_the_budget(EntryWork::SignaturesTested {
            signatures: tests.len(),
        })?;
        for test in tests {
            if !test.holds(image, entry, work)? {
                continue;
            }
            let name = image.signature_name(test.record.name)?;
            let strong = name.indicator == Indicator::Strong;
            detections.push(PatternDetection {
                name: name.text,
                indicator: name.indicator,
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
            && record.position.holds(entry.position);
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
        work.charge_entry_within_the_budget(EntryWork::NameSearched { bytes: name.len() })?;
        if self.opened.is_none() {
            work.charge_entry_within_the_budget(EntryWork::AutomatonOpened)?;
            self.opened = image.validated_automaton(bytes).ok().map(Box::new);
        }
        if let Some(opened) = &self.opened {
            return found_in(opened, name);
        }
        work.charge_entry_within_the_budget(EntryWork::AutomatonCopied { bytes: bytes.len() })?;
        let copy = aligned_copy(bytes);
        found_in(&automaton_in_place(copy.as_bytes())?, name)
    }
}

fn found_in(automaton: &InPlaceAutomaton<'_>, name: &[u8]) -> Result<bool, ContainerEntryError> {
    automaton
        .try_search_fwd(&Input::new(name).earliest(true))
        .map(|found| found.is_some())
        .map_err(|_| ContainerEntryError::EntryNameExpression)
}

fn compiled_text_matches(
    expression: &EntryNameExpression<'_>,
    name: &[u8],
    work: &WorkMeter,
) -> Result<bool, ContainerEntryError> {
    work.charge_entry_within_the_budget(EntryWork::ExpressionCompiled {
        states: expression.states,
        name_bytes: name.len(),
    })?;
    let text = expression
        .text()
        .map_err(|_| ImageError::ContainerSignaturesMalformed)?;
    let compiled = compile_text_for_one_search(text)?;
    Ok(compiled.is_match(&mut compiled.create_cache(), name))
}
