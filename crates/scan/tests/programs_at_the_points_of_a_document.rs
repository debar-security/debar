#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../formats/tests/modules/document_in_memory.rs"]
mod document_in_memory;
#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use std::cell::RefCell;
use std::rc::Rc;

use debar_formats::{
    AccountsForItself, DocumentAtAHookPoint, DocumentPointReached, FormatModule, ModuleContext,
    ModuleError, ModuleOutput, Object, ObjectExtracted, Part, PartBytes, PartOutcome, PartRole,
    PartSource, Stage, ViewOf,
};
use debar_image::{
    Argument, ArgumentRange, Arithmetic, Category, Comparison, ContentSubsignature, DocumentCall,
    DocumentPhaseAnswers, Expression, FoundBy, GlobalSpan, HookRules, HostAnswers, HostCall, Image,
    ImageBuilder, Indicator, LogicalConditions, LogicalOutcome, LogicalSignature, MagicTable,
    NameClasses, ObjectKind, Operand, Placement, PointerNumbering, ProgramBody, ProgramFunction,
    ProgramGlobals, ProgramInstruction as I, ProgramKind, ProgramRules, SectionRecord,
    SignatureGroup, SignatureProgram, Subsignature, Width, X86InstructionRecord,
};
use debar_platform::input::ObjectBytes;
use debar_scan::{
    DeepestLevel, FinishedObject, FormatModules, Limit, Limits, Matching, NotScannedCause,
    NotScannedRecords, ObjectObserver, ScanReport, ScanSettings, ScanTime, Sight, Sighting,
    Unobserved, Verdict, WhatWasNotScanned, scan_with_modules,
};
use document_in_memory::DocumentInMemory;
use test_container::{add_body, describe, exact, test_container_image_builder};

const MAGIC: &[u8] = b"%PDF";
const BEFORE: u8 = 4;
const FOUND: u8 = 1;
const EXTRACTED: u8 = 2;
const ENDED: u8 = 3;
const NO_POINT: u8 = 9;
const WINDOW: u8 = b'W';
const KEPT: u8 = b'K';
const VIEW: u8 = b'V';
const KEPT_AFTER_A_MEGABYTE: u8 = b'L';
const STOPS: u32 = 77;
const BODY_OF_A_VIRUS: &[u8] = b"a body looked for";
const NAME_OF_THE_BODY: &str = "Test.Body";
const GLOBALS: i32 = 7;
const CONSTANTS_AT: u32 = 16;

thread_local! {
    static SEEN: RefCell<Vec<(u8, Option<PartOutcome>)>> = const { RefCell::new(Vec::new()) };
}

struct PdfOfATest;

struct Steps<'o> {
    object: Object<'o>,
    at: u64,
    document: Rc<dyn DocumentAtAHookPoint>,
    step_before: Option<u8>,
    extracted_last: ObjectExtracted,
}

impl FormatModule for PdfOfATest {
    fn kinds(&self) -> &[ObjectKind] {
        &[ObjectKind::Pdf]
    }

    fn stage(&self) -> Stage {
        Stage::AfterOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet {
            listed_as: "a module of a test",
        }
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let mut document = DocumentInMemory::holding([(7, 4, 0)]);
        document.length_from_its_header = u32::try_from(object.length()).unwrap();
        Ok(Box::new(Steps {
            object,
            at: 4,
            document: Rc::new(document),
            step_before: None,
            extracted_last: ObjectExtracted::WhereItLies {
                offset: 0,
                length: 4,
            },
        }))
    }
}

impl<'o> PartSource<'o> for Steps<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if let Some(step) = self.step_before.take() {
            SEEN.with_borrow_mut(|seen| seen.push((step, context.last_part())));
        }
        while self.at < self.object.length() {
            let mut step = [0u8; 1];
            self.object.read_at(self.at, &mut step)?;
            self.at += 1;
            let reached = match step[0] {
                BEFORE => DocumentPointReached::BeforeItsObjectsAreFound,
                FOUND => DocumentPointReached::ItsObjectsAreFound,
                EXTRACTED => DocumentPointReached::AnObjectIsExtracted(self.extracted_last.clone()),
                ENDED => DocumentPointReached::ItsExtractionEnded,
                kind => return self.part(kind, context).map(Some),
            };
            if context.gives_its_hook_points() {
                self.step_before = Some(step[0]);
                return Ok(Some(ModuleOutput::DocumentHookPoint {
                    reached,
                    document: Rc::clone(&self.document),
                }));
            }
        }
        Ok(None)
    }
}

impl<'o> Steps<'o> {
    fn part(
        &mut self,
        kind: u8,
        context: &mut ModuleContext,
    ) -> Result<ModuleOutput<'o>, ModuleError> {
        let mut length = [0u8; 1];
        self.object.read_at(self.at, &mut length)?;
        let offset = self.at + 1;
        let length = u64::from(length[0]);
        self.at = offset + length;
        self.step_before = Some(kind);
        let bytes = if kind == WINDOW {
            ObjectExtracted::WhereItLies { offset, length }
        } else {
            let mut bytes = vec![0; usize::try_from(length).unwrap()];
            self.object.read_at(offset, &mut bytes)?;
            if kind == VIEW {
                bytes.make_ascii_uppercase();
            }
            let mut production = context.produce()?;
            if kind == KEPT_AFTER_A_MEGABYTE {
                production.write(&vec![b' '; 1 << 20])?;
            }
            production.write(&bytes)?;
            ObjectExtracted::Kept(production.finished())
        };
        self.extracted_last = bytes.clone();
        Ok(ModuleOutput::Part(Part {
            bytes: PartBytes::from(bytes),
            role: if kind == VIEW {
                PartRole::View {
                    matched_as: ObjectKind::Text,
                    of: ViewOf::TheObject,
                }
            } else {
                PartRole::Child {
                    kind: None,
                    found_by: FoundBy::TheReference,
                }
            },
        }))
    }
}

fn pdf(steps: &[&[u8]]) -> Vec<u8> {
    [MAGIC, &steps.concat()].concat()
}

fn part(kind: u8, bytes: &[u8]) -> Vec<u8> {
    [&[kind, u8::try_from(bytes.len()).unwrap()], bytes].concat()
}

fn rules() -> ProgramRules {
    ProgramRules {
        hooks: HookRules {
            result_that_stops: Some(STOPS),
            host_answers: HostAnswers {
                document_phases: DocumentPhaseAnswers {
                    before_its_objects_are_found: u32::from(BEFORE),
                    its_objects_are_found: u32::from(FOUND),
                    an_object_is_extracted: u32::from(EXTRACTED),
                    its_extraction_ended: u32::from(ENDED),
                },
                ..HostAnswers::default()
            },
            name_classes: strong(),
            ..HookRules::default()
        },
        pointers: PointerNumbering {
            globals: GLOBALS,
            first_buffer: 8,
            first_frame: -1,
            frame_step: -1,
            renumbered_on_return: true,
        },
        facts: Vec::new(),
        section_record: SectionRecord::default(),
        instruction_record: X86InstructionRecord::default(),
        largest_buffer: 1 << 30,
        most_active_frames: 16,
        largest_frame: 65_535,
        name_classes: strong(),
    }
}

fn strong() -> NameClasses {
    NameClasses {
        by_prefix: Vec::new(),
        otherwise: Indicator::Strong,
    }
}

#[derive(Clone, Copy)]
enum Act<'a> {
    Name(&'a [u8]),
    NameThenFail(&'a [u8]),
    NameWhereTheBytesHold(&'a [u8]),
    Write(&'a [u8]),
    WriteThenStop(&'a [u8]),
    Stop,
    SetTheDocumentsFlags,
    NameWhereTheDocumentHasFlags(&'a [u8]),
}

fn instructions_acting(act: Act<'_>) -> Vec<I> {
    let host = |call, first, count| I::Host {
        call,
        width: Width::Word,
        destination: 0,
        arguments: ArgumentRange { first, count },
    };
    let return_the = |value| I::Return {
        width: Width::Word,
        value,
    };
    let of_the_text = |call| host(call, 0, 2);
    let mut instructions = vec![
        host(HostCall::OnTheDocument(DocumentCall::Phase), 0, 0),
        I::Compare {
            comparison: Comparison::Equal,
            width: Width::Word,
            destination: 8,
            left: Operand::Frame(0),
            right: constant(2),
        },
        I::Branch {
            condition: Operand::Frame(8),
            if_set: 4,
            if_clear: 3,
        },
        return_the(Operand::Zero),
    ];
    let unless_it_answered = |answer| {
        [
            I::Compare {
                comparison: Comparison::Equal,
                width: Width::Word,
                destination: 8,
                left: Operand::Frame(0),
                right: answer,
            },
            I::Branch {
                condition: Operand::Frame(8),
                if_set: 3,
                if_clear: 7,
            },
        ]
    };
    match act {
        Act::Name(_) => instructions.push(of_the_text(HostCall::ReportDetection)),
        Act::NameThenFail(_) => {
            instructions.extend([of_the_text(HostCall::ReportDetection), I::Abort]);
        }
        Act::NameWhereTheBytesHold(_) => {
            instructions.push(of_the_text(HostCall::FindInObject));
            instructions.extend(unless_it_answered(constant(4)));
            instructions.push(of_the_text(HostCall::ReportDetection));
        }
        Act::NameWhereTheDocumentHasFlags(_) => {
            instructions.push(host(HostCall::OnTheDocument(DocumentCall::Flags), 0, 0));
            instructions.extend(unless_it_answered(Operand::Zero));
            instructions.push(of_the_text(HostCall::ReportDetection));
        }
        Act::Write(_) => instructions.push(of_the_text(HostCall::WriteContent)),
        Act::WriteThenStop(_) => {
            instructions.extend([of_the_text(HostCall::WriteContent), return_the(constant(3))]);
        }
        Act::Stop => instructions.push(return_the(constant(3))),
        Act::SetTheDocumentsFlags => {
            instructions.push(host(HostCall::OnTheDocument(DocumentCall::SetFlags), 2, 1));
        }
    }
    instructions.push(return_the(Operand::Zero));
    instructions
}

const fn constant(index: u32) -> Operand {
    Operand::Frame(CONSTANTS_AT + index * 8)
}

fn acting_at(phase: u8, act: Act<'_>) -> ProgramBody {
    let text = match act {
        Act::Name(text)
        | Act::NameThenFail(text)
        | Act::NameWhereTheBytesHold(text)
        | Act::Write(text)
        | Act::WriteThenStop(text)
        | Act::NameWhereTheDocumentHasFlags(text) => text,
        Act::Stop | Act::SetTheDocumentsFlags => b"",
    };
    let globals = [text, b"\0"].concat();
    let argument = |value, width| Argument {
        value,
        width,
        to: 0,
    };
    let constants = vec![
        u64::from(GLOBALS.cast_unsigned()) << 32,
        u64::try_from(text.len()).unwrap(),
        u64::from(phase),
        u64::from(STOPS),
        u64::from(u32::MAX),
    ];
    ProgramBody {
        globals: ProgramGlobals {
            length: u32::try_from(globals.len()).unwrap(),
            spans: vec![GlobalSpan {
                offset: 0,
                bytes: globals,
            }],
        },
        functions: vec![ProgramFunction {
            frame_bytes: CONSTANTS_AT + 40,
            constants_at: CONSTANTS_AT,
            constants,
            instructions: instructions_acting(act),
            arguments: vec![
                argument(constant(0), Width::Double),
                argument(constant(1), Width::Word),
                argument(constant(3), Width::Word),
            ],
        }],
    }
}

struct Seen {
    report: ScanReport,
    steps: Vec<(u8, Option<PartOutcome>)>,
}

impl Seen {
    fn names(&self) -> Vec<&str> {
        self.report
            .reported
            .iter()
            .map(|found| found.name.as_str())
            .collect()
    }

    fn programs_left_out(&self) -> Vec<(&str, NotScannedCause)> {
        self.report
            .not_scanned
            .iter()
            .filter_map(|left| match &left.what {
                WhatWasNotScanned::SignatureProgram(name) => Some((name.as_str(), left.cause)),
                WhatWasNotScanned::Content(_) | WhatWasNotScanned::Fact(_) => None,
            })
            .collect()
    }

    fn told_after(&self, step: u8) -> Option<PartOutcome> {
        self.steps.iter().find(|(seen, _)| *seen == step).unwrap().1
    }
}

#[derive(Clone)]
struct ProgramOfATest {
    kind: ProgramKind,
    body: ProgramBody,
    is_proven_inert: bool,
}

impl ProgramOfATest {
    fn proven_inert(self) -> Self {
        Self {
            is_proven_inert: true,
            ..self
        }
    }
}

fn scanned(file: &[u8], programs: &[ProgramOfATest]) -> Seen {
    scanned_with(file, programs, &Limits::default())
}

fn scanned_with(file: &[u8], programs: &[ProgramOfATest], limits: &Limits) -> Seen {
    let image = image_running(programs);
    scanned_by(&Image::open(&image).unwrap(), file, limits)
}

fn image_running(programs: &[ProgramOfATest]) -> Vec<u8> {
    builder_running(programs).finish().unwrap()
}

fn builder_running(programs: &[ProgramOfATest]) -> ImageBuilder {
    let mut builder = test_container_image_builder().unwrap();
    builder.add_type_magic(MagicTable::Files, 0, MAGIC, ObjectKind::Pdf);
    describe(&mut builder, ObjectKind::Pdf, None);
    add_body(&mut builder, NAME_OF_THE_BODY, BODY_OF_A_VIRUS).unwrap();
    builder.set_program_rules(rules());
    for (program, number) in programs.iter().zip(1..) {
        builder
            .add_signature_program(SignatureProgram {
                identifier: format!("{number}.cbc"),
                kind: program.kind,
                from_signed_container: true,
                triggered: false,
                proven_inert: program.is_proven_inert,
                body: Some(program.body.clone()),
            })
            .unwrap();
    }
    builder
}

fn scanned_by(image: &Image<'_>, file: &[u8], limits: &Limits) -> Seen {
    scanned_observing(image, file, limits, &mut Unobserved)
}

fn scanned_observing(
    image: &Image<'_>,
    file: &[u8],
    limits: &Limits,
    observer: &mut dyn ObjectObserver,
) -> Seen {
    let modules: &[&dyn FormatModule] = &[&PdfOfATest];
    SEEN.take();
    let report = scan_with_modules(
        image,
        &file,
        &ScanSettings {
            matching: Matching::EveryMatch,
            not_scanned: NotScannedRecords::Kept,
            limits: *limits,
            ..ScanSettings::default()
        },
        FormatModules::new(modules),
        observer,
    );
    Seen {
        report,
        steps: SEEN.take(),
    }
}

fn at(phase: u8, act: Act<'_>) -> ProgramOfATest {
    ProgramOfATest {
        kind: ProgramKind::Pdf,
        body: acting_at(phase, act),
        is_proven_inert: false,
    }
}

fn every_point() -> Vec<u8> {
    pdf(&[
        &[BEFORE],
        &[FOUND],
        &part(WINDOW, b"first object"),
        &[EXTRACTED],
        &part(KEPT, b"second object"),
        &[EXTRACTED],
        &[ENDED],
    ])
}

#[test]
fn a_program_names_a_detection_at_each_of_the_four_points() {
    for phase in [BEFORE, FOUND, EXTRACTED, ENDED] {
        let seen = scanned(&every_point(), &[at(phase, Act::Name(b"Test.Named"))]);
        assert!(seen.names().contains(&"Test.Named"), "{phase}");
        assert_eq!(seen.report.verdict, Verdict::StrongIndicator, "{phase}");
    }
}

#[test]
fn a_program_reads_the_document_at_its_own_points_and_the_object_where_one_was_extracted() {
    let file = every_point();
    for text in [&b"first object"[..], b"second object"] {
        let seen = scanned(&file, &[at(EXTRACTED, Act::NameWhereTheBytesHold(text))]);
        assert_eq!(seen.names().len(), 1, "{}", String::from_utf8_lossy(text));
    }
    let of_the_document = |phase| {
        !scanned(&file, &[at(phase, Act::NameWhereTheBytesHold(MAGIC))])
            .names()
            .is_empty()
    };
    assert_eq!(
        [BEFORE, FOUND, EXTRACTED, ENDED].map(of_the_document),
        [true, true, false, true]
    );
}

#[test]
fn content_written_at_a_point_is_scanned() {
    for phase in [BEFORE, FOUND, EXTRACTED, ENDED] {
        let seen = scanned(&every_point(), &[at(phase, Act::Write(BODY_OF_A_VIRUS))]);
        assert!(seen.names().contains(&NAME_OF_THE_BODY), "{phase}");
    }
}

#[test]
fn a_stop_before_or_after_the_objects_are_found_is_recorded_and_told_to_the_module() {
    for phase in [BEFORE, FOUND] {
        let seen = scanned(&every_point(), &[at(phase, Act::Stop)]);
        assert_eq!(
            seen.told_after(phase),
            Some(PartOutcome::StoppedByAProgram),
            "{phase}"
        );
        assert_eq!(
            seen.programs_left_out(),
            [("1.cbc", NotScannedCause::ProgramStop)],
            "{phase}"
        );
        assert_eq!(seen.report.verdict, Verdict::NotWhollyScanned, "{phase}");
    }
}

#[test]
fn a_stop_after_an_extracted_object_is_ignored() {
    let seen = scanned(&every_point(), &[at(EXTRACTED, Act::Stop)]);
    assert_eq!(seen.told_after(EXTRACTED), None);
    assert_eq!(seen.programs_left_out(), []);
    assert_eq!(seen.report.verdict, Verdict::NothingFound);
}

#[test]
fn a_stop_once_the_extraction_ended_is_told_to_the_module_and_leaves_nothing_out() {
    let seen = scanned(&every_point(), &[at(ENDED, Act::Stop)]);
    assert_eq!(seen.told_after(ENDED), Some(PartOutcome::StoppedByAProgram));
    assert_eq!(seen.programs_left_out(), []);
    assert_eq!(seen.report.verdict, Verdict::NothingFound);
}

#[test]
fn a_stop_counts_only_before_a_program_at_the_same_point_left_a_name() {
    let naming = || at(FOUND, Act::Name(b"Test.Named"));
    let failing = || at(FOUND, Act::NameThenFail(b"Test.Named"));
    let stopping = || at(FOUND, Act::Stop);
    let elsewhere = || at(BEFORE, Act::Name(b"Test.Named"));
    for (programs, stops) in [
        (vec![naming(), stopping()], false),
        (vec![failing(), stopping()], false),
        (vec![stopping(), naming()], true),
        (vec![stopping(), failing()], true),
        (vec![elsewhere(), stopping()], true),
    ] {
        let seen = scanned(&every_point(), &programs);
        assert_eq!(
            seen.told_after(FOUND) == Some(PartOutcome::StoppedByAProgram),
            stops
        );
    }
}

#[test]
fn content_written_by_a_program_whose_stop_is_ignored_is_scanned() {
    let seen = scanned(
        &every_point(),
        &[
            at(FOUND, Act::Name(b"Test.Named")),
            at(FOUND, Act::WriteThenStop(BODY_OF_A_VIRUS)),
        ],
    );
    assert_eq!(seen.told_after(FOUND), None);
    let names = seen.names();
    assert!(names.contains(&NAME_OF_THE_BODY), "{names:?}");
    assert!(names.contains(&"Test.Named"), "{names:?}");
}

#[test]
fn a_name_left_by_a_run_that_failed_is_reported_by_the_next_run_that_ends() {
    let failing = || at(FOUND, Act::NameThenFail(b"Test.Named"));
    let alone = scanned(&every_point(), &[failing()]);
    assert_eq!(alone.names(), <[&str; 0]>::default());
    assert_eq!(
        alone.programs_left_out(),
        [("1.cbc", NotScannedCause::ProgramFault)]
    );
    let followed = scanned(&every_point(), &[failing(), at(ENDED, Act::Stop)]);
    assert_eq!(followed.names(), ["Test.Named"]);
}

#[test]
fn flags_a_program_set_at_one_point_are_there_at_the_next() {
    let seen = scanned(
        &every_point(),
        &[
            at(BEFORE, Act::SetTheDocumentsFlags),
            at(ENDED, Act::NameWhereTheDocumentHasFlags(b"Test.Named")),
        ],
    );
    assert_eq!(seen.names(), ["Test.Named"]);
}

#[test]
fn a_program_runs_over_the_object_extracted_last_even_after_the_scan_went_into_another() {
    let nested = pdf(&[&part(WINDOW, b"inner object"), &[EXTRACTED]]);
    let file = pdf(&[&part(WINDOW, &nested), &[EXTRACTED]]);
    let outer = scanned(&file, &[at(EXTRACTED, Act::NameWhereTheBytesHold(MAGIC))]);
    assert_eq!(outer.names().len(), 1);
}

#[test]
fn an_object_as_short_as_those_left_unscanned_has_its_point_too() {
    for kind in [WINDOW, KEPT] {
        let file = pdf(&[&part(kind, b"abc"), &[EXTRACTED]]);
        let seen = scanned(&file, &[at(EXTRACTED, Act::NameWhereTheBytesHold(b"abc"))]);
        assert_eq!(seen.names().len(), 1);
    }
}

#[test]
fn no_program_runs_at_the_point_of_an_object_no_part_was_scanned_for() {
    let seen = scanned(
        &pdf(&[&[EXTRACTED]]),
        &[at(EXTRACTED, Act::Name(b"Test.Named"))],
    );
    assert_eq!(seen.names(), <[&str; 0]>::default());
}

#[test]
fn a_document_gives_no_points_when_no_program_of_its_kind_would_act() {
    let naming = at(FOUND, Act::Name(b"Test.Named"));
    let points = |seen: &Seen| {
        seen.steps
            .iter()
            .filter(|(step, _)| *step != WINDOW && *step != KEPT)
            .count()
    };
    let no_points = |programs: &[_]| {
        let seen = scanned(&every_point(), programs);
        assert_eq!(points(&seen), 0);
        assert_eq!(seen.report.verdict, Verdict::NothingFound);
    };
    no_points(&[]);
    no_points(&[naming.clone().proven_inert(), naming.clone().proven_inert()]);
    no_points(&[ProgramOfATest {
        kind: ProgramKind::EveryExecutable,
        ..naming.clone()
    }]);
    assert_eq!(points(&scanned(&every_point(), &[naming])), 5);
}

#[test]
fn a_program_proven_to_do_nothing_runs_where_a_name_waits_for_a_run_that_ends() {
    let taken_for_inert = at(FOUND, Act::Name(b"Test.Inert")).proven_inert();
    let acting = at(FOUND, Act::Name(b"Test.Named"));
    let no_name_waits = scanned(&every_point(), &[taken_for_inert, acting]);
    assert_eq!(no_name_waits.names(), ["Test.Named"]);
    let failing = |phase| at(phase, Act::NameThenFail(b"Test.Named"));
    let inert = || at(NO_POINT, Act::Stop).proven_inert();
    for phase in [BEFORE, FOUND, EXTRACTED, ENDED] {
        let followed = scanned(&every_point(), &[failing(phase), inert()]);
        let names = followed.names();
        assert!(names.contains(&"Test.Named"), "{phase}: {names:?}");
        let before_it = scanned(&every_point(), &[inert(), failing(phase)]);
        assert_eq!(before_it.names(), <[&str; 0]>::default(), "{phase}");
        let stopped = scanned(
            &every_point(),
            &[failing(phase), inert(), at(phase, Act::Stop)],
        );
        assert_ne!(
            stopped.told_after(phase),
            Some(PartOutcome::StoppedByAProgram),
            "{phase}"
        );
    }
}

#[test]
fn an_object_a_limit_refused_has_no_run_of_its_own_and_none_over_the_object_before_it() {
    let file = pdf(&[
        &part(WINDOW, b"abc"),
        &part(WINDOW, b"an object past the depth"),
        &[EXTRACTED],
        &[ENDED],
    ]);
    let programs = [
        at(EXTRACTED, Act::Name(b"Test.Extracted")),
        at(ENDED, Act::Name(b"Test.Ended")),
    ];
    let limits = Limits {
        deepest_level: DeepestLevel::new(0).unwrap(),
        ..Limits::default()
    };
    let names = |limits: &Limits| {
        scanned_with(&file, &programs, limits)
            .names()
            .iter()
            .filter(|name| !name.starts_with("Test.Limits"))
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(names(&limits), ["Test.Ended"]);
    assert_eq!(names(&Limits::default()), ["Test.Extracted", "Test.Ended"]);
}

#[test]
fn a_program_reads_an_extracted_object_that_no_longer_lies_in_memory() {
    let file = pdf(&[
        &part(KEPT_AFTER_A_MEGABYTE, b"kept out of memory"),
        &[EXTRACTED],
    ]);
    let seen = scanned_with(
        &file,
        &[at(
            EXTRACTED,
            Act::NameWhereTheBytesHold(b"kept out of memory"),
        )],
        &Limits {
            most_produced_bytes_held: Some(1 << 18),
            ..Limits::default()
        },
    );
    assert!(seen.report.pages_opened_from_the_spill > 0);
    assert_eq!(seen.names().len(), 1);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AfterCounting {
    Ends,
    Fails,
}

const COUNTED: &[u8] = b"Test.Count.A";

fn counting_its_runs(name: &[u8], then: AfterCounting) -> ProgramOfATest {
    let in_the_globals = u64::from(GLOBALS.cast_unsigned()) << 32;
    let last_letter = u64::try_from(name.len()).unwrap() - 1;
    let returning = I::Return {
        width: Width::Word,
        value: Operand::Zero,
    };
    let instructions = vec![
        I::Host {
            call: HostCall::OnTheDocument(DocumentCall::Phase),
            width: Width::Word,
            destination: 0,
            arguments: ArgumentRange { first: 0, count: 0 },
        },
        I::Compare {
            comparison: Comparison::Equal,
            width: Width::Word,
            destination: 8,
            left: Operand::Frame(0),
            right: constant(0),
        },
        I::Branch {
            condition: Operand::Frame(8),
            if_set: 7,
            if_clear: 3,
        },
        I::Load {
            width: Width::Byte,
            destination: 0,
            address: constant(1),
        },
        I::Arithmetic {
            operation: Arithmetic::Add,
            width: Width::Byte,
            destination: 0,
            left: Operand::Frame(0),
            right: constant(2),
        },
        I::Store {
            width: Width::Byte,
            value: Operand::Frame(0),
            address: constant(1),
        },
        match then {
            AfterCounting::Ends => returning,
            AfterCounting::Fails => I::Abort,
        },
        I::Host {
            call: HostCall::ReportDetection,
            width: Width::Word,
            destination: 0,
            arguments: ArgumentRange { first: 0, count: 2 },
        },
        returning,
    ];
    let argument = |value, width| Argument {
        value,
        width,
        to: 0,
    };
    ProgramOfATest {
        kind: ProgramKind::Pdf,
        body: ProgramBody {
            globals: ProgramGlobals {
                length: u32::try_from(name.len()).unwrap() + 1,
                spans: vec![GlobalSpan {
                    offset: 0,
                    bytes: name.to_vec(),
                }],
            },
            functions: vec![ProgramFunction {
                frame_bytes: CONSTANTS_AT + 40,
                constants_at: CONSTANTS_AT,
                constants: vec![
                    u64::from(ENDED),
                    in_the_globals | last_letter,
                    1,
                    in_the_globals,
                    last_letter + 1,
                ],
                instructions,
                arguments: vec![
                    argument(constant(3), Width::Double),
                    argument(constant(4), Width::Word),
                ],
            }],
        },
        is_proven_inert: false,
    }
}

fn holding_objects(objects: &[&[u8]]) -> Vec<u8> {
    let mut steps = vec![FOUND];
    for object in objects {
        steps.extend(part(WINDOW, object));
        steps.push(EXTRACTED);
    }
    steps.push(ENDED);
    pdf(&[&steps])
}

#[test]
fn a_program_counts_the_objects_extracted_in_its_globals_and_tells_them_at_the_end() {
    let three_objects = holding_objects(&[b"one", b"two", b"three"]);
    for then in [AfterCounting::Ends, AfterCounting::Fails] {
        let seen = scanned(
            &three_objects,
            &[
                counting_its_runs(COUNTED, then),
                counting_its_runs(b"Test.Other.a", then),
            ],
        );
        assert_eq!(seen.names(), ["Test.Count.E", "Test.Other.e"]);
        assert_eq!(
            seen.programs_left_out().is_empty(),
            then == AfterCounting::Ends
        );
    }
}

#[test]
fn a_document_in_a_document_has_globals_of_its_own_and_the_outer_ones_are_there_again() {
    let inner = holding_objects(&[b"one"]);
    let deeper = holding_objects(&[&inner, b"two", b"three"]);
    let outer = holding_objects(&[b"one", &inner, &deeper, &inner, b"five"]);
    let seen = scanned(&outer, &[counting_its_runs(COUNTED, AfterCounting::Ends)]);
    assert_eq!(
        seen.names(),
        [
            "Test.Count.C",
            "Test.Count.C",
            "Test.Count.E",
            "Test.Count.C",
            "Test.Count.G"
        ]
    );
}

#[test]
fn what_a_program_counts_never_depends_on_a_file_scanned_before() {
    let image = image_running(&[counting_its_runs(COUNTED, AfterCounting::Ends)]);
    let image = Image::open(&image).unwrap();
    let one = (holding_objects(&[b"one"]), "Test.Count.C");
    let three = (holding_objects(&[b"one", b"two", b"three"]), "Test.Count.E");
    let cut_short = (pdf(&[&[FOUND], &part(WINDOW, b"one"), &[EXTRACTED]]), "");
    for files in [
        [&one, &one, &three, &cut_short],
        [&cut_short, &three, &one, &one],
        [&three, &cut_short, &three, &one],
    ] {
        for (file, name) in files {
            let seen = scanned_by(&image, file, &Limits::default());
            assert_eq!(seen.names().concat(), *name);
        }
    }
}

#[test]
fn a_program_whose_globals_the_state_limit_refuses_is_named_and_never_starts_afresh() {
    let inner = holding_objects(&[b"one"]);
    let outer = holding_objects(&[b"one", &inner, b"three"]);
    let programs = [
        counting_its_runs(COUNTED, AfterCounting::Ends),
        counting_its_runs(b"Test.Other.a", AfterCounting::Ends),
    ];
    let whole = scanned(&outer, &programs);
    let expected = [
        "Test.Count.C",
        "Test.Other.c",
        "Test.Count.E",
        "Test.Other.e",
    ];
    assert_eq!(whole.names(), expected);
    let of_a_run = 13 + 24 + 56;
    let held_between_runs = 1 + 64;
    assert_eq!(
        least_state_that_is_enough(&programs, &outer, &expected),
        Some(of_a_run + 4 * held_between_runs)
    );
}

fn least_state_that_is_enough(
    programs: &[ProgramOfATest],
    file: &[u8],
    expected: &[&str],
) -> Option<u64> {
    let image = image_running(programs);
    let image = Image::open(&image).unwrap();
    let mut least_that_is_enough = None;
    for state in 0..2_000 {
        let limits = Limits {
            largest_program_state: Some(state),
            ..Limits::default()
        };
        let seen = scanned_by(&image, file, &limits);
        let is_named = seen
            .programs_left_out()
            .iter()
            .any(|(_, cause)| *cause == NotScannedCause::Limit);
        if is_named {
            assert_eq!(least_that_is_enough, None, "{state}");
            assert_ne!(seen.report.verdict, Verdict::NothingFound, "{state}");
        } else {
            assert_eq!(seen.names(), expected, "{state}");
            least_that_is_enough.get_or_insert(state);
        }
    }
    least_that_is_enough
}

#[derive(Clone, Copy)]
enum WrittenContent {
    HandedBack,
    LeftAtTheEnd,
}

fn counting_its_runs_and_writing(content: &[u8], then: WrittenContent) -> ProgramOfATest {
    let host = |call, count| I::Host {
        call,
        width: Width::Word,
        destination: 0,
        arguments: ArgumentRange { first: 0, count },
    };
    let returning = I::Return {
        width: Width::Word,
        value: Operand::Zero,
    };
    let instructions = vec![
        I::Load {
            width: Width::Byte,
            destination: 0,
            address: constant(0),
        },
        I::Arithmetic {
            operation: Arithmetic::Add,
            width: Width::Byte,
            destination: 0,
            left: Operand::Frame(0),
            right: constant(1),
        },
        I::Store {
            width: Width::Byte,
            value: Operand::Frame(0),
            address: constant(0),
        },
        host(HostCall::OnTheDocument(DocumentCall::Phase), 0),
        I::Compare {
            comparison: Comparison::Equal,
            width: Width::Word,
            destination: 8,
            left: Operand::Frame(0),
            right: constant(2),
        },
        I::Branch {
            condition: Operand::Frame(8),
            if_set: 7,
            if_clear: 6,
        },
        returning,
        host(HostCall::WriteContent, 2),
        match then {
            WrittenContent::HandedBack => host(HostCall::HandBackContent, 0),
            WrittenContent::LeftAtTheEnd => returning,
        },
        returning,
    ];
    let in_the_globals = u64::from(GLOBALS.cast_unsigned()) << 32;
    let length = u64::try_from(content.len()).unwrap();
    let argument = |value, width| Argument {
        value,
        width,
        to: 0,
    };
    ProgramOfATest {
        kind: ProgramKind::Pdf,
        body: ProgramBody {
            globals: ProgramGlobals {
                length: u32::try_from(length).unwrap() + 1,
                spans: vec![GlobalSpan {
                    offset: 0,
                    bytes: content.to_vec(),
                }],
            },
            functions: vec![ProgramFunction {
                frame_bytes: CONSTANTS_AT + 40,
                constants_at: CONSTANTS_AT,
                constants: vec![
                    in_the_globals | length,
                    1,
                    u64::from(EXTRACTED),
                    in_the_globals,
                    length,
                ],
                instructions,
                arguments: vec![
                    argument(constant(3), Width::Double),
                    argument(constant(4), Width::Word),
                ],
            }],
        },
        is_proven_inert: false,
    }
}

#[test]
fn what_a_program_holds_counts_while_the_content_it_wrote_is_scanned() {
    let written = pdf(&[&[FOUND], &part(WINDOW, BODY_OF_A_VIRUS)]);
    let file = holding_objects(&[b"one"]);
    let of_a_run = u64::try_from(written.len()).unwrap() + 1 + 24 + 56;
    let held_between_runs = 1 + 64;
    let expected = [NAME_OF_THE_BODY; 2];
    for (then, runs_at_once) in [
        (WrittenContent::HandedBack, 2),
        (WrittenContent::LeftAtTheEnd, 1),
    ] {
        let programs = [counting_its_runs_and_writing(&written, then)];
        let whole = scanned(&file, &programs);
        assert_eq!(whole.names(), expected);
        assert_eq!(whole.programs_left_out(), []);
        assert_eq!(
            least_state_that_is_enough(&programs, &file, &expected),
            Some(runs_at_once * of_a_run + 2 * held_between_runs)
        );
    }
}

#[derive(Default)]
struct LimitsSighted(usize);

impl ObjectObserver for LimitsSighted {
    fn object_finished(&mut self, _object: &FinishedObject<'_>) {}

    fn records_sightings(&self) -> bool {
        true
    }

    fn sighted(&mut self, sighting: Sighting) {
        self.0 += usize::from(matches!(sighting.sight, Sight::Limit(Limit::ProgramTime)));
    }
}

fn no_program_work() -> Limits {
    Limits {
        longest_program_time: Some(ScanTime::from_milliseconds(0)),
        ..Limits::default()
    }
}

#[test]
fn programs_left_out_for_want_of_work_are_named_once_however_many_objects_follow() {
    let in_the_document_and_in_the_object = [NAME_OF_THE_BODY; 2];
    for milliseconds in [0, 1] {
        let limits = Limits {
            longest_program_time: Some(ScanTime::from_milliseconds(milliseconds)),
            ..Limits::default()
        };
        let looks_at = |programs: usize, objects: usize| {
            let image = image_running(&vec![at(NO_POINT, Act::Stop); programs]);
            let mut held = vec![b"one".as_slice(); objects];
            held.push(BODY_OF_A_VIRUS);
            let mut limits_sighted = LimitsSighted::default();
            let seen = scanned_observing(
                &Image::open(&image).unwrap(),
                &holding_objects(&held),
                &limits,
                &mut limits_sighted,
            );
            assert_eq!(seen.names(), in_the_document_and_in_the_object);
            let named = seen.programs_left_out();
            assert_eq!(named.len(), programs);
            for number in 1..=programs {
                let program = format!("{number}.cbc");
                assert!(named.contains(&(program.as_str(), NotScannedCause::Limit)));
            }
            assert_eq!(
                seen.report
                    .limits
                    .iter()
                    .map(|reached| reached.limit)
                    .collect::<Vec<_>>(),
                [Limit::ProgramTime]
            );
            (limits_sighted.0, seen.report.work_spent)
        };
        let (times_named, _) = looks_at(100, 500);
        assert_eq!(looks_at(100, 1_000).0, times_named);
        if milliseconds == 0 {
            assert_eq!(times_named, 100);
            let of_the_next_objects =
                |programs| looks_at(programs, 1_000).1 - looks_at(programs, 500).1;
            assert_eq!(of_the_next_objects(1), of_the_next_objects(100));
            assert!(looks_at(100, 500).1 >= looks_at(1, 500).1 + 99 * 64);
        }
    }
}

#[test]
fn programs_without_work_are_left_out_of_every_document_and_named_in_one_order() {
    let inner = holding_objects(&[b"one", BODY_OF_A_VIRUS]);
    let deeper = holding_objects(&[&inner, b"two", &inner]);
    let outer = holding_objects(&[&inner, &deeper, b"last"]);
    let programs = [
        at(ENDED, Act::Name(b"Test.Ended")),
        at(EXTRACTED, Act::Name(b"Test.Extracted")),
    ];
    let seen = scanned_with(&outer, &programs, &no_program_work());
    let without_programs = scanned(&outer, &[]);
    assert_eq!(seen.names(), without_programs.names());
    assert_eq!(
        seen.programs_left_out(),
        [
            ("1.cbc", NotScannedCause::Limit),
            ("2.cbc", NotScannedCause::Limit)
        ]
    );
    let documents = 5;
    assert_eq!(seen.report.limits.len(), documents);
}

#[test]
fn a_program_a_view_triggers_after_others_were_left_out_is_named_too() {
    let mut builder = builder_running(&[at(FOUND, Act::Name(b"Test.Named"))]);
    let waiting = builder
        .add_signature_program(SignatureProgram {
            identifier: "triggered.cbc".to_owned(),
            kind: ProgramKind::Pdf,
            from_signed_container: true,
            triggered: true,
            proven_inert: false,
            body: Some(at(EXTRACTED, Act::Name(b"Test.Triggered")).body),
        })
        .unwrap();
    builder
        .add_logical_signature(&LogicalSignature {
            outcome: LogicalOutcome::HookTriggered(waiting),
            group: SignatureGroup(0),
            category: Category::Malware,
            name: "Test.Trigger",
            indicator: Indicator::Strong,
            expression: &Expression::Subsignature {
                index: 0,
                count: None,
            },
            subsignatures: &[Subsignature::Content(ContentSubsignature {
                patterns: vec![exact(b"A TRIGGER IN A VIEW")],
                placement: Placement::Anywhere,
                in_either_case: false,
            })],
            conditions: &LogicalConditions::default(),
        })
        .unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let file = pdf(&[
        &[FOUND],
        &part(WINDOW, b"one"),
        &[EXTRACTED],
        &part(VIEW, b"a trigger in a view"),
        &part(WINDOW, b"two"),
        &[EXTRACTED],
        &[ENDED],
    ]);
    let whole = scanned_by(&image, &file, &Limits::default());
    assert_eq!(whole.names(), ["Test.Named", "Test.Triggered"]);
    let without_work = scanned_by(&image, &file, &no_program_work());
    assert_eq!(
        without_work.programs_left_out(),
        [
            ("1.cbc", NotScannedCause::Limit),
            ("triggered.cbc", NotScannedCause::Limit)
        ]
    );
}
