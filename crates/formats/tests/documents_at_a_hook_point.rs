#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

#[path = "modules/document_in_memory.rs"]
mod document_in_memory;
#[path = "modules/x86_instruction_form.rs"]
mod x86_instruction_form;

use debar_formats::{
    ContentCollected, DocumentHookPoint, DocumentPhase, GlobalsBetweenRuns, Limit, ProgramBounds,
    ProgramBuffers, ProgramBuffersInMemory, ProgramFault, ProgramHost, ProgramLimit, ProgramRun,
    RunEnd, RunsOn, ScanTimeCharge, TriggerFacts, WhereAProgramRuns, run_program_charged,
};
use debar_image::{
    Argument, ArgumentRange, Comparison, DocumentCall, DocumentPhaseAnswers, Fact, FactField,
    FactRegion, HookRules, HostAnswers, HostCall, Indicator, NameClasses, Operand,
    PointerNumbering, ProgramBody, ProgramFunction, ProgramGlobals, ProgramInstruction as I,
    ProgramKind, ProgramRules, SectionRecord, SignatureProgram, SignatureProgramId,
    SignaturePrograms, Width, build_program_section,
};
use debar_matching::WorkMeter;
use document_in_memory::DocumentInMemory;
use x86_instruction_form::form;

const MINUS_ONE: u32 = u32::MAX;
const PAST_THE_SIGN: u32 = 1 << 31;
const WORK: u64 = 1_000_000;
const HEADER_AT: u32 = 3;
const LENGTH: u32 = 60;
const PAGE: u64 = 4096;
const NUMBERS: DocumentPhaseAnswers = DocumentPhaseAnswers {
    before_its_objects_are_found: 41,
    its_objects_are_found: 42,
    an_object_is_extracted: 43,
    its_extraction_ended: 44,
};
const EVERY_PHASE: [DocumentPhase; 4] = [
    DocumentPhase::BeforeItsObjectsAreFound,
    DocumentPhase::ItsObjectsAreFound,
    DocumentPhase::AnObjectIsExtracted,
    DocumentPhase::ItsExtractionEnded,
];
const FOUND: DocumentPhase = DocumentPhase::ItsObjectsAreFound;
const ASKED_ABOUT_AN_OBJECT: [HostCall; 4] = [
    HostCall::OnTheDocument(DocumentCall::ObjectId),
    HostCall::OnTheDocument(DocumentCall::ObjectFlags),
    HostCall::OnTheDocument(DocumentCall::SetObjectFlags),
    HostCall::OnTheDocument(DocumentCall::ObjectStart),
];

#[derive(Clone, Copy)]
enum Given {
    Number(u32),
    WhatTheCallAnswered(u32),
}

use Given::{Number, WhatTheCallAnswered};

fn rules() -> ProgramRules {
    ProgramRules {
        hooks: HookRules {
            host_answers: HostAnswers {
                document_phases: NUMBERS,
                ..HostAnswers::default()
            },
            ..HookRules::default()
        },
        pointers: PointerNumbering {
            globals: 7,
            first_buffer: 8,
            first_frame: -1,
            frame_step: -1,
            renumbered_on_return: true,
        },
        facts: vec![FactRegion {
            number: 5,
            bytes: 4,
            fields: vec![FactField {
                fact: Fact::ObjectLength,
                offset: 0,
                width: Width::Word,
                count: 1,
                absent: 0,
            }],
        }],
        section_record: SectionRecord::default(),
        instruction_record: form(),
        largest_buffer: 1 << 30,
        most_active_frames: 16,
        largest_frame: 65_535,
        name_classes: NameClasses {
            by_prefix: Vec::new(),
            otherwise: Indicator::Strong,
        },
    }
}

fn program(calls: &[(HostCall, &[Given])], then: I) -> SignatureProgram {
    let answer_of = |call: u32| Operand::Frame(call.wrapping_mul(8));
    let constants_at = u32::try_from(calls.len()).unwrap().wrapping_mul(8);
    let mut constants = Vec::new();
    let mut arguments = Vec::new();
    let mut instructions = Vec::new();
    for ((call, given), at) in calls.iter().zip((0u32..).step_by(8)) {
        let first = u32::try_from(arguments.len()).unwrap();
        for given in *given {
            let (value, width) = match given {
                Number(number) => {
                    let place = u32::try_from(constants.len()).unwrap();
                    constants.push(u64::from(*number));
                    let at = place.wrapping_mul(8).wrapping_add(constants_at);
                    (Operand::Frame(at), Width::Word)
                }
                WhatTheCallAnswered(call) => (answer_of(*call), Width::Double),
            };
            arguments.push(Argument {
                value,
                width,
                to: 0,
            });
        }
        instructions.push(I::Host {
            call: *call,
            width: Width::Double,
            destination: at,
            arguments: ArgumentRange {
                first,
                count: u32::try_from(given.len()).unwrap(),
            },
        });
    }
    instructions.push(then);
    let constant_bytes = u32::try_from(constants.len()).unwrap().wrapping_mul(8);
    SignatureProgram {
        identifier: "test".to_owned(),
        kind: ProgramKind::Pdf,
        from_signed_container: false,
        triggered: false,
        proven_inert: false,
        body: Some(ProgramBody {
            globals: ProgramGlobals {
                length: 0,
                spans: Vec::new(),
            },
            functions: vec![ProgramFunction {
                frame_bytes: constants_at.wrapping_add(constant_bytes),
                constants_at,
                constants,
                instructions,
                arguments,
            }],
        }),
    }
}

fn answering_the_last(calls: &[(HostCall, &[Given])]) -> SignatureProgram {
    let last = u32::try_from(calls.len()).unwrap().wrapping_sub(1);
    program(
        calls,
        I::Return {
            width: Width::Word,
            value: Operand::Frame(last.wrapping_mul(8)),
        },
    )
}

struct Bounds<'b> {
    work: u64,
    globals: &'b GlobalsBetweenRuns,
    buffers: &'b dyn ProgramBuffers,
}

fn run_within(
    program: &SignatureProgram,
    object: &[u8],
    point: Option<DocumentHookPoint<'_>>,
    bounds: &Bounds<'_>,
) -> (ProgramRun, Vec<u8>) {
    let section = build_program_section(&rules(), std::slice::from_ref(program)).unwrap();
    let programs = SignaturePrograms::read(&section).unwrap();
    let index = programs.index().unwrap();
    let program = index.program(SignatureProgramId(0)).unwrap();
    let mut content = ContentCollected::default();
    let run = run_program_charged(
        index.rules(),
        program.code.as_ref().unwrap(),
        &object,
        TriggerFacts {
            counts: &[],
            first_offsets: &[],
        },
        ProgramBounds {
            work: bounds.work,
            state_bytes: 1 << 20,
        },
        ScanTimeCharge {
            meter: &WorkMeter::unlimited(),
            units_for_program_work: 1,
        },
        ProgramHost {
            place: &WhereAProgramRuns {
                runs_on: point.map_or(RunsOn::AnyObject, |point| {
                    RunsOn::ADocument(point, bounds.globals)
                }),
                ..WhereAProgramRuns::ANYWHERE
            },
            buffers: bounds.buffers,
            content: &mut content,
        },
    )
    .unwrap();
    (run, content.written)
}

struct Pdf {
    bytes: Vec<u8>,
    document: DocumentInMemory,
}

impl Pdf {
    fn holding(objects: impl IntoIterator<Item = (u32, u32, u32)>) -> Self {
        let mut document = DocumentInMemory::holding(objects);
        document.header_at = HEADER_AT;
        document.length_from_its_header = LENGTH;
        Self {
            bytes: (0..).take(63).collect(),
            document,
        }
    }

    fn of_four_objects() -> Self {
        Self::holding([
            (7, 5, 0x8000_0001),
            (9, 20, 2),
            (7, 23, 3),
            (MINUS_ONE, 50, 4),
        ])
    }

    fn point(&self, phase: DocumentPhase) -> DocumentHookPoint<'_> {
        DocumentHookPoint {
            phase,
            document: &self.document,
        }
    }

    fn end_at(&self, phase: DocumentPhase, calls: &[(HostCall, &[Given])]) -> RunEnd {
        run_within(
            &answering_the_last(calls),
            &self.bytes,
            Some(self.point(phase)),
            &Bounds {
                work: WORK,
                globals: &GlobalsBetweenRuns::default(),
                buffers: &ProgramBuffersInMemory::bounded_by(None),
            },
        )
        .0
        .end
    }

    fn told_at(&self, phase: DocumentPhase, call: HostCall, given: &[Given]) -> u32 {
        returned(&self.end_at(phase, &[(call, given)]))
    }

    fn told(&self, call: HostCall, given: &[Given]) -> u32 {
        self.told_at(FOUND, call, given)
    }

    fn copied(&self, index: u32, amount: u32) -> Option<Vec<u8>> {
        let copying = [
            (
                HostCall::OnTheDocument(DocumentCall::ObjectBytes),
                &[Number(index), Number(amount)][..],
            ),
            (
                HostCall::WriteContent,
                &[WhatTheCallAnswered(0), Number(amount)][..],
            ),
        ];
        if self.is_nowhere_at(FOUND, index, amount) {
            return None;
        }
        let (run, written) = run_within(
            &answering_the_last(&copying),
            &self.bytes,
            Some(self.point(FOUND)),
            &Bounds {
                work: WORK,
                globals: &GlobalsBetweenRuns::default(),
                buffers: &ProgramBuffersInMemory::bounded_by(None),
            },
        );
        assert_eq!(returned(&run.end), amount);
        Some(written)
    }

    fn is_nowhere_at(&self, phase: DocumentPhase, index: u32, amount: u32) -> bool {
        let mut asking = program(
            &[(
                HostCall::OnTheDocument(DocumentCall::ObjectBytes),
                &[Number(index), Number(amount)],
            )],
            I::Compare {
                comparison: Comparison::Equal,
                width: Width::Double,
                destination: 0,
                left: Operand::Frame(0),
                right: Operand::Zero,
            },
        );
        asking.body.as_mut().unwrap().functions[0]
            .instructions
            .push(I::Return {
                width: Width::Bit,
                value: Operand::Frame(0),
            });
        let (run, _) = run_within(
            &asking,
            &self.bytes,
            Some(self.point(phase)),
            &Bounds {
                work: WORK,
                globals: &GlobalsBetweenRuns::default(),
                buffers: &ProgramBuffersInMemory::bounded_by(None),
            },
        );
        returned(&run.end) == 1
    }
}

fn returned(end: &RunEnd) -> u32 {
    match end {
        RunEnd::Finished { result, .. } => *result,
        other => panic!("the run did not finish: {other:?}"),
    }
}

#[test]
fn a_program_is_told_the_point_it_runs_at_and_which_object_was_extracted() {
    let pdf = Pdf::of_four_objects();
    let told = |call| EVERY_PHASE.map(|phase| pdf.told_at(phase, call, &[]));
    assert_eq!(
        told(HostCall::OnTheDocument(DocumentCall::Phase)),
        [41, 42, 43, 44]
    );
    assert_eq!(
        told(HostCall::OnTheDocument(DocumentCall::ExtractedObject)),
        [MINUS_ONE, MINUS_ONE, 0, MINUS_ONE]
    );
}

#[test]
fn a_program_reads_and_changes_the_flags_of_the_document_and_every_bit_is_kept() {
    let pdf = Pdf::of_four_objects();
    pdf.document.flags.set(0x8000_4001);
    assert_eq!(
        pdf.told(HostCall::OnTheDocument(DocumentCall::Flags), &[]),
        0x8000_4001
    );
    assert_eq!(
        pdf.told(
            HostCall::OnTheDocument(DocumentCall::SetFlags),
            &[Number(MINUS_ONE)]
        ),
        0
    );
    assert_eq!(pdf.document.flags.get(), MINUS_ONE);
    assert_eq!(
        pdf.told(HostCall::OnTheDocument(DocumentCall::Flags), &[]),
        MINUS_ONE
    );
}

#[test]
fn an_object_is_known_by_its_index_alone_and_no_other_index_is_one() {
    let pdf = Pdf::of_four_objects();
    assert_eq!(
        pdf.told(HostCall::OnTheDocument(DocumentCall::ObjectCount), &[]),
        4
    );
    let told = |call| [0, 1, 2, 3].map(|index| pdf.told(call, &[Number(index)]));
    assert_eq!(
        told(HostCall::OnTheDocument(DocumentCall::ObjectId)),
        [7, 9, 7, MINUS_ONE]
    );
    assert_eq!(
        told(HostCall::OnTheDocument(DocumentCall::ObjectFlags)),
        [0x8000_0001, 2, 3, 4]
    );
    assert_eq!(
        told(HostCall::OnTheDocument(DocumentCall::ObjectStart)),
        [8, 23, 26, 53]
    );
    for outside in [4, PAST_THE_SIGN, MINUS_ONE] {
        for call in ASKED_ABOUT_AN_OBJECT {
            assert_eq!(
                pdf.told(call, &[Number(outside), Number(0)]),
                MINUS_ONE,
                "{call:?} {outside}"
            );
        }
        assert_eq!(
            pdf.told(
                HostCall::OnTheDocument(DocumentCall::ObjectSize),
                &[Number(outside)]
            ),
            0,
            "{outside}"
        );
    }
}

#[test]
fn a_program_changes_the_flags_of_the_object_it_names_and_of_no_other() {
    let pdf = Pdf::of_four_objects();
    assert_eq!(
        pdf.told(
            HostCall::OnTheDocument(DocumentCall::SetObjectFlags),
            &[Number(1), Number(0xf000_000f)]
        ),
        0
    );
    let flags: Vec<u32> = pdf
        .document
        .objects
        .iter()
        .map(|object| object.flags.get())
        .collect();
    assert_eq!(flags, [0x8000_0001, 0xf000_000f, 3, 4]);
}

#[test]
fn flags_a_run_changed_before_it_failed_stay_changed() {
    let pdf = Pdf::of_four_objects();
    let end = pdf.end_at(
        FOUND,
        &[
            (
                HostCall::OnTheDocument(DocumentCall::SetFlags),
                &[Number(6)],
            ),
            (
                HostCall::OnTheDocument(DocumentCall::SetObjectFlags),
                &[Number(0), Number(MINUS_ONE)],
            ),
            (
                HostCall::OnTheDocument(DocumentCall::ObjectBytes),
                &[Number(MINUS_ONE), Number(0)],
            ),
        ],
    );
    assert_eq!(end, RunEnd::Fault(ProgramFault::OutsideRegion));
    assert_eq!(pdf.document.flags.get(), 6);
    assert_eq!(pdf.document.objects[0].flags.get(), MINUS_ONE);
}

#[test]
fn the_first_object_with_an_id_is_the_one_found() {
    let pdf = Pdf::of_four_objects();
    for (id, index) in [
        (7, 0),
        (9, 1),
        (MINUS_ONE, 3),
        (8, MINUS_ONE),
        (0, MINUS_ONE),
    ] {
        assert_eq!(
            pdf.told(
                HostCall::OnTheDocument(DocumentCall::FindObject),
                &[Number(id)]
            ),
            index,
            "{id}"
        );
    }
}

#[test]
fn an_object_reaches_to_four_bytes_before_the_next_and_the_last_to_the_end_of_the_document() {
    let pdf = Pdf::of_four_objects();
    let sizes = |phase| {
        [0, 1, 2, 3].map(|index| {
            pdf.told_at(
                phase,
                HostCall::OnTheDocument(DocumentCall::ObjectSize),
                &[Number(index)],
            )
        })
    };
    for phase in [
        DocumentPhase::ItsObjectsAreFound,
        DocumentPhase::ItsExtractionEnded,
    ] {
        assert_eq!(sizes(phase), [11, MINUS_ONE, 23, 10], "{phase:?}");
    }
    assert_eq!(sizes(DocumentPhase::AnObjectIsExtracted), [0; 4]);
    let wrapping = Pdf::holding([(1, 40, 0), (2, 10, 0), (3, MINUS_ONE, 0)]);
    assert_eq!(
        [0, 1, 2].map(|index| wrapping.told(
            HostCall::OnTheDocument(DocumentCall::ObjectSize),
            &[Number(index)]
        )),
        [30u32.wrapping_neg().wrapping_sub(4), MINUS_ONE - 14, 61]
    );
    assert_eq!(
        wrapping.told(
            HostCall::OnTheDocument(DocumentCall::ObjectStart),
            &[Number(2)]
        ),
        HEADER_AT - 1
    );
}

#[test]
fn the_bytes_of_an_object_are_those_of_the_file_at_its_start_counted_from_the_first_byte() {
    let pdf = Pdf::of_four_objects();
    let bytes = |from: u8, count| Some((from..).take(count).collect::<Vec<u8>>());
    assert_eq!(pdf.copied(0, 1), bytes(5, 1));
    assert_eq!(pdf.copied(0, 11), bytes(5, 11));
    assert_eq!(pdf.copied(0, 12), None);
    assert_eq!(pdf.copied(3, 10), bytes(50, 10));
    assert_eq!(pdf.copied(3, 11), None);
    assert_eq!(pdf.copied(1, 43), bytes(20, 43));
    assert_eq!(pdf.copied(1, 44), None);
    assert_eq!(pdf.copied(1, MINUS_ONE), None);
    assert_eq!(pdf.copied(0, 0), None);
    for unknown in [4, PAST_THE_SIGN, MINUS_ONE] {
        assert_eq!(pdf.copied(unknown, 1), None, "{unknown}");
        assert_eq!(pdf.copied(unknown, MINUS_ONE), None, "{unknown}");
    }
    let starting_past_the_file = Pdf::holding([(1, 63, 0), (2, MINUS_ONE, 0)]);
    assert_eq!(starting_past_the_file.copied(0, 1), None);
    assert_eq!(starting_past_the_file.copied(1, 1), None);
}

#[test]
fn an_object_longer_than_a_piece_is_copied_whole() {
    let length = 10_000u32;
    let mut pdf = Pdf::holding([(1, 1, 0)]);
    pdf.bytes = (0..=u8::MAX).cycle().take(10_001).collect();
    pdf.document.length_from_its_header = length + 1;
    assert_eq!(pdf.copied(0, length).unwrap(), pdf.bytes[1..]);
}

#[test]
fn no_bytes_of_an_object_that_is_not_there_end_the_run_as_a_fault() {
    let asking = |pdf: &Pdf, phase, index| {
        pdf.end_at(
            phase,
            &[(
                HostCall::OnTheDocument(DocumentCall::ObjectBytes),
                &[Number(index), Number(0)],
            )],
        )
    };
    let fault = RunEnd::Fault(ProgramFault::OutsideRegion);
    let pdf = Pdf::of_four_objects();
    for unknown in [4, PAST_THE_SIGN, MINUS_ONE] {
        assert_eq!(asking(&pdf, FOUND, unknown), fault, "{unknown}");
    }
    let without_objects = Pdf::holding([]);
    for phase in EVERY_PHASE {
        assert_eq!(asking(&without_objects, phase, 0), fault, "{phase:?}");
    }
}

#[test]
fn at_an_extracted_object_no_object_has_bytes() {
    let pdf = Pdf::of_four_objects();
    for amount in [0, 1, MINUS_ONE] {
        assert!(
            pdf.is_nowhere_at(DocumentPhase::AnObjectIsExtracted, 0, amount),
            "{amount}"
        );
    }
}

#[test]
fn a_call_about_a_document_in_a_run_without_one_ends_the_run_as_a_fault() {
    for call in [
        HostCall::OnTheDocument(DocumentCall::ObjectCount),
        HostCall::OnTheDocument(DocumentCall::Flags),
        HostCall::OnTheDocument(DocumentCall::SetFlags),
        HostCall::OnTheDocument(DocumentCall::FindObject),
        HostCall::OnTheDocument(DocumentCall::ObjectSize),
        HostCall::OnTheDocument(DocumentCall::ObjectId),
        HostCall::OnTheDocument(DocumentCall::ObjectFlags),
        HostCall::OnTheDocument(DocumentCall::SetObjectFlags),
        HostCall::OnTheDocument(DocumentCall::ObjectStart),
        HostCall::OnTheDocument(DocumentCall::Phase),
        HostCall::OnTheDocument(DocumentCall::ExtractedObject),
    ] {
        let (run, _) = run_within(
            &answering_the_last(&[(call, &[Number(0), Number(0)])]),
            b"",
            None,
            &Bounds {
                work: WORK,
                globals: &GlobalsBetweenRuns::default(),
                buffers: &ProgramBuffersInMemory::bounded_by(None),
            },
        );
        assert_eq!(run.end, RunEnd::Fault(ProgramFault::Malformed), "{call:?}");
    }
}

fn repeating(call: HostCall, given: &[Given]) -> SignatureProgram {
    program(&[(call, given)], I::Jump { to: 0 })
}

#[test]
fn a_program_copying_an_object_for_ever_is_stopped_by_the_bound_on_its_buffers() {
    let pdf = Pdf::of_four_objects();
    let buffers = ProgramBuffersInMemory::bounded_by(Some(PAGE * 8));
    let (run, _) = run_within(
        &repeating(
            HostCall::OnTheDocument(DocumentCall::ObjectBytes),
            &[Number(0), Number(11)],
        ),
        &pdf.bytes,
        Some(pdf.point(FOUND)),
        &Bounds {
            work: WORK,
            globals: &GlobalsBetweenRuns::default(),
            buffers: &buffers,
        },
    );
    assert_eq!(
        run.end,
        RunEnd::LimitReached(ProgramLimit::Buffers(Limit::ProgramBuffers))
    );
    assert!(buffers.allocate(u32::try_from(PAGE * 8).unwrap()).is_ok());
}

#[test]
fn a_program_asking_for_ever_is_stopped_by_the_bound_on_its_work() {
    let pdf = Pdf::of_four_objects();
    for (call, given) in [
        (
            HostCall::OnTheDocument(DocumentCall::ObjectBytes),
            vec![Number(0), Number(12)],
        ),
        (
            HostCall::OnTheDocument(DocumentCall::ObjectSize),
            vec![Number(0)],
        ),
        (
            HostCall::OnTheDocument(DocumentCall::FindObject),
            vec![Number(9)],
        ),
        (
            HostCall::OnTheDocument(DocumentCall::SetObjectFlags),
            vec![Number(0), Number(1)],
        ),
    ] {
        let (run, _) = run_within(
            &repeating(call, &given),
            &pdf.bytes,
            Some(pdf.point(FOUND)),
            &Bounds {
                work: 10_000,
                globals: &GlobalsBetweenRuns::default(),
                buffers: &ProgramBuffersInMemory::bounded_by(None),
            },
        );
        assert_eq!(
            run.end,
            RunEnd::LimitReached(ProgramLimit::Work),
            "{call:?}"
        );
        assert!(run.work <= 10_000, "{call:?}: {}", run.work);
    }
}

#[test]
fn a_program_reading_what_it_wrote_finds_the_bytes_of_an_object_there() {
    let pdf = Pdf::of_four_objects();
    let calls: [(HostCall, &[Given]); 5] = [
        (
            HostCall::OnTheDocument(DocumentCall::ObjectBytes),
            &[Number(1), Number(20)],
        ),
        (
            HostCall::WriteContent,
            &[WhatTheCallAnswered(0), Number(20)],
        ),
        (HostCall::SwitchInput, &[Number(1)]),
        (
            HostCall::OnTheDocument(DocumentCall::ObjectBytes),
            &[Number(0), Number(2)],
        ),
        (HostCall::WriteContent, &[WhatTheCallAnswered(3), Number(2)]),
    ];
    let (run, written) = run_within(
        &answering_the_last(&calls),
        &pdf.bytes,
        Some(pdf.point(FOUND)),
        &Bounds {
            work: WORK,
            globals: &GlobalsBetweenRuns::default(),
            buffers: &ProgramBuffersInMemory::bounded_by(None),
        },
    );
    assert_eq!(returned(&run.end), 2);
    assert_eq!(written[20..], [25, 26]);
}

#[test]
fn a_run_at_a_point_of_a_document_is_charged_for_its_set_up() {
    let pdf = Pdf::of_four_objects();
    let doing_nothing = program(&[], I::ReturnNothing);
    let work_at = |point| {
        run_within(
            &doing_nothing,
            &pdf.bytes,
            point,
            &Bounds {
                work: WORK,
                globals: &GlobalsBetweenRuns::default(),
                buffers: &ProgramBuffersInMemory::bounded_by(None),
            },
        )
        .0
        .work
    };
    assert_eq!(work_at(Some(pdf.point(FOUND))), work_at(None) + 64);
}

#[test]
fn each_call_about_the_document_is_charged_for_what_it_reads_changes_and_copies() {
    const INSTRUCTION: u64 = 1;
    let work_for = |objects: u32, calls: &[(HostCall, &[Given])]| {
        let mut pdf = Pdf::holding((0..objects).map(|number| (number, 0, 0)));
        pdf.bytes = vec![b'x'; 1 << 20];
        pdf.document.length_from_its_header = 1 << 20;
        let (run, _) = run_within(
            &answering_the_last(calls),
            &pdf.bytes,
            Some(pdf.point(FOUND)),
            &Bounds {
                work: WORK,
                globals: &GlobalsBetweenRuns::default(),
                buffers: &ProgramBuffersInMemory::bounded_by(None),
            },
        );
        assert!(matches!(run.end, RunEnd::Finished { .. }));
        run.work
    };
    let charged_beyond_its_arguments = |objects: u32, call: DocumentCall, given: &[Given]| {
        let call = (HostCall::OnTheDocument(call), given);
        let arguments = u64::try_from(given.len()).unwrap();
        work_for(objects, &[call, call]) - work_for(objects, &[call]) - INSTRUCTION - arguments
    };
    for (call, given, work) in [
        (DocumentCall::ObjectCount, &[][..], 0),
        (DocumentCall::Flags, &[], 0),
        (DocumentCall::Phase, &[], 0),
        (DocumentCall::ExtractedObject, &[], 0),
        (DocumentCall::ObjectId, &[Number(0)], 1),
        (DocumentCall::ObjectFlags, &[Number(0)], 1),
        (DocumentCall::ObjectStart, &[Number(0)], 1),
        (DocumentCall::SetObjectFlags, &[Number(0), Number(1)], 1),
        (DocumentCall::ObjectSize, &[Number(0)], 2),
        (DocumentCall::ObjectBytes, &[Number(9), Number(1)], 2),
    ] {
        assert_eq!(
            charged_beyond_its_arguments(1, call, given),
            work,
            "{call:?}"
        );
    }
    for (objects, work) in [(1, 5), (2, 6), (1_000, 14), (65_536, 21)] {
        for id in [0, MINUS_ONE] {
            assert_eq!(
                charged_beyond_its_arguments(objects, DocumentCall::FindObject, &[Number(id)]),
                work,
                "{objects} objects, id {id}"
            );
        }
    }
    for (bytes, work_of_pages, work_of_bytes) in [
        (1u32, 228, 1),
        (4_096, 228, 34),
        (4_097, 456, 34),
        (1 << 20, 58_255, 8_526),
    ] {
        assert_eq!(
            charged_beyond_its_arguments(1, DocumentCall::ObjectBytes, &[Number(0), Number(bytes)]),
            2 + 12 + work_of_pages + work_of_bytes,
            "{bytes} bytes"
        );
    }
}
