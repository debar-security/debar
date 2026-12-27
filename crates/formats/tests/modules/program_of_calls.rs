use debar_formats::{
    ContentCollected, DecoderMemory, ObjectOrigin, ProgramBounds, ProgramBuffers, ProgramHost,
    ProgramRun, ScanTimeCharge, TriggerFacts, run_program_charged,
};
use debar_image::{
    Argument, ArgumentRange, GlobalSpan, HookRules, HostCall, NameClasses, Operand, PipeCall,
    PointerNumbering, ProgramBody, ProgramFunction, ProgramGlobals, ProgramInstruction as I,
    ProgramKind, ProgramRules, SectionRecord, SignatureProgram, SignatureProgramId,
    SignaturePrograms, Width, build_program_section,
};
use debar_matching::WorkMeter;

use crate::x86_instruction_form::form;

pub const GLOBALS: i32 = 7;
pub const FIRST_BUFFER: u64 = 8;

#[derive(Debug, Clone)]
pub enum Given {
    Word(u32),
    #[allow(dead_code)]
    Bytes(Vec<u8>),
    Answer(usize),
}

#[derive(Debug, Clone)]
pub enum Step {
    Asks(HostCall, Vec<Given>),
    Shows(usize, u32, u32),
    #[allow(dead_code)]
    Pokes(usize, u32, u8),
}

pub const FAILED: u32 = u32::MAX;

pub fn words(answers: &[u64]) -> Vec<u32> {
    answers
        .iter()
        .map(|answer| u32::try_from(answer & u64::from(u32::MAX)).unwrap())
        .collect()
}

pub fn on_pipes(call: PipeCall, words: &[u32]) -> Step {
    let words = words.iter().map(|word| Given::Word(*word)).collect();
    Step::Asks(HostCall::OnPipes(call), words)
}

pub struct Ran {
    pub run: ProgramRun,
    pub answers: Vec<u64>,
    pub shown: Vec<u8>,
}

fn count(length: usize) -> u32 {
    u32::try_from(length).unwrap()
}

fn rules() -> ProgramRules {
    ProgramRules {
        hooks: HookRules::default(),
        pointers: PointerNumbering {
            globals: GLOBALS,
            first_buffer: i32::try_from(FIRST_BUFFER).unwrap(),
            first_frame: -1,
            frame_step: -1,
            renumbered_on_return: true,
        },
        facts: Vec::new(),
        section_record: SectionRecord::default(),
        instruction_record: form(),
        largest_buffer: 1 << 30,
        most_active_frames: 100,
        largest_frame: 1 << 30,
        name_classes: NameClasses::default(),
    }
}

struct Script {
    answers: u32,
    globals: Vec<u8>,
    constants: Vec<u64>,
    arguments: Vec<Argument>,
    instructions: Vec<I>,
}

impl Script {
    fn constant(&mut self, value: u64) -> Operand {
        self.constants.push(value);
        Operand::Frame(8 * (self.answers + count(self.constants.len()) - 1))
    }

    fn word(&mut self, value: u32) -> (Operand, Width) {
        (self.constant(u64::from(value)), Width::Word)
    }

    fn given(&mut self, given: &Given) -> (Operand, Width) {
        match given {
            Given::Word(word) => self.word(*word),
            Given::Answer(at) => (Operand::Frame(8 * count(*at)), Width::Double),
            Given::Bytes(bytes) => {
                let at = u64::try_from(self.globals.len()).unwrap();
                self.globals.extend_from_slice(bytes);
                self.globals.push(0);
                let region = u64::from(GLOBALS.cast_unsigned()) << 32;
                (self.constant(region | at), Width::Double)
            }
        }
    }

    fn host(&mut self, call: HostCall, at: usize, given: &[(Operand, Width)]) {
        let first = count(self.arguments.len());
        self.arguments
            .extend(given.iter().map(|(value, width)| Argument {
                value: *value,
                width: *width,
                to: 0,
            }));
        self.instructions.push(I::Host {
            call,
            width: Width::Double,
            destination: 8 * count(at),
            arguments: ArgumentRange {
                first,
                count: count(given.len()),
            },
        });
    }

    fn moved_pointer(&mut self, at: usize, pointer: usize, by: u32) -> Operand {
        self.instructions.push(I::MemberAddress {
            destination: 8 * count(at),
            base: Operand::Frame(8 * count(pointer)),
            offset: by,
        });
        Operand::Frame(8 * count(at))
    }

    fn step(&mut self, at: usize, step: &Step) {
        match step {
            Step::Asks(call, given) => {
                let given: Vec<_> = given.iter().map(|given| self.given(given)).collect();
                self.host(*call, at, &given);
            }
            Step::Shows(pointer, by, length) => {
                let address = self.moved_pointer(at, *pointer, *by);
                let given = [(address, Width::Double), self.word(*length)];
                self.host(HostCall::WriteContent, at, &given);
            }
            Step::Pokes(pointer, by, byte) => {
                let address = self.moved_pointer(at, *pointer, *by);
                let value = self.constant(u64::from(*byte));
                self.instructions.push(I::Store {
                    width: Width::Byte,
                    value,
                    address,
                });
            }
        }
    }
}

#[derive(Clone, Copy)]
pub struct Held<'h> {
    pub buffers: &'h dyn ProgramBuffers,
    pub decoder_memory: &'h DecoderMemory,
}

pub fn ran(
    steps: &[Step],
    object: &[u8],
    Held {
        buffers,
        decoder_memory,
    }: Held<'_>,
    bounds: ProgramBounds,
) -> Ran {
    let mut script = Script {
        answers: count(steps.len()),
        globals: vec![0; 8],
        constants: Vec::new(),
        arguments: Vec::new(),
        instructions: Vec::new(),
    };
    for (at, step) in steps.iter().enumerate() {
        script.step(at, step);
    }
    let all_answers = [
        (Operand::FrameAddress(0), Width::Double),
        script.word(8 * count(steps.len())),
    ];
    script.host(HostCall::WriteContent, 0, &all_answers);
    script.instructions.push(I::ReturnNothing);
    let constants_at = 8 * script.answers;
    let section = build_program_section(
        &rules(),
        &[SignatureProgram {
            identifier: "test".to_owned(),
            kind: ProgramKind::Logical,
            from_signed_container: false,
            triggered: true,
            proven_inert: false,
            body: Some(ProgramBody {
                globals: ProgramGlobals {
                    length: count(script.globals.len()),
                    spans: vec![GlobalSpan {
                        offset: 0,
                        bytes: script.globals,
                    }],
                },
                functions: vec![ProgramFunction {
                    frame_bytes: constants_at + 8 * count(script.constants.len()),
                    constants_at,
                    constants: script.constants,
                    instructions: script.instructions,
                    arguments: script.arguments,
                }],
            }),
        }],
    )
    .unwrap();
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
        bounds,
        ScanTimeCharge {
            meter: &WorkMeter::unlimited(),
            units_for_program_work: 1,
        },
        ProgramHost {
            executable: None,
            origin: ObjectOrigin::AsGiven,
            settings: &[],
            buffers,
            content: &mut content,
            decoder_memory: decoder_memory.clone(),
        },
    )
    .unwrap();
    let mut shown = content.written.clone();
    let answers = shown.split_off(shown.len().saturating_sub(8 * steps.len()));
    Ran {
        run,
        answers: answers
            .as_chunks::<8>()
            .0
            .iter()
            .map(|word| u64::from_le_bytes(*word))
            .collect(),
        shown,
    }
}
