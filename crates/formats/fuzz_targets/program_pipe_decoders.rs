#![forbid(unsafe_code)]
#![no_main]

#[path = "../tests/modules/x86_instruction_form.rs"]
mod x86_instruction_form;

use std::io::Read;

use debar_formats::{
    ContentCollected, DecoderMemory, ObjectOrigin, ProgramBounds, ProgramBuffers,
    ProgramBuffersInMemory, ProgramHost, RunEnd, ScanTimeCharge, TriggerFacts, run_program_charged,
};
use debar_image::{
    Argument, ArgumentRange, HookRules, HostCall, NameClasses, Operand, PipeCall, PointerNumbering,
    ProgramBody, ProgramFunction, ProgramGlobals, ProgramInstruction, ProgramKind, ProgramRules,
    SectionRecord, SignatureProgram, SignatureProgramId, SignaturePrograms, StreamCall, Width,
    build_program_section,
};
use debar_matching::WorkMeter;
use flate2::read::ZlibDecoder;
use x86_instruction_form::form;

const WORK: u64 = 2_000_000;
const STATE_BYTES: u64 = 1 << 20;
const BUFFER_BYTES: u64 = 8 << 20;
const DECODER_MEMORY: u64 = 8 << 20;
const ROOM: u32 = 60_000;
const PIECES: usize = 200;
const GLOBALS: i32 = 7;
const LZMA_HEADER: usize = 13;
const SOURCE: u64 = 0;
const TARGET: u64 = 1;
const STREAM: u64 = 0;
const POINTER_AT: u32 = 0;
const WHOLE_TARGET_AT: u32 = 8;
const ANSWER_AT: u32 = 16;
const CONSTANTS_AT: u32 = 24;
const WINDOWS: [i32; 10] = [15, 47, -15, -8, 0, 8, 9, 31, 24, 7];

#[derive(Clone, Copy)]
struct Kind {
    open: StreamCall,
    decode: StreamCall,
    close: StreamCall,
    ended: u32,
}

const INFLATE: Kind = Kind {
    open: StreamCall::OpenInflate,
    decode: StreamCall::DecodeInflate,
    close: StreamCall::CloseInflate,
    ended: 1,
};
const LZMA: Kind = Kind {
    open: StreamCall::OpenLzma,
    decode: StreamCall::DecodeLzma,
    close: StreamCall::CloseLzma,
    ended: 2,
};
const BZIP2: Kind = Kind {
    open: StreamCall::OpenBzip2,
    decode: StreamCall::DecodeBzip2,
    close: StreamCall::CloseBzip2,
    ended: 4,
};

fn fuzzed(data: &[u8]) {
    let Some(([kind, window, piece], stream)) = data.split_first_chunk() else {
        return;
    };
    if stream.is_empty() {
        return;
    }
    let kind = match kind % 3 {
        0 => INFLATE,
        1 => LZMA,
        _ => BZIP2,
    };
    let window = WINDOWS
        .get(usize::from(*window).checked_rem(WINDOWS.len()).unwrap_or(0))
        .copied()
        .unwrap_or(0);
    let piece = usize::from(*piece)
        .max(1)
        .max(stream.len().div_ceil(PIECES));
    let whole = decoded(kind, window, stream, stream.len());
    let by_pieces = decoded(kind, window, stream, piece);
    let (Some(whole), Some(by_pieces)) = (whole, by_pieces) else {
        return;
    };
    let is_undamaged = match kind.open {
        StreamCall::OpenInflate => window == 15 && is_sound_zlib(stream),
        _ => true,
    };
    if is_undamaged && whole.answers.first() == Some(&kind.ended) {
        assert!(by_pieces.answers.contains(&kind.ended));
        assert!(whole.made == by_pieces.made);
    }
}

fn is_sound_zlib(stream: &[u8]) -> bool {
    let room = u64::from(ROOM).saturating_add(1);
    ZlibDecoder::new(stream)
        .take(room)
        .read_to_end(&mut Vec::new())
        .is_ok()
}

struct Decoded {
    answers: Vec<u32>,
    made: Vec<u8>,
}

#[derive(Default)]
struct Script {
    constants: Vec<u64>,
    arguments: Vec<Argument>,
    instructions: Vec<ProgramInstruction>,
}

impl Script {
    fn constant(&mut self, value: u64) -> Operand {
        let at = u32::try_from(self.constants.len()).unwrap_or(0);
        self.constants.push(value);
        Operand::Frame(CONSTANTS_AT.saturating_add(at.saturating_mul(8)))
    }

    fn word(&mut self, value: u64) -> (Operand, Width) {
        (self.constant(value), Width::Word)
    }

    fn asks(&mut self, call: HostCall, destination: u32, given: &[(Operand, Width)]) {
        let first = u32::try_from(self.arguments.len()).unwrap_or(0);
        self.arguments
            .extend(given.iter().map(|(value, width)| Argument {
                value: *value,
                width: *width,
                to: 0,
            }));
        self.instructions.push(ProgramInstruction::Host {
            call,
            width: Width::Double,
            destination,
            arguments: ArgumentRange {
                first,
                count: u32::try_from(given.len()).unwrap_or(0),
            },
        });
    }

    fn on_pipes(&mut self, call: PipeCall, destination: u32, words: &[u64]) {
        let given: Vec<_> = words.iter().map(|word| self.word(*word)).collect();
        self.asks(HostCall::OnPipes(call), destination, &given);
    }

    fn on_streams(&mut self, call: StreamCall, words: &[u64]) {
        let given: Vec<_> = words.iter().map(|word| self.word(*word)).collect();
        self.asks(HostCall::OnStreams(call), ANSWER_AT, &given);
    }

    fn feeds(&mut self, length: u64) {
        self.on_pipes(PipeCall::PointToRoom, POINTER_AT, &[SOURCE, length]);
        let given = [
            (Operand::Frame(POINTER_AT), Width::Double),
            self.word(length),
        ];
        self.asks(HostCall::ReadObject, ANSWER_AT, &given);
        self.on_pipes(PipeCall::BytesWereWritten, ANSWER_AT, &[SOURCE, length]);
    }

    fn keeps_the_answer(&mut self, at: u64) {
        let globals = u64::from(GLOBALS.cast_unsigned()) << 32;
        let address = self.constant(globals | at.saturating_mul(4));
        self.instructions.push(ProgramInstruction::Store {
            width: Width::Word,
            value: Operand::Frame(ANSWER_AT),
            address,
        });
    }
}

fn length_of(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(0)
}

fn decoded(kind: Kind, window: i32, stream: &[u8], piece: usize) -> Option<Decoded> {
    let mut script = Script::default();
    let room = u64::from(ROOM);
    script.on_pipes(PipeCall::MakePipe, ANSWER_AT, &[length_of(stream.len())]);
    script.on_pipes(PipeCall::MakePipe, ANSWER_AT, &[room]);
    script.on_pipes(PipeCall::PointToRoom, WHOLE_TARGET_AT, &[TARGET, room]);
    let first = piece.max(LZMA_HEADER).min(stream.len());
    script.feeds(length_of(first));
    let window = u64::from(window.cast_unsigned());
    let given = match kind.open {
        StreamCall::OpenInflate => vec![SOURCE, TARGET, window],
        _ => vec![SOURCE, TARGET],
    };
    script.on_streams(kind.open, &given);
    let behind = stream.get(first..).unwrap_or_default();
    let mut answers = 0u64;
    for fed in std::iter::once(0).chain(behind.chunks(piece).map(<[u8]>::len)) {
        if fed > 0 {
            script.feeds(length_of(fed));
        }
        script.on_streams(kind.decode, &[STREAM]);
        script.keeps_the_answer(answers);
        answers = answers.saturating_add(1);
    }
    script.on_streams(kind.close, &[STREAM]);
    let globals = u64::from(GLOBALS.cast_unsigned()) << 32;
    let given = [
        (script.constant(globals), Width::Double),
        script.word(answers.saturating_mul(4)),
    ];
    script.asks(HostCall::WriteContent, ANSWER_AT, &given);
    let given = [
        (Operand::Frame(WHOLE_TARGET_AT), Width::Double),
        script.word(room),
    ];
    script.asks(HostCall::WriteContent, ANSWER_AT, &given);
    script.instructions.push(ProgramInstruction::ReturnNothing);
    let written = written_by(script, u32::try_from(answers).ok()?, stream)?;
    let (answers, made) =
        written.split_at_checked(written.len().checked_sub(usize::try_from(ROOM).ok()?)?)?;
    Some(Decoded {
        answers: answers
            .as_chunks()
            .0
            .iter()
            .map(|answer| u32::from_le_bytes(*answer))
            .collect(),
        made: made.to_vec(),
    })
}

fn written_by(script: Script, answers: u32, stream: &[u8]) -> Option<Vec<u8>> {
    let constant_bytes = u32::try_from(script.constants.len())
        .ok()?
        .saturating_mul(8);
    let program = SignatureProgram {
        identifier: "fuzz-decoders".to_owned(),
        kind: ProgramKind::Logical,
        from_signed_container: false,
        triggered: true,
        proven_inert: false,
        body: Some(ProgramBody {
            globals: ProgramGlobals {
                length: answers.saturating_mul(4),
                spans: Vec::new(),
            },
            functions: vec![ProgramFunction {
                frame_bytes: CONSTANTS_AT.saturating_add(constant_bytes),
                constants_at: CONSTANTS_AT,
                constants: script.constants,
                instructions: script.instructions,
                arguments: script.arguments,
            }],
        }),
    };
    let section = build_program_section(&rules(), std::slice::from_ref(&program)).ok()?;
    let programs = SignaturePrograms::read(&section).ok()?;
    let index = programs.index().ok()?;
    let code = index.program(SignatureProgramId(0))?.code.as_ref()?;
    let buffers = ProgramBuffersInMemory::bounded_by(Some(BUFFER_BYTES));
    let meter = WorkMeter::unlimited();
    let mut content = ContentCollected::default();
    let run = run_program_charged(
        index.rules(),
        code,
        &stream,
        TriggerFacts {
            counts: &[1],
            first_offsets: &[Some(0)],
        },
        ProgramBounds {
            work: WORK,
            state_bytes: STATE_BYTES,
        },
        ScanTimeCharge {
            meter: &meter,
            units_for_program_work: 2,
        },
        ProgramHost {
            executable: None,
            origin: ObjectOrigin::AsGiven,
            settings: &[],
            buffers: &buffers,
            content: &mut content,
            decoder_memory: DecoderMemory::of_its_own(DECODER_MEMORY),
        },
    )
    .ok()?;
    assert!(run.work <= WORK);
    assert!(
        buffers
            .allocate(u32::try_from(BUFFER_BYTES).unwrap_or(u32::MAX))
            .is_ok()
    );
    assert!(!matches!(run.end, RunEnd::Fault(_)));
    matches!(run.end, RunEnd::Finished { .. }).then_some(content.written)
}

fn rules() -> ProgramRules {
    ProgramRules {
        hooks: HookRules::default(),
        pointers: PointerNumbering {
            globals: GLOBALS,
            first_buffer: 8,
            first_frame: -1,
            frame_step: -1,
            renumbered_on_return: true,
        },
        facts: Vec::new(),
        section_record: SectionRecord::default(),
        instruction_record: form(),
        largest_buffer: 1 << 30,
        most_active_frames: 2,
        largest_frame: 1 << 30,
        name_classes: NameClasses::default(),
    }
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
