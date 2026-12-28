use debar_image::{
    Argument, ArgumentRange, Arithmetic, HostCall, Operand, PipeCall, ProgramFunction,
    ProgramInstruction as Instruction, SignatureProgram, Width,
};

use super::program_parts::{no_globals, program, word_argument};

const TURN_AT: u32 = 0;
const ANSWER_AT: u32 = 8;
const LOADED_AT: u32 = 16;
const POINTER_AT: u32 = 24;
const CONSTANTS_AT: u32 = 32;

#[derive(Clone, Copy)]
pub enum Given {
    Word(u32),
    TurnPlus(u32),
    Pointer,
}

#[derive(Clone)]
pub enum Step {
    Asks(HostCall, Vec<Given>, u32),
    LoadsFromThePointer,
    StoresThroughThePointer,
}

pub struct LoopOverPipes {
    pub program: SignatureProgram,
    pub object: Vec<u8>,
}

pub fn pipe(call: PipeCall, given: &[Given]) -> Step {
    let into = if matches!(call, PipeCall::PointToUnread | PipeCall::PointToRoom) {
        POINTER_AT
    } else {
        ANSWER_AT
    };
    Step::Asks(HostCall::OnPipes(call), given.to_vec(), into)
}

pub fn named(kind: &str) -> Option<LoopOverPipes> {
    use Given::{TurnPlus, Word};
    use PipeCall::{
        BytesWereRead, BytesWereWritten, FinishPipe, MakePipe, MakePipeOverInput, PointToRoom,
        PointToUnread, RoomToWrite, UnreadBytes,
    };
    let no_text = [1, 0, 0xff, 2].repeat(25_000);
    let over = |before: &[Step], repeated: &[Step]| {
        Some(LoopOverPipes {
            program: looped(before, repeated),
            object: no_text.clone(),
        })
    };
    let two_pipes = [
        pipe(MakePipe, &[Word(4_096)]),
        pipe(MakePipeOverInput, &[Word(0)]),
    ];
    match kind {
        "pipe-places" => over(
            &two_pipes,
            &[
                pipe(BytesWereWritten, &[Word(0), Word(2)]),
                pipe(UnreadBytes, &[Word(0)]),
                pipe(RoomToWrite, &[Word(0)]),
                pipe(BytesWereRead, &[Word(0), Word(1)]),
            ],
        ),
        "pipe-pointers" => over(
            &two_pipes,
            &[
                pipe(PointToRoom, &[Word(0), Word(9)]),
                Step::StoresThroughThePointer,
                pipe(PointToUnread, &[Word(1), Word(9)]),
                Step::LoadsFromThePointer,
            ],
        ),
        "pipe-copies-of-the-input" => over(
            &two_pipes,
            &[
                pipe(PointToUnread, &[Word(1), Word(8_192)]),
                Step::StoresThroughThePointer,
            ],
        ),
        "pipes-made" => over(
            &[],
            &[
                pipe(MakePipe, &[Word(4_096)]),
                pipe(FinishPipe, &[TurnPlus(0)]),
            ],
        ),
        "shortest-pipes-made" => over(
            &[],
            &[pipe(MakePipe, &[Word(1)]), pipe(FinishPipe, &[TurnPlus(0)])],
        ),
        "long-pipes-made" => over(
            &[],
            &[
                pipe(MakePipe, &[Word(4 << 20)]),
                pipe(FinishPipe, &[TurnPlus(0)]),
            ],
        ),
        _ => None,
    }
}

struct Loop {
    constants: Vec<u64>,
    arguments: Vec<Argument>,
    instructions: Vec<Instruction>,
}

fn index_of(length: usize) -> u32 {
    u32::try_from(length).unwrap_or(0)
}

impl Loop {
    fn constant(&mut self, value: u32) -> Operand {
        let at = index_of(self.constants.len()).saturating_mul(8);
        self.constants.push(u64::from(value));
        Operand::Frame(at.saturating_add(CONSTANTS_AT))
    }

    fn add(&mut self, destination: u32, left: Operand, right: Operand) {
        self.instructions.push(Instruction::Arithmetic {
            operation: Arithmetic::Add,
            width: Width::Word,
            destination,
            left,
            right,
        });
    }

    fn step(&mut self, step: &Step) {
        let address = Operand::Frame(POINTER_AT);
        match step {
            Step::Asks(call, given, into) => {
                let first = index_of(self.arguments.len());
                let count = index_of(given.len());
                for given in given {
                    let value = match given {
                        Given::Word(word) => self.constant(*word),
                        Given::Pointer => address,
                        Given::TurnPlus(0) => Operand::Frame(TURN_AT),
                        Given::TurnPlus(more) => {
                            let more = self.constant(*more);
                            self.add(LOADED_AT, Operand::Frame(TURN_AT), more);
                            Operand::Frame(LOADED_AT)
                        }
                    };
                    let mut argument = word_argument(value, 0);
                    if matches!(given, Given::Pointer) {
                        argument.width = Width::Double;
                    }
                    self.arguments.push(argument);
                }
                self.instructions.push(Instruction::Host {
                    call: *call,
                    width: Width::Double,
                    destination: *into,
                    arguments: ArgumentRange { first, count },
                });
            }
            Step::LoadsFromThePointer => self.instructions.push(Instruction::Load {
                width: Width::Word,
                destination: LOADED_AT,
                address,
            }),
            Step::StoresThroughThePointer => self.instructions.push(Instruction::Store {
                width: Width::Word,
                value: Operand::Frame(TURN_AT),
                address,
            }),
        }
    }
}

pub fn looped(before: &[Step], repeated: &[Step]) -> SignatureProgram {
    let mut made = Loop {
        constants: Vec::new(),
        arguments: Vec::new(),
        instructions: Vec::new(),
    };
    for step in before {
        made.step(step);
    }
    let start = index_of(made.instructions.len());
    for step in repeated {
        made.step(step);
    }
    let one = made.constant(1);
    made.add(TURN_AT, Operand::Frame(TURN_AT), one);
    made.instructions.push(Instruction::Jump { to: start });
    let constant_bytes = index_of(made.constants.len()).saturating_mul(8);
    program(
        no_globals(),
        vec![ProgramFunction {
            frame_bytes: constant_bytes.saturating_add(CONSTANTS_AT),
            constants_at: CONSTANTS_AT,
            constants: made.constants,
            instructions: made.instructions,
            arguments: made.arguments,
        }],
    )
}
