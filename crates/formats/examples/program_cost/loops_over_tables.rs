use debar_image::{
    Argument, ArgumentRange, Arithmetic, HostCall, Operand, ProgramFunction, ProgramGlobals,
    ProgramInstruction as Instruction, SignatureProgram, TableCall, Width,
};

const TURN_AT: u32 = 0;
const ANSWER_AT: u32 = 8;
const LOADED_AT: u32 = 16;
const POINTERS_AT: u32 = 24;
const POINTERS: u32 = 16;
const CONSTANTS_AT: u32 = 24 + 8 * POINTERS;
const KEYS_BYTES: u32 = 1_000_000;
const TURN_IN_THE_GLOBALS: u32 = 0;
const LONG_KEY_AT: u32 = 16;
const LONG_KEY: u32 = 900_000;
const NUMBERS_IN_ONE_CHAIN: usize = 1_500;
const STEP_BETWEEN_NUMBERS: u32 = 0x9e37_79b1;

#[derive(Clone, Copy)]
enum Step {
    MakeSet,
    WithNumber(TableCall, u32),
    WithTheTurn(TableCall),
    OfTable(TableCall),
    MakeMap(u32, u32),
    WithBytes(TableCall, u32, u32),
    PointTo(u32, u32),
    LoadFrom(u32),
}

pub fn named(kind: &str) -> Option<SignatureProgram> {
    use TableCall::{
        AddKey, AddToNumberSet, FindKey, FinishKeyMap, FinishNumberSet, LengthOfValueFound,
        NumberSetHolds, NumberSetIsEmpty, RemoveFromNumberSet, RemoveKey, SetValueLastAdded,
    };
    let turn_key = |call| Step::WithBytes(call, TURN_IN_THE_GLOBALS, 4);
    let long_key = |call| Step::WithBytes(call, LONG_KEY_AT, LONG_KEY);
    let value = |length| Step::WithBytes(SetValueLastAdded, LONG_KEY_AT, length);
    let holding = |value_bytes, length| {
        vec![
            Step::MakeMap(4, value_bytes),
            turn_key(AddKey),
            value(length),
            turn_key(FindKey),
        ]
    };
    Some(match kind {
        "set-numbers-added" => looped(&[Step::MakeSet], &[Step::WithTheTurn(AddToNumberSet)]),
        "set-numbers-asked" => looped(
            &[Step::MakeSet],
            &[
                Step::WithTheTurn(NumberSetHolds),
                Step::OfTable(NumberSetIsEmpty),
            ],
        ),
        "set-numbers-removed" => looped(
            &[Step::MakeSet],
            &[
                Step::WithTheTurn(AddToNumberSet),
                Step::WithTheTurn(RemoveFromNumberSet),
            ],
        ),
        "set-chains" => {
            let mut chained = vec![Step::MakeSet];
            chained.extend(
                numbers_in_one_chain()
                    .map(|number| Step::WithNumber(AddToNumberSet, number))
                    .take(NUMBERS_IN_ONE_CHAIN),
            );
            let absent = numbers_in_one_chain()
                .nth(NUMBERS_IN_ONE_CHAIN)
                .unwrap_or(0);
            looped(&chained, &[Step::WithNumber(NumberSetHolds, absent)])
        }
        "sets-made" => looped(&[], &[Step::MakeSet, Step::OfTable(FinishNumberSet)]),
        "map-keys-added" => looped(&[Step::MakeMap(4, 4)], &[turn_key(AddKey)]),
        "map-values-added" => looped(&[Step::MakeMap(4, 0)], &[turn_key(AddKey), value(16)]),
        "map-keys-found" => looped(&holding(0, 16), &[turn_key(FindKey)]),
        "map-keys-removed" => looped(
            &[Step::MakeMap(4, 0)],
            &[turn_key(AddKey), value(16), turn_key(RemoveKey)],
        ),
        "map-long-keys" => looped(
            &[Step::MakeMap(LONG_KEY, 1), long_key(AddKey)],
            &[long_key(FindKey)],
        ),
        "map-short-text-in-long-keys" => {
            let starting_with_zero = |call| Step::WithBytes(call, KEYS_BYTES - 50_000, 50_000);
            looped(
                &[Step::MakeMap(50_000, 1), starting_with_zero(AddKey)],
                &[starting_with_zero(FindKey)],
            )
        }
        "map-long-values" => looped(&holding(0, 900_000), &[value(900_000)]),
        "map-short-values" => looped(
            &holding(0, 16),
            &[value(1), Step::OfTable(LengthOfValueFound)],
        ),
        "map-values-moved" => looped(&holding(0, 16), &[value(16), value(0), value(400)]),
        "map-large-values-zeroed" => looped(
            &[Step::MakeMap(4, 100_000)],
            &[turn_key(AddKey), turn_key(RemoveKey)],
        ),
        "map-pointers" => looped(&holding(0, 16), &[Step::PointTo(0, 16)]),
        "map-pointer-loads" => {
            let mut pointed = holding(0, 16);
            pointed.extend((0..POINTERS).map(|slot| Step::PointTo(slot, 16)));
            let loads: Vec<Step> = (0..POINTERS).map(Step::LoadFrom).collect();
            looped(&pointed, &loads)
        }
        "maps-made" => looped(
            &[],
            &[
                Step::MakeMap(4, 0),
                turn_key(AddKey),
                value(16),
                Step::OfTable(FinishKeyMap),
            ],
        ),
        _ => return None,
    })
}

fn mixed(word: u32) -> u32 {
    let word = (word << 15).wrapping_sub(word).wrapping_sub(1);
    let word = (word ^ (word >> 12)).wrapping_mul(5);
    let word = (word ^ (word >> 4)).wrapping_mul(2_057);
    word ^ (word >> 16)
}

fn numbers_in_one_chain() -> impl Iterator<Item = u32> {
    (1u32..).filter(|number| mixed(*number) & 0xfff == 3)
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
    fn constant(&mut self, value: u64) -> Operand {
        let at = index_of(self.constants.len()).saturating_mul(8);
        self.constants.push(value);
        Operand::Frame(at.saturating_add(CONSTANTS_AT))
    }

    fn word(&mut self, value: u32) -> Argument {
        let value = self.constant(u64::from(value));
        super::word_argument(value, 0)
    }

    fn global(&mut self, at: u32) -> Argument {
        let region = u64::from(super::GLOBALS.cast_unsigned()) << 32;
        Argument {
            value: self.constant(region | u64::from(at)),
            width: Width::Double,
            to: 0,
        }
    }

    fn ask(&mut self, call: TableCall, given: Vec<Argument>, into: u32) {
        let (first, count) = (index_of(self.arguments.len()), index_of(given.len()));
        self.arguments.extend(given);
        self.instructions.push(Instruction::Host {
            call: HostCall::OnSetsAndMaps(call),
            width: Width::Double,
            destination: into,
            arguments: ArgumentRange { first, count },
        });
    }

    fn step(&mut self, step: Step) {
        let table = 0;
        match step {
            Step::MakeSet => self.ask(TableCall::MakeNumberSet, Vec::new(), ANSWER_AT),
            Step::WithNumber(call, number) => {
                let given = vec![self.word(table), self.word(number)];
                self.ask(call, given, ANSWER_AT);
            }
            Step::WithTheTurn(call) => {
                let turn = super::word_argument(Operand::Frame(TURN_AT), 0);
                let given = vec![self.word(table), turn];
                self.ask(call, given, ANSWER_AT);
            }
            Step::OfTable(call) => {
                let given = vec![self.word(table)];
                self.ask(call, given, ANSWER_AT);
            }
            Step::MakeMap(key_bytes, value_bytes) => {
                let given = vec![self.word(key_bytes), self.word(value_bytes)];
                self.ask(TableCall::MakeKeyMap, given, ANSWER_AT);
            }
            Step::WithBytes(call, at, length) => {
                let given = vec![self.global(at), self.word(length), self.word(table)];
                self.ask(call, given, ANSWER_AT);
            }
            Step::PointTo(slot, length) => {
                let given = vec![self.word(table), self.word(length)];
                self.ask(TableCall::ValueFound, given, pointer_slot(slot));
            }
            Step::LoadFrom(slot) => self.instructions.push(Instruction::Load {
                width: Width::Word,
                destination: LOADED_AT,
                address: Operand::Frame(pointer_slot(slot)),
            }),
        }
    }
}

fn pointer_slot(slot: u32) -> u32 {
    slot.saturating_mul(8).saturating_add(POINTERS_AT)
}

fn looped(before: &[Step], repeated: &[Step]) -> SignatureProgram {
    let mut made = Loop {
        constants: Vec::new(),
        arguments: Vec::new(),
        instructions: Vec::new(),
    };
    for step in before {
        made.step(*step);
    }
    let start = index_of(made.instructions.len());
    let between = made.constant(u64::from(STEP_BETWEEN_NUMBERS));
    let turn_key = made.global(TURN_IN_THE_GLOBALS);
    made.instructions.extend([
        Instruction::Arithmetic {
            operation: Arithmetic::Add,
            width: Width::Word,
            destination: TURN_AT,
            left: Operand::Frame(TURN_AT),
            right: between,
        },
        Instruction::Store {
            width: Width::Word,
            value: Operand::Frame(TURN_AT),
            address: turn_key.value,
        },
    ]);
    for step in repeated {
        made.step(*step);
    }
    made.instructions.push(Instruction::Jump { to: start });
    let mut keys = vec![b'k'; usize::try_from(KEYS_BYTES - 50_000).unwrap_or(0)];
    keys.resize(usize::try_from(KEYS_BYTES).unwrap_or(0), 0);
    let constant_bytes = index_of(made.constants.len()).saturating_mul(8);
    super::program(
        ProgramGlobals {
            length: KEYS_BYTES,
            spans: vec![debar_image::GlobalSpan {
                offset: 0,
                bytes: keys,
            }],
        },
        vec![ProgramFunction {
            frame_bytes: constant_bytes.saturating_add(CONSTANTS_AT),
            constants_at: CONSTANTS_AT,
            constants: made.constants,
            instructions: made.instructions,
            arguments: made.arguments,
        }],
    )
}
