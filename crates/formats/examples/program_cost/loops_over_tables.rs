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
const KEYS_OF_ONE_MIX_AT: u32 = 500_000;
const LAST_BYTES_OF_A_KEY: usize = 6;
const LAST_BYTES_OF_KEYS_OF_ONE_MIX: [(u32, &str); 2] = [
    (
        7,
        "b68634f22c2ed30c682afc611266433c2d1c0ca9256a4082d0c63d80bd5a02413bea9c506eb17738fa42a1799052a028f9dab19917f64ad908cfba22470766e068e234b31057f53504cf6bd7d5310272750ad9603507f83eccadaf21669d2a695bb78966de38667f60fe2065fccfbe5f231510420f9a87bb6c1254e56b60c452229e492ed901b70c27ccc05c2a77721bf67d7632a165",
    ),
    (
        300,
        "2f7c6c3b5beb0c812c9c56bc2186d29f7877d10aea22a776d35b781ab27f667c04c05f3be20b1a7750a1b3e0bb6c020cbf7713a5595b464b0579594d76d70ca3a86522c3eeac81acfc7cc99189d2b1d6010b8f3a1d236e6cc4a3e3ce2e3b1a11ca48a3b34f83aa2420fef05c7ca8e6996525c334b195b4bf24591a916b4e33badec762aa45cae22e264670b1c8e3db05f06d642eaf4b",
    ),
];
const PAGE_BYTES: u32 = 4_096;
const LARGE_BUFFER: u32 = 1 << 20;
const LAST_PAGE_OF_THE_LARGE_BUFFER: u32 = 255;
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
    TakeBuffer(u32, u32),
    PointAtThePage {
        of: u32,
        into: u32,
    },
    StoreTo(u32),
    Copy {
        to: u32,
        from: u32,
        length: u32,
    },
    Compare {
        left: u32,
        right: u32,
        length: u32,
    },
    Search {
        within: u32,
        bytes: u32,
        sought: u32,
    },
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
    if let Some(program) = over_buffers(kind) {
        return Some(program);
    }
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
        "small-buffers-made" => looped(&[], &[Step::TakeBuffer(0, 1)]),
        "small-buffers-made-and-stored-to" => {
            looped(&[], &[Step::TakeBuffer(0, 16), Step::StoreTo(0)])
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
        "map-keys-of-one-mix" => keys_of_one_mix(7),
        "map-long-keys-of-one-mix" => keys_of_one_mix(300),
        "map-large-entries-added" => looped(
            &[Step::MakeMap(300, 300)],
            &[Step::WithBytes(AddKey, TURN_IN_THE_GLOBALS, 300)],
        ),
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

fn over_buffers(kind: &str) -> Option<SignatureProgram> {
    let short = [
        Step::TakeBuffer(0, PAGE_BYTES),
        Step::TakeBuffer(1, PAGE_BYTES),
    ];
    let large = [Step::TakeBuffer(0, LARGE_BUFFER)];
    let page = Step::PointAtThePage { of: 0, into: 1 };
    Some(match kind {
        "buffer-loads" => looped(&[short[0], Step::StoreTo(0)], &[Step::LoadFrom(0); 12]),
        "buffer-stores" => looped(&short, &[Step::StoreTo(0); 12]),
        "buffer-copies-of-a-byte" => looped(
            &short,
            &[Step::Copy {
                to: 0,
                from: 1,
                length: 1,
            }; 8],
        ),
        "buffer-comparisons-of-a-byte" => looped(
            &short,
            &[Step::Compare {
                left: 0,
                right: 1,
                length: 1,
            }; 8],
        ),
        "buffer-searches-of-few-bytes" => looped(
            &[short[0], short[1], Step::StoreTo(0)],
            &[Step::Search {
                within: 1,
                bytes: 9,
                sought: 0,
            }; 8],
        ),
        "buffer-pages-loaded" => looped(&large, &[page, Step::StoreTo(1), Step::LoadFrom(1)]),
        "buffer-pages-stored" => looped(&large, &[page, Step::StoreTo(1)]),
        "buffer-pages-copied" => looped(
            &[large[0], Step::TakeBuffer(1, LARGE_BUFFER)],
            &[Step::Copy {
                to: 1,
                from: 0,
                length: LARGE_BUFFER,
            }],
        ),
        _ => return None,
    })
}

fn keys_of_one_mix(length: u32) -> SignatureProgram {
    let keys = last_bytes_of_keys_of_one_mix(length).len();
    let key = |call, index: usize| {
        let at = KEYS_OF_ONE_MIX_AT.saturating_add(index_of(index).saturating_mul(length));
        Step::WithBytes(call, at, length)
    };
    let held = (1..keys).map(|index| key(TableCall::AddKey, index));
    let before: Vec<Step> = std::iter::once(Step::MakeMap(length, 0))
        .chain(held)
        .collect();
    looped_over(
        &before,
        &[key(TableCall::FindKey, 0)],
        bytes_of_keys_of_one_mix(length),
    )
}

fn last_bytes_of_keys_of_one_mix(length: u32) -> Vec<[u8; LAST_BYTES_OF_A_KEY]> {
    let digits = LAST_BYTES_OF_KEYS_OF_ONE_MIX
        .iter()
        .find(|(bytes, _)| *bytes == length)
        .map_or("", |(_, digits)| *digits);
    let bytes: Vec<u8> = digits
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .filter_map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect();
    bytes.as_chunks::<LAST_BYTES_OF_A_KEY>().0.to_vec()
}

fn bytes_of_keys_of_one_mix(length: u32) -> Vec<u8> {
    let length = usize::try_from(length).unwrap_or(0);
    last_bytes_of_keys_of_one_mix(index_of(length))
        .into_iter()
        .flat_map(|last| {
            let mut key = vec![b'k'; length.saturating_sub(LAST_BYTES_OF_A_KEY)];
            key.extend(last);
            key
        })
        .collect()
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
        self.host(HostCall::OnSetsAndMaps(call), given, into);
    }

    fn host(&mut self, call: HostCall, given: Vec<Argument>, into: u32) {
        let (first, count) = (index_of(self.arguments.len()), index_of(given.len()));
        self.arguments.extend(given);
        self.instructions.push(Instruction::Host {
            call,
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
            Step::TakeBuffer(slot, length) => {
                let given = vec![self.word(length)];
                self.host(HostCall::AllocateBuffer, given, pointer_slot(slot));
            }
            Step::PointAtThePage { of, into } => {
                let last_page = self.constant(u64::from(LAST_PAGE_OF_THE_LARGE_BUFFER));
                self.instructions.push(Instruction::Arithmetic {
                    operation: Arithmetic::And,
                    width: Width::Word,
                    destination: LOADED_AT,
                    left: Operand::Frame(TURN_AT),
                    right: last_page,
                });
                self.instructions.push(Instruction::ElementAddress {
                    destination: pointer_slot(into),
                    base: Operand::Frame(pointer_slot(of)),
                    index: Operand::Frame(LOADED_AT),
                    index_width: Width::Word,
                    scale: PAGE_BYTES,
                });
            }
            Step::StoreTo(slot) => self.instructions.push(Instruction::Store {
                width: Width::Word,
                value: Operand::Frame(TURN_AT),
                address: Operand::Frame(pointer_slot(slot)),
            }),
            Step::Copy { to, from, length } => {
                let length = self.constant(u64::from(length));
                self.instructions.push(Instruction::CopyMemory {
                    to: Operand::Frame(pointer_slot(to)),
                    from: Operand::Frame(pointer_slot(from)),
                    length,
                    length_width: Width::Word,
                });
            }
            Step::Compare {
                left,
                right,
                length,
            } => {
                let length = self.constant(u64::from(length));
                self.instructions.push(Instruction::CompareMemory {
                    width: Width::Word,
                    destination: ANSWER_AT,
                    left: Operand::Frame(pointer_slot(left)),
                    right: Operand::Frame(pointer_slot(right)),
                    length,
                    length_width: Width::Word,
                });
            }
            Step::Search {
                within,
                bytes,
                sought,
            } => {
                let given = vec![
                    pointer_argument(within),
                    self.word(bytes),
                    pointer_argument(sought),
                    self.word(4),
                ];
                self.host(HostCall::FindInMemory, given, ANSWER_AT);
            }
        }
    }
}

fn pointer_slot(slot: u32) -> u32 {
    slot.saturating_mul(8).saturating_add(POINTERS_AT)
}

fn pointer_argument(slot: u32) -> Argument {
    Argument {
        value: Operand::Frame(pointer_slot(slot)),
        width: Width::Double,
        to: 0,
    }
}

fn looped(before: &[Step], repeated: &[Step]) -> SignatureProgram {
    looped_over(before, repeated, Vec::new())
}

fn looped_over(before: &[Step], repeated: &[Step], given_keys: Vec<u8>) -> SignatureProgram {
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
    let given_at = usize::try_from(KEYS_OF_ONE_MIX_AT).unwrap_or(0);
    let given_until = given_at.saturating_add(given_keys.len());
    keys.splice(given_at..given_until, given_keys);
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
