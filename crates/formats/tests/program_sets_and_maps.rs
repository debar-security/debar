#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

#[path = "modules/tables_place_by_place.rs"]
mod tables_place_by_place;
#[path = "modules/x86_instruction_form.rs"]
mod x86_instruction_form;

use debar_formats::{
    ContentCollected, Limit, ObjectOrigin, PagesMoved, ProgramBounds, ProgramBuffer,
    ProgramBuffers, ProgramBuffersInMemory, ProgramFault, ProgramHost, ProgramLimit, ProgramRun,
    RunEnd, ScanTimeCharge, StoreError, TriggerFacts, run_program_charged,
};
use debar_image::{
    Argument, ArgumentRange, GlobalSpan, HookRules, HostCall, NameClasses, Operand,
    PointerNumbering, ProgramBody, ProgramFunction, ProgramGlobals, ProgramInstruction as I,
    ProgramKind, ProgramRules, SectionRecord, SignatureProgram, SignatureProgramId,
    SignaturePrograms, TableCall, Width, build_program_section,
};
use debar_matching::WorkMeter;
use tables_place_by_place::{MapPlaceByPlace, Random, SetPlaceByPlace, mixed, mixed_key};
use x86_instruction_form::form;

const GLOBALS: i32 = 7;
const FIRST_BUFFER: u64 = 8;
const FAILED: u32 = u32::MAX;
const STATE_BYTES: u64 = 1 << 20;
const WORK: u64 = 20_000_000;

#[derive(Debug, Clone)]
enum Step {
    Asks(TableCall, Vec<u32>),
    Gives(TableCall, Vec<u8>, u32),
    GivesFrom(TableCall, usize, u32, u32, u32),
    TakesABuffer(u32),
    Shows(usize, u32, u32),
    Pokes(usize, u32, u8),
    Copies {
        to: (usize, u32),
        from: (usize, u32),
        length: u32,
    },
}

fn asks(call: TableCall, words: &[u32]) -> Step {
    Step::Asks(call, words.to_vec())
}

fn gives(call: TableCall, bytes: &[u8], map: u32) -> Step {
    Step::Gives(call, bytes.to_vec(), map)
}

fn new_set() -> Step {
    asks(TableCall::MakeNumberSet, &[])
}

fn add(set: u32, key: u32) -> Step {
    asks(TableCall::AddToNumberSet, &[set, key])
}

fn remove(set: u32, key: u32) -> Step {
    asks(TableCall::RemoveFromNumberSet, &[set, key])
}

fn holds(set: u32, key: u32) -> Step {
    asks(TableCall::NumberSetHolds, &[set, key])
}

fn is_empty(set: u32) -> Step {
    asks(TableCall::NumberSetIsEmpty, &[set])
}

fn finish_set(set: u32) -> Step {
    asks(TableCall::FinishNumberSet, &[set])
}

fn new_map(key_bytes: u32, value_bytes: u32) -> Step {
    asks(TableCall::MakeKeyMap, &[key_bytes, value_bytes])
}

fn add_key(key: &[u8]) -> Step {
    gives(TableCall::AddKey, key, 0)
}

fn set_value(value: &[u8]) -> Step {
    gives(TableCall::SetValueLastAdded, value, 0)
}

fn remove_key(key: &[u8]) -> Step {
    gives(TableCall::RemoveKey, key, 0)
}

fn find_key(key: &[u8]) -> Step {
    gives(TableCall::FindKey, key, 0)
}

fn value_length() -> Step {
    asks(TableCall::LengthOfValueFound, &[0])
}

fn value(length: u32) -> Step {
    asks(TableCall::ValueFound, &[0, length])
}

fn finish_map(map: u32) -> Step {
    asks(TableCall::FinishKeyMap, &[map])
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

fn count(length: usize) -> u32 {
    u32::try_from(length).unwrap()
}

impl Script {
    fn constant(&mut self, value: u64) -> Operand {
        self.constants.push(value);
        Operand::Frame(8 * (self.answers + count(self.constants.len())))
    }

    fn word(&mut self, value: u32) -> (Operand, Width) {
        (self.constant(u64::from(value)), Width::Word)
    }

    fn global(&mut self, bytes: &[u8]) -> (Operand, Width) {
        let at = u64::try_from(self.globals.len()).unwrap();
        self.globals.extend_from_slice(bytes);
        self.globals.push(0);
        let region = u64::from(GLOBALS.cast_unsigned()) << 32;
        (self.constant(region | at), Width::Double)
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

    fn moved_pointer(&mut self, at: usize, pointer: usize, by: u32) {
        self.instructions.push(I::MemberAddress {
            destination: 8 * count(at),
            base: Operand::Frame(8 * count(pointer)),
            offset: by,
        });
    }

    fn step(&mut self, at: usize, step: &Step) {
        let here = (Operand::Frame(8 * count(at)), Width::Double);
        match step {
            Step::Asks(call, words) => {
                let given: Vec<_> = words.iter().map(|word| self.word(*word)).collect();
                self.host(HostCall::OnSetsAndMaps(*call), at, &given);
            }
            Step::Gives(call, bytes, map) => {
                let given = [
                    self.global(bytes),
                    self.word(count(bytes.len())),
                    self.word(*map),
                ];
                self.host(HostCall::OnSetsAndMaps(*call), at, &given);
            }
            Step::GivesFrom(call, pointer, by, length, map) => {
                self.moved_pointer(at, *pointer, *by);
                let given = [here, self.word(*length), self.word(*map)];
                self.host(HostCall::OnSetsAndMaps(*call), at, &given);
            }
            Step::TakesABuffer(length) => {
                let given = [self.word(*length)];
                self.host(HostCall::AllocateBuffer, at, &given);
            }
            Step::Shows(pointer, by, length) => {
                self.moved_pointer(at, *pointer, *by);
                let given = [here, self.word(*length)];
                self.host(HostCall::WriteContent, at, &given);
            }
            Step::Pokes(pointer, by, byte) => {
                self.moved_pointer(at, *pointer, *by);
                let value = self.constant(u64::from(*byte));
                self.instructions.push(I::Store {
                    width: Width::Byte,
                    value,
                    address: here.0,
                });
            }
            Step::Copies {
                to: (to, to_offset),
                from: (from, from_offset),
                length,
            } => {
                let (source, target) = (8 * self.answers, 8 * count(at));
                for (destination, pointer, offset) in
                    [(source, from, *from_offset), (target, to, *to_offset)]
                {
                    self.instructions.push(I::MemberAddress {
                        destination,
                        base: Operand::Frame(8 * count(*pointer)),
                        offset,
                    });
                }
                let length = self.constant(u64::from(*length));
                self.instructions.push(I::CopyMemory {
                    to: Operand::Frame(target),
                    from: Operand::Frame(source),
                    length,
                    length_width: Width::Word,
                });
            }
        }
    }
}

struct Ran {
    run: ProgramRun,
    content: Vec<u8>,
}

fn ran_within(steps: &[Step], buffers: &dyn ProgramBuffers, bounds: ProgramBounds) -> Ran {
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
    let constants_at = 8 * (script.answers + 1);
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
        &b"".as_slice(),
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
        },
    )
    .unwrap();
    Ran {
        run,
        content: content.written.clone(),
    }
}

const BOUNDS: ProgramBounds = ProgramBounds {
    work: WORK,
    state_bytes: 32 * STATE_BYTES,
};

struct Answered {
    answers: Vec<u64>,
    shown: Vec<u8>,
}

fn answered(steps: &[Step]) -> Answered {
    let buffers = ProgramBuffersInMemory::bounded_by(None);
    let Ran { run, mut content } = ran_within(steps, &buffers, BOUNDS);
    assert!(
        matches!(run.end, RunEnd::Finished { .. }),
        "the run did not finish: {:?}",
        run.end
    );
    let answers = content.split_off(content.len() - 8 * steps.len());
    Answered {
        answers: answers
            .as_chunks::<8>()
            .0
            .iter()
            .map(|word| u64::from_le_bytes(*word))
            .collect(),
        shown: content,
    }
}

fn last_answers(before: &[Step], asked: &[Step]) -> Vec<u32> {
    let steps = [before, asked].concat();
    answered(&steps).answers[before.len()..]
        .iter()
        .map(|answer| u32::try_from(answer & u64::from(u32::MAX)).unwrap())
        .collect()
}

fn end_of(steps: &[Step]) -> RunEnd {
    let buffers = ProgramBuffersInMemory::bounded_by(None);
    ran_within(steps, &buffers, BOUNDS).run.end
}

fn numbers_of_one_first_place(wanted: usize) -> Vec<u32> {
    (1u32..)
        .filter(|key| mixed(*key) % 64 == 3)
        .take(wanted)
        .collect()
}

#[test]
fn a_removal_hides_a_number_behind_it_until_the_set_grows() {
    let keys = numbers_of_one_first_place(2);
    let (first, second) = (keys[0], keys[1]);
    let hidden = [new_set(), add(0, first), add(0, second), remove(0, first)];
    assert_eq!(
        last_answers(
            &hidden,
            &[
                holds(0, second),
                remove(0, second),
                add(0, second),
                holds(0, second),
                remove(0, second),
                holds(0, second),
                is_empty(0),
            ]
        ),
        [0, FAILED, 0, 1, 0, 0, 0]
    );
    let mut model = SetPlaceByPlace::default();
    model.add(first);
    model.add(second);
    model.remove(first);
    let mut elsewhere = Vec::new();
    for key in (1u32..).filter(|key| !keys.contains(key)) {
        let mut with_it = model.clone();
        with_it.add(key);
        if elsewhere.len() == 50 || !with_it.holds(second) {
            model = with_it;
            elsewhere.push(add(0, key));
        }
        if elsewhere.len() == 51 {
            break;
        }
    }
    let (last, before) = elsewhere.split_last().unwrap();
    assert_eq!(
        last_answers(
            &[&hidden, before].concat(),
            &[holds(0, second), last.clone(), holds(0, second)]
        ),
        [0, 0, 1]
    );
}

#[test]
fn sets_answer_as_a_table_searched_place_by_place() {
    let mut random = Random::from_seed(11);
    let mut answers_a_plain_set_would_not_give = 0;
    for round in 0u32..60 {
        let few = round.is_multiple_of(2);
        let keys: Vec<u32> = if few {
            numbers_of_one_first_place(6)
        } else {
            (0..700).map(|_| random.word()).collect()
        };
        let mut model = SetPlaceByPlace::default();
        let mut plain = std::collections::BTreeSet::new();
        let mut steps = vec![new_set()];
        let mut expected = vec![0];
        for _ in 0..if few { 80 } else { 1_600 } {
            let key = keys[random.below(keys.len())];
            let (step, answer, plain_answer) = match random.below(10) {
                0..5 => {
                    model.add(key);
                    plain.insert(key);
                    (add(0, key), 0, 0)
                }
                5..7 => (
                    remove(0, key),
                    if model.remove(key) { 0 } else { FAILED },
                    if plain.remove(&key) { 0 } else { FAILED },
                ),
                7..9 => (
                    holds(0, key),
                    u32::from(model.holds(key)),
                    u32::from(plain.contains(&key)),
                ),
                _ => (
                    is_empty(0),
                    u32::from(model.held() == 0),
                    u32::from(plain.is_empty()),
                ),
            };
            steps.push(step);
            expected.push(answer);
            answers_a_plain_set_would_not_give += u32::from(answer != plain_answer);
        }
        assert_eq!(last_answers(&[], &steps), expected, "round {round}");
    }
    assert!(answers_a_plain_set_would_not_give > 100);
}

#[test]
fn a_finished_set_gives_its_number_back_only_when_it_is_the_last() {
    assert_eq!(
        last_answers(
            &[],
            &[
                new_set(),
                new_set(),
                new_set(),
                finish_set(1),
                new_set(),
                finish_set(3),
                finish_set(2),
                new_set(),
                finish_set(2),
                finish_set(1),
                new_set(),
                holds(1, 5),
                holds(2, 5),
                is_empty(2),
                finish_set(2),
                add(FAILED, 5),
            ]
        ),
        [
            0, 1, 2, 0, 3, 0, 0, 2, 0, 0, 1, 0, FAILED, 1, FAILED, FAILED
        ]
    );
}

#[test]
fn a_finished_set_that_keeps_its_number_is_asked_only_whether_it_was_empty() {
    let finished = [new_set(), add(0, 7), new_set(), finish_set(0)];
    assert_eq!(
        last_answers(&finished, &[is_empty(0), finish_set(0), is_empty(0)]),
        [0, 0, 0]
    );
    for used in [add(0, 7), remove(0, 7), holds(0, 7)] {
        assert_eq!(
            end_of(&[&finished[..], std::slice::from_ref(&used)].concat()),
            RunEnd::Fault(ProgramFault::OutsideRegion),
            "{used:?}"
        );
    }
}

fn keys_of_one_first_place(wanted: usize, tail: &[u8]) -> Vec<Vec<u8>> {
    (0u32..)
        .map(|number| [&number.to_be_bytes()[2..], tail].concat())
        .filter(|key| !key[..2].contains(&0) && mixed_key(key) % 64 == 3)
        .take(wanted)
        .collect()
}

#[test]
fn a_value_goes_to_the_key_last_added_and_is_read_from_the_key_last_found() {
    let Answered { answers, shown } = answered(&[
        new_map(2, 3),
        add_key(b"k1"),
        set_value(b"one"),
        add_key(b"k2"),
        set_value(b"two"),
        find_key(b"k1"),
        value(3),
        add_key(b"k1"),
        set_value(b"ONE"),
        Step::Shows(6, 0, 3),
        find_key(b"k3"),
        value(3),
        Step::Shows(11, 0, 3),
        find_key(b"k2"),
        value(3),
        Step::Shows(14, 0, 3),
        remove_key(b"k2"),
        Step::Shows(14, 0, 3),
        find_key(b"k2"),
        value(3),
        set_value(b"six"),
        add_key(b"k2"),
        find_key(b"k2"),
        value(3),
        Step::Shows(23, 0, 3),
    ]);
    assert_eq!(shown, b"ONEONEtwo\0\0\0\0\0\0");
    let word = |at: usize| u32::try_from(answers[at] & u64::from(u32::MAX)).unwrap();
    for (at, answer) in [
        (1, 1),
        (2, 0),
        (5, 1),
        (7, 0),
        (10, 0),
        (13, 1),
        (16, 1),
        (18, 0),
        (20, 0),
        (21, 1),
    ] {
        assert_eq!(word(at), answer, "step {at}");
    }
}

#[test]
fn a_value_of_its_own_size_keeps_that_size_when_it_is_set_to_nothing() {
    assert_eq!(
        last_answers(
            &[new_map(2, 0)],
            &[
                value_length(),
                set_value(b"early"),
                add_key(b"k1"),
                find_key(b"k1"),
                value_length(),
                value(0),
                set_value(b"seven b"),
                value_length(),
                set_value(b""),
                value_length(),
                value(7),
                set_value(b"four"),
                value_length(),
                value(7),
                remove_key(b"k1"),
                value_length(),
            ]
        ),
        [
            FAILED, FAILED, 1, 1, 0, 0, 0, 7, FAILED, 7, 0, 0, 4, 0, 1, 0
        ]
    );
}

#[test]
fn a_value_size_a_map_was_not_made_for_is_refused_and_leaves_the_value() {
    let Answered { answers, shown } = answered(&[
        new_map(1, 4),
        value_length(),
        value(4),
        add_key(b"k"),
        set_value(b"four"),
        set_value(b"six by"),
        set_value(b""),
        find_key(b"k"),
        value(5),
        value(4),
        Step::Shows(9, 0, 4),
        add_key(b"kk"),
        find_key(b""),
        remove_key(b"kk"),
    ]);
    assert_eq!(shown, b"four");
    let refused = u64::from(FAILED);
    assert_eq!(answers[1..9], [4, 0, 1, 0, refused, refused, 1, 0], "sizes");
    assert_eq!(answers[11..], [refused, refused, refused]);
}

#[test]
fn keys_that_agree_up_to_a_zero_byte_are_one_key_where_their_walks_meet() {
    let first = &keys_of_one_first_place(1, b"\0first")[0];
    let same = &(0u32..100_000)
        .map(|number| [&first[..2], b"\0", format!("{number:05}").as_bytes()].concat())
        .find(|key| mixed_key(key) % 64 == 3)
        .unwrap();
    let other = [&first[..2], b"\0other"].concat();
    assert_ne!(mixed_key(&other) % 64, 3);
    assert_eq!(first.len(), same.len());
    assert_eq!(
        last_answers(
            &[new_map(8, 1), add_key(first)],
            &[find_key(same), find_key(&other), add_key(same)]
        ),
        [1, 0, 0]
    );
}

#[test]
fn maps_answer_as_a_table_searched_place_by_place() {
    let mut random = Random::from_seed(12);
    let mut answers_a_plain_map_would_not_give = 0;
    for round in 0u32..60 {
        let few = round.is_multiple_of(2);
        let keys: Vec<Vec<u8>> = if few {
            keys_of_one_first_place(5, b"\0\x01")
        } else {
            (0..500)
                .map(|_| {
                    (0..4)
                        .map(|_| [0, 1, b'a', b'b'][random.below(4)])
                        .collect()
                })
                .collect()
        };
        let mut model = MapPlaceByPlace::default();
        let mut plain = std::collections::BTreeSet::new();
        let mut steps = vec![new_map(4, 0)];
        let mut expected = vec![0];
        for turn in 0..if few { 60u32 } else { 700 } {
            let key = &keys[random.below(keys.len())];
            let (step, answer, plain_answer) = match random.below(10) {
                0..5 => {
                    let is_new = model.add(key, turn);
                    (
                        add_key(key),
                        u32::from(is_new),
                        u32::from(plain.insert(key.clone())),
                    )
                }
                5..7 => (
                    remove_key(key),
                    u32::from(model.remove(key)),
                    u32::from(plain.remove(key)),
                ),
                _ => (
                    find_key(key),
                    u32::from(model.find(key).is_some()),
                    u32::from(plain.contains(key)),
                ),
            };
            steps.push(step);
            expected.push(answer);
            answers_a_plain_map_would_not_give += u32::from(answer != plain_answer);
        }
        assert_eq!(last_answers(&[], &steps), expected, "round {round}");
    }
    assert!(answers_a_plain_map_would_not_give > 100);
}

#[test]
fn long_keys_are_told_apart_by_every_byte_before_a_zero_byte() {
    for length in [255usize, 256, 257, 512, 4_096, 5_000] {
        let key = vec![b'k'; length];
        let mut last_differs = key.clone();
        last_differs[length - 1] = b'l';
        assert_eq!(
            last_answers(
                &[new_map(count(length), 0)],
                &[
                    add_key(&key),
                    find_key(&key),
                    find_key(&last_differs),
                    add_key(&last_differs),
                    remove_key(&key),
                    find_key(&last_differs),
                    find_key(&key),
                ]
            ),
            [1, 1, 0, 1, 1, 1, 0],
            "{length}"
        );
    }
}

#[test]
fn each_pointer_to_a_value_takes_the_next_number_of_the_programs_buffers() {
    let steps = [
        new_map(1, 0),
        Step::TakesABuffer(4),
        add_key(b"k"),
        set_value(b"some"),
        find_key(b"k"),
        value(4),
        value(3),
        value(4),
        Step::TakesABuffer(4),
        value(4),
        Step::Pokes(5, 1, b'a'),
        Step::Pokes(8, 0, b'z'),
        Step::Shows(9, 0, 4),
        Step::Shows(8, 0, 4),
        Step::Shows(1, 0, 4),
    ];
    let Answered { answers, shown } = answered(&steps);
    let numbered = |number: u64| (FIRST_BUFFER + number) << 32;
    assert_eq!(answers[1], numbered(0));
    assert_eq!(
        answers[5..10],
        [numbered(1), 0, numbered(2), numbered(3), numbered(4)]
    );
    assert_eq!(shown, b"samez\0\0\0\0\0\0\0");
}

#[test]
fn many_pointers_to_values_each_reach_their_own() {
    let mut steps = vec![new_map(2, 0)];
    let mut expected = Vec::new();
    let mut pointers = Vec::new();
    for number in 0..600u16 {
        let (key, held) = (
            number.to_be_bytes().map(|byte| byte | 0x80),
            number.to_le_bytes(),
        );
        steps.extend([add_key(&key), set_value(&held), find_key(&key)]);
        pointers.push(steps.len());
        steps.push(value(2));
    }
    for (number, pointer) in pointers.iter().enumerate().rev() {
        steps.push(Step::Shows(*pointer, 0, 2));
        let last_set = (number | 0x80) & 0xff | ((number >> 8 | 0x80) << 8);
        let rewritten = (0..600)
            .rev()
            .find(|later: &usize| (later | 0x80) & 0xff | ((later >> 8 | 0x80) << 8) == last_set)
            .unwrap();
        expected.extend(u16::try_from(rewritten).unwrap().to_le_bytes());
    }
    assert_eq!(answered(&steps).shown, expected);
}

fn holding_a_value(value_bytes: u32, held: &[u8]) -> Vec<Step> {
    vec![
        new_map(1, value_bytes),
        add_key(b"k"),
        set_value(held),
        find_key(b"k"),
        value(count(held.len())),
    ]
}

const POINTER: usize = 4;

#[test]
fn a_pointer_to_a_value_shows_what_the_value_becomes() {
    let whole = Step::Shows(POINTER, 0, 20);
    let first = [b'a'; 20];
    let mut other_keys: Vec<Step> = (0u8..200).map(|key| add_key(&[key])).collect();
    other_keys.retain(|step| !matches!(step, Step::Gives(_, key, _) if key == b"k"));
    for (value_bytes, meanwhile, shown) in [
        (0, vec![set_value(&[b'b'; 20])], [b'b'; 20].to_vec()),
        (
            0,
            vec![set_value(&[b'b'; 12])],
            [&[b'b'; 12][..], &[b'a'; 8]].concat(),
        ),
        (0, other_keys.clone(), first.to_vec()),
        (20, vec![set_value(&[b'b'; 20])], [b'b'; 20].to_vec()),
        (20, vec![remove_key(b"k")], [0; 20].to_vec()),
        (20, other_keys, first.to_vec()),
        (
            0,
            vec![Step::GivesFrom(
                TableCall::SetValueLastAdded,
                POINTER,
                0,
                20,
                0,
            )],
            first.to_vec(),
        ),
    ] {
        let mut steps = holding_a_value(value_bytes, &first);
        steps.extend(meanwhile);
        steps.push(whole.clone());
        assert_eq!(answered(&steps).shown, shown, "{value_bytes}");
    }
}

#[test]
fn a_pointer_to_a_value_that_is_gone_ends_the_run_as_a_fault_when_it_is_used() {
    let held = [b'a'; 20];
    for (value_bytes, gone) in [
        (0, vec![set_value(&[b'b'; 400])]),
        (0, vec![set_value(b"")]),
        (0, vec![remove_key(b"k")]),
        (0, vec![finish_map(0)]),
        (20, vec![finish_map(0)]),
        (
            0,
            vec![
                finish_map(0),
                new_map(1, 0),
                add_key(b"k"),
                set_value(&[b'c'; 20]),
            ],
        ),
        (
            20,
            vec![
                finish_map(0),
                new_map(1, 20),
                add_key(b"k"),
                set_value(&[b'c'; 20]),
            ],
        ),
    ] {
        let mut steps = holding_a_value(value_bytes, &held);
        steps.extend(gone);
        assert!(
            matches!(end_of(&steps), RunEnd::Finished { .. }),
            "{steps:?}"
        );
        for used in [
            Step::Shows(POINTER, 0, 20),
            Step::Pokes(POINTER, 0, 1),
            Step::GivesFrom(TableCall::FindKey, POINTER, 0, 1, 0),
        ] {
            let mut steps = steps.clone();
            steps.push(used);
            assert_eq!(
                end_of(&steps),
                RunEnd::Fault(ProgramFault::OutsideRegion),
                "{steps:?}"
            );
        }
    }
}

#[test]
fn a_pointer_to_a_value_ends_with_the_value() {
    for value_bytes in [0, 5] {
        for past in [Step::Shows(POINTER, 5, 1), Step::Shows(POINTER, 0, 6)] {
            let mut steps = holding_a_value(value_bytes, b"value");
            steps.push(past);
            assert_eq!(
                end_of(&steps),
                RunEnd::Fault(ProgramFault::OutsideRegion),
                "{value_bytes}"
            );
        }
    }
}

#[test]
fn a_copy_between_two_pointers_to_one_value_moves_its_bytes_when_they_overlap() {
    let held: Vec<u8> = (0..20_000u32)
        .flat_map(|at| (at % 251).to_be_bytes()[3..].to_vec())
        .collect();
    let shift = 5_000u32;
    let length = count(held.len()) - shift;
    for value_bytes in [0, count(held.len())] {
        for (to, from) in [(shift, 0), (0, shift)] {
            let mut steps = holding_a_value(value_bytes, &held);
            steps.extend([
                value(count(held.len())),
                Step::Copies {
                    to: (POINTER, to),
                    from: (POINTER + 1, from),
                    length,
                },
                Step::Shows(POINTER, to, length),
            ]);
            let from = usize::try_from(from).unwrap();
            assert!(
                answered(&steps).shown == held[from..][..usize::try_from(length).unwrap()],
                "{value_bytes} bytes a value, to {to}"
            );
        }
    }
}

#[test]
fn a_new_value_of_a_size_is_zero_where_another_map_kept_its_values_before() {
    let mut steps = vec![new_map(1, 0)];
    steps.extend((1u8..100).flat_map(|key| [add_key(&[key]), set_value(&[0xff; 64])]));
    steps.extend([finish_map(0), new_map(1, 64)]);
    let mut pointers = Vec::new();
    for key in 1u8..100 {
        steps.extend([add_key(&[key]), find_key(&[key])]);
        pointers.push(steps.len());
        steps.push(value(64));
    }
    steps.extend(pointers.iter().map(|pointer| Step::Shows(*pointer, 0, 64)));
    assert_eq!(answered(&steps).shown, vec![0; 99 * 64]);
}

#[test]
fn a_value_whose_bytes_were_dropped_keeps_its_size_and_is_never_lent() {
    let asked = [set_value(b""), value_length(), value(20), value(0)];
    assert_eq!(
        last_answers(&holding_a_value(0, &[b'a'; 20]), &asked),
        [FAILED, 20, 0, 0]
    );
    let never_set = [new_map(1, 0), add_key(b"k"), find_key(b"k")];
    assert_eq!(
        last_answers(&never_set, &[value_length(), value(0)]),
        [0, 0]
    );
}

#[test]
fn a_value_keeps_its_place_while_it_fits_the_block_it_was_given() {
    let shown_after = |length: usize| {
        let mut steps = holding_a_value(0, &[b'a'; 9]);
        steps.extend([set_value(&vec![b'b'; length]), Step::Shows(POINTER, 0, 9)]);
        end_of(&steps)
    };
    assert!(matches!(shown_after(16), RunEnd::Finished { .. }));
    assert_eq!(shown_after(17), RunEnd::Fault(ProgramFault::OutsideRegion));
}

#[test]
fn a_key_that_ends_at_a_zero_byte_is_not_the_longer_one_of_the_same_mix() {
    let ended = *b"k\0\0\0\0\0\0";
    let longer = *b"k\xd3\xb8\x1a0\xe7\xd8";
    assert_eq!(mixed_key(&ended), mixed_key(&longer));
    for (first, second) in [(ended, longer), (longer, ended)] {
        assert_eq!(
            last_answers(
                &[new_map(7, 0), add_key(&first)],
                &[find_key(&second), add_key(&second), find_key(&first)]
            ),
            [0, 1, 1]
        );
    }
}

#[test]
fn a_map_that_is_not_there_refuses_and_one_that_cannot_be_ends_the_run() {
    let refused = u64::from(FAILED);
    let used = [
        add_key(b"key"),
        find_key(b"key"),
        remove_key(b"key"),
        set_value(b"value"),
        value_length(),
        value(5),
    ];
    let answers_of_none = [refused, refused, refused, refused, refused, 0];
    assert_eq!(answered(&used).answers, answers_of_none);
    let finished = [&[new_map(3, 5), new_map(3, 5), finish_map(0)], &used[..]].concat();
    assert_eq!(answered(&finished).answers[3..], answers_of_none);
    assert_eq!(
        last_answers(&finished, &[finish_map(0), finish_map(1), finish_map(1)]),
        [0, 0, FAILED]
    );
    for asked in [add_key(b""), find_key(b""), remove_key(b"")] {
        let steps = [&finished[..3], &[asked]].concat();
        assert_eq!(end_of(&steps), RunEnd::Fault(ProgramFault::OutsideRegion));
    }
    assert_eq!(
        last_answers(&[], &[new_map(0, 5), new_map(0, FAILED), new_map(1, 0)]),
        [FAILED, FAILED, 0]
    );
    for (key_bytes, value_bytes) in [(3, FAILED), (FAILED, 5), (1 << 31, 0)] {
        let made = new_map(key_bytes, value_bytes);
        assert_eq!(last_answers(&[], &[made.clone(), new_map(3, 5)]), [0, 1]);
        for asked in used.iter().chain(&[finish_map(0)]) {
            assert_eq!(
                end_of(&[made.clone(), asked.clone()]),
                RunEnd::Fault(ProgramFault::OutsideRegion),
                "{asked:?}"
            );
        }
    }
}

#[test]
fn values_of_a_map_past_a_gibibyte_refuse_the_key() {
    assert_eq!(
        last_answers(
            &[new_map(1, (1 << 30) + 1)],
            &[add_key(b"k"), find_key(b"k"), value_length()]
        ),
        [FAILED, 0, (1 << 30) + 1]
    );
}

fn stopped_with(most_bytes: u64, steps: &[Step]) -> RunEnd {
    let buffers = ProgramBuffersInMemory::bounded_by(Some(most_bytes));
    let end = ran_within(steps, &buffers, BOUNDS).run.end;
    assert!(
        buffers.allocate(u32::try_from(most_bytes).unwrap()).is_ok(),
        "everything is given back when the run ends"
    );
    end
}

#[test]
fn what_sets_and_maps_hold_counts_against_the_programs_buffers() {
    let past_the_buffers = RunEnd::LimitReached(ProgramLimit::Buffers(Limit::ProgramBuffers));
    let numbers: Vec<Step> = std::iter::once(new_set())
        .chain((0..3_000).map(|key| add(0, key)))
        .collect();
    let long_keys: Vec<Step> = std::iter::once(new_map(4_000, 0))
        .chain((0u8..20).map(|key| add_key(&[key | 0x80; 4_000])))
        .collect();
    let long_values: Vec<Step> = std::iter::once(new_map(1, 0))
        .chain((0u8..20).flat_map(|key| [add_key(&[key]), set_value(&[key; 4_000])]))
        .collect();
    let large_values: Vec<Step> = std::iter::once(new_map(1, 1 << 20))
        .chain((0u8..2).map(|key| add_key(&[key])))
        .collect();
    let many_sets = vec![new_set(); 2_000];
    for (steps, held, too_little) in [
        (&numbers, 1u64 << 17, 1u64 << 15),
        (&long_keys, 1 << 18, 1 << 16),
        (&long_values, 1 << 17, 1 << 16),
        (&large_values, 1 << 23, 1 << 21),
        (&many_sets, 1 << 20, 1 << 19),
    ] {
        let first = &steps[0];
        assert!(
            matches!(stopped_with(held, steps), RunEnd::Finished { .. }),
            "{first:?}"
        );
        assert_eq!(
            stopped_with(too_little, steps),
            past_the_buffers,
            "{first:?}"
        );
    }
}

#[test]
fn a_finished_set_or_map_leaves_its_room_to_the_next() {
    let one_set = std::iter::once(new_set())
        .chain((0..200).map(|key| add(0, key)))
        .chain([finish_set(0)]);
    let one_map = std::iter::once(new_map(2, 0))
        .chain((0u8..100).flat_map(|key| {
            [
                add_key(&[key, key]),
                set_value(&[key; 300]),
                find_key(&[key, key]),
                value(300),
            ]
        }))
        .chain([finish_map(0)]);
    let steps: Vec<Step> = one_set.chain(one_map).collect();
    let once = 1u64 << 17;
    assert!(matches!(
        stopped_with(once, &steps),
        RunEnd::Finished { .. }
    ));
    let ten_times = vec![steps; 10].concat();
    assert!(
        matches!(stopped_with(once, &ten_times), RunEnd::Finished { .. }),
        "ten in turn hold no more than one"
    );
}

#[test]
fn the_number_of_sets_and_maps_is_bounded_by_the_state_each_one_holds() {
    let bounds = ProgramBounds {
        work: WORK,
        state_bytes: STATE_BYTES,
    };
    let buffers = ProgramBuffersInMemory::bounded_by(None);
    let refused_maps = vec![new_map(1, FAILED); 8_000];
    assert_eq!(
        ran_within(&refused_maps, &buffers, bounds).run.end,
        RunEnd::LimitReached(ProgramLimit::State)
    );
}

struct ZerosNotKept(ProgramBuffersInMemory);

impl ProgramBuffers for ZerosNotKept {
    fn allocate(&self, length: u32) -> Result<ProgramBuffer, StoreError> {
        self.0.allocate(length)
    }

    fn read(
        &self,
        buffer: ProgramBuffer,
        at: u32,
        into: &mut [u8],
    ) -> Result<PagesMoved, StoreError> {
        self.0.read(buffer, at, into)
    }

    fn write(
        &self,
        buffer: ProgramBuffer,
        at: u32,
        bytes: &[u8],
    ) -> Result<PagesMoved, StoreError> {
        if bytes == [0; 4_096] {
            return Ok(PagesMoved::NONE);
        }
        self.0.write(buffer, at, bytes)
    }

    fn free_from(&self, first: ProgramBuffer) {
        self.0.free_from(first);
    }
}

#[test]
fn values_of_a_map_may_take_a_gibibyte_together_and_not_one_more() {
    let quarter = 1u32 << 28;
    for (value_bytes, fourth) in [(quarter, 1), (quarter + 1, u64::from(FAILED))] {
        let steps: Vec<Step> = std::iter::once(new_map(1, value_bytes))
            .chain((1u8..=5).map(|key| add_key(&[key])))
            .collect();
        let buffers = ZerosNotKept(ProgramBuffersInMemory::bounded_by(None));
        let bounds = ProgramBounds {
            work: 40_000_000,
            ..BOUNDS
        };
        let Ran { run, content } = ran_within(&steps, &buffers, bounds);
        assert!(matches!(run.end, RunEnd::Finished { .. }), "{:?}", run.end);
        let answers: Vec<u64> = content
            .as_chunks::<8>()
            .0
            .iter()
            .map(|word| u64::from_le_bytes(*word))
            .collect();
        assert_eq!(answers, [0, 1, 1, 1, fourth, u64::from(FAILED)]);
    }
}

fn least_that_holds(steps: &[Step], finishes_within: impl Fn(&[Step], u64) -> bool) -> u64 {
    let (mut too_little, mut enough) = (0u64, 1 << 24);
    assert!(finishes_within(steps, enough));
    while enough - too_little > 1 {
        let tried = too_little.midpoint(enough);
        if finishes_within(steps, tried) {
            enough = tried;
        } else {
            too_little = tried;
        }
    }
    enough
}

fn least_state_beside_the_frame(steps: &[Step]) -> u64 {
    let run_within = |steps: &[Step], state_bytes: u64| {
        let buffers = ProgramBuffersInMemory::bounded_by(None);
        ran_within(
            steps,
            &buffers,
            ProgramBounds {
                work: WORK,
                state_bytes,
            },
        )
        .run
    };
    let least = least_that_holds(steps, |steps, state_bytes| {
        matches!(run_within(steps, state_bytes).end, RunEnd::Finished { .. })
    });
    least - run_within(steps, least).most_state_held
}

fn least_buffers(steps: &[Step]) -> u64 {
    least_that_holds(steps, |steps, most_bytes| {
        let buffers = ProgramBuffersInMemory::bounded_by(Some(most_bytes));
        matches!(
            ran_within(steps, &buffers, BOUNDS).run.end,
            RunEnd::Finished { .. }
        )
    })
}

#[test]
fn what_finds_a_set_a_map_a_value_or_a_pointers_end_counts_as_state_until_it_is_given_back() {
    let a_map = [new_map(1, 0), add_key(b"k")];
    let lent = |keys: &[u8]| -> Vec<Step> {
        std::iter::once(new_map(1, 0))
            .chain(keys.iter().flat_map(|key| {
                [
                    add_key(&[*key]),
                    set_value(b"v"),
                    find_key(&[*key]),
                    value(1),
                    value(1),
                ]
            }))
            .collect()
    };
    let grown = |keys: u8| -> Vec<Step> {
        std::iter::once(new_map(200, 0))
            .chain((1..=keys).map(|key| add_key(&[key; 200])))
            .collect()
    };
    let twice = |steps: &[Step], finished: Step| [steps, &[finished], steps].concat();
    for (what, steps, held) in [
        ("a set", vec![new_set()], 96),
        ("two sets", vec![new_set(), new_set()], 192),
        (
            "a set after a finished one",
            twice(&[new_set()], finish_set(0)),
            96,
        ),
        ("a map with no key", vec![new_map(1, 0)], 208),
        ("a map with room for keys", a_map.to_vec(), 256),
        (
            "a map after a finished one",
            twice(&a_map, finish_map(0)),
            256,
        ),
        (
            "a map whose room was made three times",
            grown(3),
            208 + 3 * 48,
        ),
        ("one value lent twice", lent(b"a"), 256 + 3),
        ("three values lent", lent(b"abc"), 256 + 9),
    ] {
        assert_eq!(least_state_beside_the_frame(&steps), held, "{what}");
    }
}

#[test]
fn what_a_table_grew_out_of_is_given_to_the_next() {
    let set: Vec<Step> = std::iter::once(new_set())
        .chain((0..300).map(|key| add(0, key)))
        .collect();
    let map: Vec<Step> = std::iter::once(new_map(2, 0))
        .chain((0..300u16).map(|key| add_key(&(key | 0x8080).to_le_bytes())))
        .collect();
    let next = vec![new_set(); 7];
    let finished = [&map[..], &[finish_map(0)]].concat();
    let least_pages = [
        ("a set", vec![new_set()], 0, 1),
        ("eight sets", vec![new_set()], 7, 1),
        ("a grown set", set.clone(), 0, 2),
        ("sets where a set grew", set, 7, 2),
        ("a grown map", map.clone(), 0, 2),
        ("sets where a map grew", map, 7, 3),
        ("sets where a map was", finished, 7, 2),
    ]
    .map(|(what, steps, more_sets, pages)| {
        let steps = [&steps[..], &next[..more_sets]].concat();
        ((what, least_buffers(&steps) / 4_096), (what, pages))
    });
    let (found, expected): (Vec<_>, Vec<_>) = least_pages.into_iter().unzip();
    assert_eq!(found, expected);
}

type ChargedStep = (&'static str, Vec<Step>, Step, u64);

fn a_map(key_bytes: u32, value_bytes: u32) -> Vec<Step> {
    vec![new_map(key_bytes, value_bytes)]
}

fn with_a_key(value_bytes: u32) -> Vec<Step> {
    vec![new_map(1, value_bytes), add_key(b"k")]
}

fn with_a_value(length: usize) -> Vec<Step> {
    holding_a_value(0, &vec![b'v'; length])
}

fn steps_on_a_set() -> Vec<ChargedStep> {
    let set_of = |keys: &[u32]| -> Vec<Step> {
        std::iter::once(new_set())
            .chain(keys.iter().map(|key| add(0, *key)))
            .collect()
    };
    let numbers = numbers_of_one_first_place(11);
    let up_to = |last: u32| (0..=last).collect::<Vec<u32>>();
    vec![
        ("a set made", Vec::new(), new_set(), 81),
        ("a set finished", vec![new_set()], finish_set(0), 10),
        (
            "a set asked whether it is empty",
            vec![new_set()],
            is_empty(0),
            4,
        ),
        (
            "a number asked of an empty set",
            vec![new_set()],
            holds(0, 1),
            9,
        ),
        (
            "a number asked of a set that holds it",
            set_of(&[1]),
            holds(0, 1),
            9,
        ),
        (
            "a number behind ten others",
            set_of(&numbers[..10]),
            holds(0, numbers[10]),
            49,
        ),
        ("a number added", vec![new_set()], add(0, 1), 13),
        ("a number removed", set_of(&[1]), remove(0, 1), 13),
        (
            "the number that makes 128 places of 64",
            set_of(&up_to(50)),
            add(0, 51),
            510,
        ),
    ]
}

fn steps_on_the_keys_of_a_map() -> Vec<ChargedStep> {
    let map_of = |keys: &[Vec<u8>]| -> Vec<Step> {
        std::iter::once(new_map(count(keys[0].len()), 0))
            .chain(keys.iter().map(|key| add_key(key)))
            .collect()
    };
    let keys = keys_of_one_first_place(11, b"");
    let two_byte_keys: Vec<Vec<u8>> = (0..103u16)
        .map(|key| (key | 0x8080).to_le_bytes().to_vec())
        .collect();
    let long = |length: usize| vec![b'k'; length];
    let zeros = |length: usize| vec![0; length];
    vec![
        ("a map made", Vec::new(), new_map(1, 0), 83),
        ("a map finished", with_a_value(9), finish_map(0), 27),
        (
            "a key added to an empty map",
            a_map(1, 0),
            add_key(b"k"),
            42,
        ),
        (
            "a key added to a map of large values",
            a_map(1, 40_960),
            add_key(b"k"),
            1_136,
        ),
        ("a key found", with_a_key(0), find_key(b"k"), 20),
        ("an absent key", a_map(1, 0), find_key(b"k"), 14),
        (
            "a key behind ten others",
            map_of(&keys[..10]),
            find_key(&keys[10]),
            54,
        ),
        ("a key removed", with_a_key(0), remove_key(b"k"), 33),
        (
            "a large value removed with its key",
            with_a_key(40_960),
            remove_key(b"k"),
            315,
        ),
        (
            "the key that makes 128 places of 64",
            map_of(&two_byte_keys[..52]),
            add_key(&two_byte_keys[52]),
            601,
        ),
        (
            "a long key found",
            vec![new_map(3_000, 0), add_key(&long(3_000))],
            find_key(&long(3_000)),
            859,
        ),
        (
            "a long key of zero bytes found",
            vec![new_map(3_000, 0), add_key(&zeros(3_000))],
            find_key(&zeros(3_000)),
            1542,
        ),
        (
            "a long key added",
            a_map(3_000, 0),
            add_key(&long(3_000)),
            920,
        ),
    ]
}

fn steps_on_the_values_of_a_map() -> Vec<ChargedStep> {
    let lent_long_ago: Vec<Step> = [holding_a_value(0, &[b'v'; 9]), vec![value(9); 8]].concat();
    vec![
        (
            "a value set for the first time",
            with_a_key(0),
            set_value(&[b'v'; 9]),
            38,
        ),
        (
            "a value set again",
            with_a_value(9),
            set_value(&[b'w'; 9]),
            20,
        ),
        (
            "a long value set again",
            with_a_value(40_000),
            set_value(&vec![b'w'; 40_000]),
            777,
        ),
        ("a value dropped", with_a_value(9), set_value(b""), 21),
        ("a value's length", with_a_value(9), value_length(), 9),
        ("a value lent again", with_a_value(9), value(9), 18),
        (
            "a byte stored through the last pointer lent",
            lent_long_ago.clone(),
            Step::Pokes(POINTER + 8, 0, 1),
            7,
        ),
        (
            "a byte stored through one lent long before",
            lent_long_ago,
            Step::Pokes(POINTER, 0, 1),
            11,
        ),
    ]
}

#[test]
fn work_on_sets_and_maps_is_charged_for_what_it_looks_at_and_what_it_reaches_in_the_store() {
    let buffers = ProgramBuffersInMemory::bounded_by(None);
    let work = |steps: &[Step]| ran_within(steps, &buffers, BOUNDS).run.work;
    let (found, expected): (Vec<_>, Vec<_>) = [
        steps_on_a_set(),
        steps_on_the_keys_of_a_map(),
        steps_on_the_values_of_a_map(),
    ]
    .into_iter()
    .flatten()
    .map(|(what, before, asked, units)| {
        let more = work(&[&before[..], &[asked]].concat()) - work(&before);
        ((what, more), (what, units))
    })
    .unzip();
    assert_eq!(found, expected);
}
