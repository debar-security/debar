#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::too_many_lines
)]

#[path = "../../../acceptance/tests/builders/marked_executables.rs"]
#[allow(dead_code)]
mod marked_executables;
#[path = "../../../acceptance/tests/builders/yc_packed.rs"]
#[allow(dead_code)]
mod yc_packed;

use debar_formats::{
    BoundedMemory, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA, DecoderHistoryHeld, Fact,
    FileInfector, FormatModule, HookPoints, MagistrBody, ModuleContext, ModuleOutput, Object,
    PACKED_EXECUTABLES, PartOutcome, ProducedBytesHeld, RIFF_FILES, Reached, Room,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};
use marked_executables::{
    Marked, all_of_them, decryptor_of_kriz, import_name_and_keys, kriz, magistr_a, magistr_b,
    parite, polipos, polipos_called_from, section, with_a_packing_section_placed_at,
};
use yc_packed::{Form, first_decryptor, hex, stub};

const INFECTED_BY_KRIZ: Fact = Fact::MarksOf(FileInfector::Kriz);
const INFECTED_BY_PARITE: Fact = Fact::MarksOf(FileInfector::Parite);
const INFECTED_BY_POLIPOS: Fact = Fact::MarksOf(FileInfector::Polipos);
const INFECTED_BY_MAGISTR_A: Fact = Fact::MarksOf(FileInfector::MagistrA(MagistrBody::Whole));
const INFECTED_BY_MAGISTR_B: Fact = Fact::MarksOf(FileInfector::MagistrB(MagistrBody::Whole));
const CODE_AT: usize = 0x400;
const BODY_AT: usize = 0x600;
const POLIPOS_CODE_BYTES: u32 = 0x8000;
const POLIPOS_AT: usize = 0x600 + 0x8000;
const POLIPOS_BYTES: u32 = 0x9000;
const POLIPOS_FLAGS: u32 = 0xe000_0060;
const MOST_TARGETS: u32 = 1280;
const ENTERED_WITH_A_FRAME: [u8; 4] = [0x55, 0x8b, 0xec, 0x60];
const NOTHING: Vec<(usize, Vec<u8>)> = Vec::new();

fn context(
    kind: ObjectKind,
    last_part: Option<PartOutcome>,
    work: &WorkMeter,
) -> ModuleContext<'static> {
    ModuleContext::new(
        ContextOfTheObject {
            room: Room {
                scan_time_spent: false,
                largest_file: None,
                scan_bytes_left: None,
                files_left: None,
            },
            room_to_produce: 0,
            largest_decoder_history: 0,
            most_files: None,
            deepest_level: 16,
            most_decoded_script_bytes: None,
            largest_page_normalised: None,
            largest_page_without_tags: None,
            largest_text_normalised: None,
            largest_vba_module: None,
            deepest_rtf_object_data: DEFAULT_DEEPEST_RTF_OBJECT_DATA,
            found_inside_another: false,
            facts_wanted: false,
            records_wanted: false,
            current_kind: kind,
            text_normalised_in_pieces_of: None,
        },
        last_part,
        work.clone(),
        &ProducedBytesHeld::default(),
        &DecoderHistoryHeld::default(),
        &BoundedMemory::default(),
    )
}

struct Looked {
    facts: Vec<Fact>,
    refusals: Vec<Reached>,
    work: u64,
}

fn looked_through(module: &dyn FormatModule, kind: ObjectKind, file: &dyn ObjectBytes) -> Looked {
    let work = WorkMeter::unlimited();
    let mut context = context(kind, None, &work);
    let mut parts = module
        .open(Object::borrowed(file, work.clone()), &mut context)
        .unwrap();
    let mut facts = Vec::new();
    while let Some(output) = parts.next(&mut context).unwrap() {
        if let ModuleOutput::Fact(fact) = output {
            facts.push(fact);
        }
    }
    drop(parts);
    Looked {
        facts,
        refusals: context.into_refusals(),
        work: work.spent(),
    }
}

fn in_the_executable(file: &[u8]) -> Looked {
    looked_through(&PACKED_EXECUTABLES, ObjectKind::WindowsExecutable, &file)
}

fn changed(mut marked: Marked, change: impl FnOnce(&mut Marked)) -> Marked {
    change(&mut marked);
    marked
}

struct Case {
    what: String,
    file: Marked,
    reported: bool,
}

fn case(what: impl Into<String>, file: Marked, reported: bool) -> Case {
    Case {
        what: what.into(),
        file,
        reported,
    }
}

fn assert_each_is_reported_or_not(mark: Fact, cases: Vec<Case>) {
    let mut wrong = Vec::new();
    for Case {
        what,
        file,
        reported,
    } in cases
    {
        let expected: &[Fact] = if reported { &[mark] } else { &[] };
        if in_the_executable(&file.bytes()).facts != expected {
            wrong.push(format!("{what}: reported should be {reported}"));
        }
    }
    assert!(wrong.is_empty(), "{mark:?}: {wrong:#?}");
}

fn entered_as_kriz(code: &[u8]) -> Marked {
    kriz().planting(BODY_AT, &[0; 64]).planting(BODY_AT, code)
}

#[test]
fn kriz_is_told_by_the_instructions_its_decryptor_must_hold_and_no_others() {
    let filler_before_the_call = |fillers: usize| {
        let whole = decryptor_of_kriz();
        [&whole[..3], &vec![0x48; fillers], &whole[4..]].concat()
    };
    let mut cases: Vec<Case> = [
        (
            "as built",
            "909c6048e8000000005d81c001020304b9d20f00004e3e80b501020304554d4975f4",
            true,
        ),
        (
            "another first byte",
            "cc9c6048e8000000005d81c001020304b9d20f00004e3e80b501020304554d4975f4",
            true,
        ),
        (
            "flags not saved",
            "90906048e8000000005d81c001020304b9d20f00004e3e80b501020304554d4975f4",
            false,
        ),
        (
            "registers not saved",
            "909c9048e8000000005d81c001020304b9d20f00004e3e80b501020304554d4975f4",
            false,
        ),
        (
            "no filler at all",
            "909c60e8000000005db9d20f000080b501020304554d4975f5",
            true,
        ),
        (
            "a call over five bytes",
            "909c60e805000000cccccccccc5db9d20f000080b501020304554d4975f5",
            true,
        ),
        (
            "a call into the bytes it skips",
            "909c60e806000000cccccccccc5db9d20f000080b501020304554d4975f5",
            false,
        ),
        (
            "the stack pointer as the pointer",
            "909c60e8000000005cb9d20f000080b401020304554c4975f5",
            false,
        ),
        (
            "the stack pointer as the counter",
            "909c60e8000000005dbcd20f000080b501020304554d4c75f5",
            false,
        ),
        (
            "one register as both",
            "909c60e8000000005dbdd20f000080b501020304554d4d75f5",
            true,
        ),
        (
            "a move as filler",
            "909c60e8000000005dbf01020304b9d20f000080b501020304554d4975f5",
            true,
        ),
        (
            "a move of the counted bytes to a register then replaced",
            "909c60e8000000005dbfd20f0000b9d20f000080b501020304554d4975f5",
            false,
        ),
        (
            "filler using the stack pointer",
            "909c604ce8000000005db9d20f000080b501020304554d4975f5",
            false,
        ),
        (
            "filler using the pointer",
            "909c60e8000000005d4db9d20f000080b501020304554d4975f5",
            false,
        ),
        (
            "filler using the counter",
            "909c60e8000000005db9d20f00004980b501020304554d4975f4",
            false,
        ),
        (
            "a prefix before the xor",
            "909c60e8000000005db9d20f00003e80b501020304554d4975f4",
            true,
        ),
        (
            "another prefix before the xor",
            "909c60e8000000005db9d20f00002e80b501020304554d4975f4",
            false,
        ),
        (
            "the xor of another register",
            "909c60e8000000005db9d20f000080b601020304554d4975f5",
            false,
        ),
        (
            "filler behind the xor",
            "909c60e8000000005db9d20f000080b501020304554e4d4975f4",
            true,
        ),
        (
            "filler before the count",
            "909c60e8000000005db9d20f000080b501020304554d4e4975f4",
            true,
        ),
        (
            "no step of the pointer",
            "909c60e8000000005db9d20f000080b501020304554975f6",
            false,
        ),
        (
            "no step of the counter",
            "909c60e8000000005db9d20f000080b501020304554d75f6",
            false,
        ),
        (
            "another jump",
            "909c60e8000000005db9d20f000080b501020304554d4974f5",
            false,
        ),
        (
            "a loop from the filler",
            "909c60e8000000005db9d20f00004e4e80b501020304554d4975f3",
            true,
        ),
        (
            "a loop from before the filler",
            "909c60e8000000005db9d20f00004e4e80b501020304554d4975f2",
            false,
        ),
        (
            "a loop from three bytes into the xor",
            "909c60e8000000005db9d20f000080b501020304554d4975f8",
            true,
        ),
        (
            "a loop from four bytes into the xor",
            "909c60e8000000005db9d20f000080b501020304554d4975f9",
            false,
        ),
        (
            "another number of bytes",
            "909c60e8000000005db9d30f000080b501020304554d4975f5",
            false,
        ),
    ]
    .into_iter()
    .map(|(what, code, reported)| case(what, entered_as_kriz(&hex(code)), reported))
    .collect();
    cases.extend([
        case(
            "the count in the 194th byte",
            entered_as_kriz(&filler_before_the_call(163)),
            true,
        ),
        case(
            "the count in the 195th byte",
            entered_as_kriz(&filler_before_the_call(164)),
            false,
        ),
        case("in a library", kriz().made_a_library(), true),
        case(
            "the body ending with the last section",
            changed(kriz(), |it| it.sections[1].bytes = 0x1000)
                .planting(BODY_AT, &[0; 64])
                .planting(BODY_AT + 0x2e, &decryptor_of_kriz())
                .entered_at(0x202e),
            true,
        ),
        case(
            "the body a byte longer than the last section",
            changed(kriz(), |it| it.sections[1].bytes = 0x1000)
                .planting(BODY_AT, &[0; 64])
                .planting(BODY_AT + 0x2f, &decryptor_of_kriz())
                .entered_at(0x202f),
            false,
        ),
        case(
            "entered in the section before",
            kriz()
                .planting(CODE_AT, &decryptor_of_kriz())
                .entered_at(0x1000),
            false,
        ),
    ]);
    assert_each_is_reported_or_not(INFECTED_BY_KRIZ, cases);
}

fn entered_as_parite(name_at: usize, entered: &[(usize, Vec<u8>)]) -> Marked {
    let clean = parite().planting(BODY_AT, &[0; 0x1000]);
    entered.iter().fold(
        clean.planting(BODY_AT + name_at, &import_name_and_keys()),
        |marked, (at, bytes)| marked.planting(BODY_AT + at, bytes),
    )
}

#[test]
fn parite_is_told_by_its_entry_the_place_of_the_name_and_its_three_keys() {
    let mut cases = vec![
        case("as built", parite(), true),
        case("in a library", parite().made_a_library(), false),
        case(
            "entered a byte behind the section's start",
            changed(parite(), |it| it.sections[1].bytes = 0x1200).entered_at(0x2001),
            false,
        ),
        case(
            "the name in the first bytes",
            entered_as_parite(0, &NOTHING),
            true,
        ),
        case(
            "the name ending the searched bytes",
            entered_as_parite(4025, &NOTHING),
            true,
        ),
        case(
            "the name ending a byte behind them",
            entered_as_parite(4026, &NOTHING),
            false,
        ),
        case(
            "a name before it, with no keys",
            entered_as_parite(0x200, &[(0x100, b"GetProcAddress\0".to_vec())]),
            false,
        ),
        case(
            "too few bytes at the entry",
            parite().cut_to(BODY_AT + 4095),
            false,
        ),
    ];
    for key in 0..3 {
        let changed_key = 0x200 + b"GetProcAddress\0".len() + key * 8;
        cases.push(case(
            format!("another key {key}"),
            entered_as_parite(0x200, &[(changed_key, vec![0x45])]),
            false,
        ));
    }
    assert_each_is_reported_or_not(INFECTED_BY_PARITE, cases);
}

struct Magistr {
    in_memory: u32,
    in_the_file: u32,
    call: [u8; 5],
    call_at: u32,
}

impl Magistr {
    fn file(&self) -> Marked {
        let before = 0x1_0000;
        let mut marked = Marked::of(
            vec![
                section(0x1000, before, 0x400, before, 0x6000_0020),
                section(
                    0x2_0000,
                    self.in_memory,
                    0x400 + before,
                    self.in_the_file,
                    0xc000_0040,
                ),
            ],
            0x1000,
        );
        marked.file_alignment = 1;
        marked.length += 0x200;
        let at = usize::try_from(0x400 + before + self.call_at).unwrap();
        marked.planting(at, &self.call)
    }
}

#[test]
fn magistr_is_told_by_the_sizes_of_a_writable_last_section_and_a_call_in_one_window() {
    const CALL_OF_A: [u8; 5] = [0xe8, 0x2c, 0x61, 0, 0];
    const CALL_OF_B: [u8; 5] = [0xe8, 0x04, 0x72, 0, 0];
    let of = |in_memory, in_the_file, call, call_at| {
        Magistr {
            in_memory,
            in_the_file,
            call,
            call_at,
        }
        .file()
    };
    let mut of_a = vec![
        case("as built", magistr_a(), true),
        case("in a library", magistr_a().made_a_library(), false),
        case(
            "read only",
            magistr_a().with_its_last_section_read_only(),
            false,
        ),
        case(
            "the only section",
            changed(magistr_a(), |it| {
                it.sections.remove(0);
                it.entry_point = 0x2000;
            }),
            false,
        ),
    ];
    let mut of_b = vec![
        case("as built", magistr_b(), true),
        case("in a library", magistr_b().made_a_library(), false),
    ];
    for (cases, call, another_call, size_ends_in, another_end, fewest, window_from_the_end) in [
        (&mut of_a, CALL_OF_A, CALL_OF_B, 0xec, 0xeb, 0x612c, 0x7000),
        (&mut of_b, CALL_OF_B, CALL_OF_A, 0xed, 0xee, 0x7000, 0x8000),
    ] {
        let in_memory = 0x9000 + size_ends_in;
        let least_in_memory = (fewest & !0xff) + size_ends_in;
        let window = 0xa000 - window_from_the_end;
        for (what, file, reported) in [
            (
                "the least size in the file",
                of(in_memory, fewest, call, 0),
                true,
            ),
            (
                "a byte less in the file",
                of(in_memory, fewest - 1, call, 0),
                false,
            ),
            (
                "the least size in memory",
                of(least_in_memory, 0xa000, call, window),
                true,
            ),
            (
                "less in memory",
                of(least_in_memory - 0x100, 0xa000, call, window),
                false,
            ),
            (
                "another lowest byte",
                of(0x9000 + another_end, 0xa000, call, window),
                false,
            ),
            (
                "another call",
                of(in_memory, 0xa000, another_call, window),
                false,
            ),
            (
                "the call before the window",
                of(in_memory, 0xa000, call, window - 1),
                false,
            ),
            (
                "the call ending the window",
                of(in_memory, 0xa000, call, window + 4086),
                true,
            ),
            (
                "the call ending a byte behind it",
                of(in_memory, 0xa000, call, window + 4087),
                false,
            ),
            (
                "a window a short section starts",
                of(in_memory, fewest, call, 0xfe0),
                true,
            ),
        ] {
            cases.push(case(what, file, reported));
        }
    }
    assert_each_is_reported_or_not(INFECTED_BY_MAGISTR_A, of_a);
    assert_each_is_reported_or_not(INFECTED_BY_MAGISTR_B, of_b);
}

fn entered_by(calls: &[(u32, u32)], at: u32, prologue: &[u8]) -> Marked {
    polipos_called_from(calls, POLIPOS_CODE_BYTES)
        .planting(POLIPOS_AT + usize::try_from(at).unwrap(), prologue)
}

fn with_sections(count: usize) -> Marked {
    changed(polipos(), |it| {
        let between = it.sections[1].clone();
        it.sections.truncate(1);
        let worm = polipos().sections[2].clone();
        it.sections.extend((2..count).map(|number| {
            let mut between = between.clone();
            between.address += u32::try_from(number).unwrap() * 0x1000;
            between
        }));
        it.sections.push(worm);
    })
}

fn calls_to_different_places(count: u32, last: u32) -> Vec<(u32, u32)> {
    (0..count)
        .map(|call| (call * 5, 0x40 + call * 9))
        .chain([(count * 5, last)])
        .collect()
}

fn changed_worm(change: impl FnOnce(&mut marked_executables::Section)) -> Marked {
    changed(polipos(), |it| change(&mut it.sections[2]))
}

#[test]
fn polipos_is_told_by_its_headers_its_section_and_a_branch_to_one_of_three_starts() {
    let call = [(0x100, 0x7000)];
    let mut cases = vec![
        case("as built", polipos(), true),
        case("in a library", polipos().made_a_library(), false),
        case("2 sections", with_sections(2), false),
        case("3 sections", with_sections(3), true),
        case("12 sections", with_sections(12), true),
        case("13 sections", with_sections(13), false),
        case("the least stack", polipos().with_a_stack_of(0x8_0000), true),
        case(
            "a smaller stack",
            polipos().with_a_stack_of(0x7_ffff),
            false,
        ),
        case(
            "another machine",
            changed(polipos(), |it| it.machine = 0x14d),
            false,
        ),
        case(
            "with a console",
            changed(polipos(), |it| it.subsystem = 3),
            true,
        ),
        case("a driver", changed(polipos(), |it| it.subsystem = 1), false),
        case("of OS/2", changed(polipos(), |it| it.subsystem = 5), false),
        case(
            "other flags",
            changed_worm(|it| it.flags = POLIPOS_FLAGS | 0x10),
            false,
        ),
        case(
            "fewer flags",
            changed_worm(|it| it.flags = 0xe000_0020),
            false,
        ),
        case(
            "a branch over its last section's end",
            {
                let at = POLIPOS_BYTES - 8;
                entered_by(&[(0x100, at)], at, &ENTERED_WITH_A_FRAME)
            },
            false,
        ),
        case(
            "a branch to its last nine bytes",
            {
                let at = POLIPOS_BYTES - 9;
                entered_by(&[(0x100, at)], at, &ENTERED_WITH_A_FRAME)
            },
            true,
        ),
        case(
            "a branch to another section",
            entered_by(&[(0x100, 0u32.wrapping_sub(0x10_0000))], 0, &[])
                .planting(CODE_AT + 0x8000, &ENTERED_WITH_A_FRAME),
            false,
        ),
        case(
            "no branch in the first section",
            polipos_called_from(&[], POLIPOS_CODE_BYTES)
                .planting(POLIPOS_AT + 0x7000, &ENTERED_WITH_A_FRAME),
            false,
        ),
        case(
            "the last branch that is read",
            entered_by(
                &[(POLIPOS_CODE_BYTES - 6, 0x7000)],
                0x7000,
                &ENTERED_WITH_A_FRAME,
            ),
            true,
        ),
        case(
            "a branch in the last five bytes",
            entered_by(
                &[(POLIPOS_CODE_BYTES - 5, 0x7000)],
                0x7000,
                &ENTERED_WITH_A_FRAME,
            ),
            false,
        ),
        case(
            "a branch past 16 KiB",
            entered_by(&[(0x4000, 0x7000)], 0x7000, &ENTERED_WITH_A_FRAME),
            true,
        ),
        case(
            "a branch over 16 KiB",
            entered_by(&[(0x3ffe, 0x7000)], 0x7000, &ENTERED_WITH_A_FRAME),
            true,
        ),
        case(
            "behind a body like it",
            {
                let mut marked = polipos();
                let mut like_it = marked.sections[2].clone();
                like_it.address = 0x10_0000;
                marked.sections[1] = like_it;
                marked
            },
            true,
        ),
        case(
            "before a body like it",
            changed(polipos(), |it| {
                let mut like_it = it.sections[2].clone();
                like_it.address = 0x30_0000;
                like_it.at = 0x400;
                like_it.bytes = 0x1000;
                it.sections.push(like_it);
            }),
            false,
        ),
        case(
            "before a body like it with no bytes",
            changed(polipos(), |it| {
                let mut like_it = it.sections[2].clone();
                like_it.address = 0x30_0000;
                like_it.bytes = 0;
                it.sections.push(like_it);
            }),
            true,
        ),
        case(
            "in the first section alone",
            changed(polipos(), |it| {
                let mut worm = it.sections.remove(2);
                worm.flags = 0x6000_0020;
                it.sections[0].flags = POLIPOS_FLAGS;
                it.sections[0].in_memory = 0xa000;
                it.sections.push(worm);
            })
            .planting(CODE_AT + 0x200, &hex("e8fb000000"))
            .planting(CODE_AT + 0x300, &ENTERED_WITH_A_FRAME),
            false,
        ),
        case(
            "the last of as many places as are looked at",
            entered_by(
                &calls_to_different_places(MOST_TARGETS - 1, 0x7000),
                0x7000,
                &ENTERED_WITH_A_FRAME,
            ),
            true,
        ),
        case(
            "the place behind them, 16 KiB on",
            entered_by(
                &[
                    &calls_to_different_places(MOST_TARGETS - 1, 0x40 + MOST_TARGETS * 9)[..],
                    &[(0x4100, 0x7000)],
                ]
                .concat(),
                0x7000,
                &ENTERED_WITH_A_FRAME,
            ),
            false,
        ),
        case(
            "the place behind them",
            entered_by(
                &calls_to_different_places(MOST_TARGETS, 0x7000),
                0x7000,
                &ENTERED_WITH_A_FRAME,
            ),
            false,
        ),
        case(
            "behind more branches to one place",
            {
                let calls: Vec<(u32, u32)> = (0..MOST_TARGETS * 2)
                    .map(|at| (at * 5, 0x40))
                    .chain([(MOST_TARGETS * 10, 0x7000)])
                    .collect();
                entered_by(&calls, 0x7000, &ENTERED_WITH_A_FRAME)
            },
            true,
        ),
    ];
    for (in_memory, reported) in [
        (40_000, false),
        (40_001, true),
        (69_999, true),
        (70_000, false),
    ] {
        cases.push(case(
            format!("{in_memory} bytes in memory"),
            changed(changed_worm(|it| it.in_memory = in_memory), |it| {
                it.section_alignment = 1;
            }),
            reported,
        ));
    }
    for (new_header_at, reported) in [(0x800, true), (0x801, false)] {
        cases.push(case(
            format!("its header at {new_header_at:#x}"),
            changed(polipos(), |it| {
                it.new_header_at = new_header_at;
                let moved = 0x1000;
                for section in &mut it.sections {
                    section.at += moved;
                }
                it.length += 0x1000;
                it.move_what_is_planted(0x1000);
            }),
            reported,
        ));
    }
    for (prologue, reported) in [
        ("558bec60", true),
        ("558bec61", false),
        ("558bed60", false),
        ("558bec83ec1160", true),
        ("558bec83ec1161", false),
        ("558bec83ed1160", false),
        ("558bec81ec11220000", true),
        ("558bec81ec11220100", false),
        ("558bec81ec11220001", false),
        ("558bec81ed11220000", false),
    ] {
        cases.push(case(
            format!("a start of {prologue}"),
            entered_by(&call, 0x7000, &hex(prologue)),
            reported,
        ));
    }
    cases.push(case(
        "entered by a jump",
        entered_by(&call, 0x7000, &ENTERED_WITH_A_FRAME).planting(CODE_AT + 0x100, &[0xe9]),
        true,
    ));
    assert_each_is_reported_or_not(INFECTED_BY_POLIPOS, cases);
}

struct MostlyZeros {
    length: u64,
    stored: Vec<(u64, Vec<u8>)>,
}

impl ObjectBytes for MostlyZeros {
    fn length(&self) -> u64 {
        self.length
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        into.fill(0);
        for (at, bytes) in &self.stored {
            let first = offset.max(*at);
            let end = (offset + u64::try_from(into.len()).unwrap())
                .min(at + u64::try_from(bytes.len()).unwrap());
            if first < end {
                let count = usize::try_from(end - first).unwrap();
                let to = usize::try_from(first - offset).unwrap();
                let from = usize::try_from(first - at).unwrap();
                into[to..to + count].copy_from_slice(&bytes[from..from + count]);
            }
        }
        Ok(())
    }
}

#[test]
fn polipos_is_looked_for_in_a_first_section_of_up_to_a_gibibyte() {
    for (code_bytes, reported) in [(1 << 30, true), ((1 << 30) + 1, false)] {
        let worm_at = 0x400 + (1 << 30) + 0x200;
        let mut marked = polipos();
        marked.file_alignment = 1;
        marked.sections[0].bytes = code_bytes;
        marked.sections[0].in_memory = 0x1000;
        marked.sections[1].address = 0x4100_0000;
        marked.sections[2].address = 0x4200_0000;
        marked.sections[1].at = 0;
        marked.sections[1].bytes = 0;
        marked.sections[2].at = worm_at;
        marked.length = CODE_AT;
        marked.forget_what_is_planted();
        let call = [&[0xe8][..], &(0x4200_7000_u32 - 0x1105).to_le_bytes()].concat();
        let file = MostlyZeros {
            length: u64::from(worm_at + POLIPOS_BYTES),
            stored: vec![
                (0, marked.bytes()),
                (0x500, call),
                (u64::from(worm_at) + 0x7000, ENTERED_WITH_A_FRAME.to_vec()),
            ],
        };
        let expected: &[Fact] = if reported {
            &[INFECTED_BY_POLIPOS]
        } else {
            &[]
        };
        assert_eq!(
            looked_through(&PACKED_EXECUTABLES, ObjectKind::WindowsExecutable, &file).facts,
            expected,
            "{code_bytes:#x}"
        );
    }
}

#[test]
fn an_executable_marked_by_several_infectors_names_each_in_one_order() {
    let every_mark = [
        INFECTED_BY_PARITE,
        INFECTED_BY_KRIZ,
        INFECTED_BY_MAGISTR_A,
        INFECTED_BY_POLIPOS,
    ];
    assert_eq!(in_the_executable(&all_of_them().bytes()).facts, every_mark);
}

#[test]
fn no_infector_is_looked_for_behind_a_program_that_stops_the_scan_of_its_executable() {
    for (outcome, expected) in [
        (PartOutcome::StoppedByAProgram, &[][..]),
        (PartOutcome::Scanned, &[INFECTED_BY_KRIZ][..]),
    ] {
        let work = WorkMeter::unlimited();
        let with_programs = |last_part| {
            context(ObjectKind::WindowsExecutable, last_part, &work)
                .giving_its_hook_points(HookPoints::Given)
        };
        let file = kriz().bytes();
        let file = file.as_slice();
        let mut parts = PACKED_EXECUTABLES
            .open(
                Object::borrowed(&file, work.clone()),
                &mut with_programs(None),
            )
            .unwrap();
        let first = parts.next(&mut with_programs(None)).unwrap();
        assert!(matches!(first, Some(ModuleOutput::HookPoint { .. })));
        let mut facts = Vec::new();
        while let Some(output) = parts.next(&mut with_programs(Some(outcome))).unwrap() {
            if let ModuleOutput::Fact(fact) = output {
                facts.push(fact);
            }
        }
        assert_eq!(facts, expected, "{outcome:?}");
    }
}

#[test]
fn looking_for_a_mark_is_charged_for_the_bytes_searched_and_the_sections_read() {
    const UNITS_FOR_4096_BYTES: u64 = 117;
    let work = |marked: &Marked| in_the_executable(&marked.bytes()).work;
    let entered_elsewhere = parite().entered_at(0x1000);
    assert!(work(&parite()) >= work(&entered_elsewhere) + UNITS_FOR_4096_BYTES);
    let not_searched = magistr_a().with_its_last_section_read_only();
    assert!(work(&magistr_a()) >= work(&not_searched) + UNITS_FOR_4096_BYTES);

    let of_chunks = |count: usize| {
        let file = riff(&[&chunk(*b"junk", 0, b"").repeat(count)]);
        looked_through(&RIFF_FILES, ObjectKind::Riff, &file.as_slice()).work
    };
    assert!(of_chunks(200) >= of_chunks(100) + 200);

    let of_sections = |count: usize| {
        let one = section(0x1000, 0x1000, 0x400, 0x200, 0x6000_0020);
        let mut marked = Marked::of(vec![one; count], 0x1000);
        marked.length = 0x178 + 40 * 2000;
        work(&marked)
    };
    let (thousand, two_thousand) = (of_sections(1000), of_sections(2000));
    assert!(thousand >= 34_000, "{thousand}");
    assert!(two_thousand - thousand >= 34_000, "{two_thousand}");
}

fn riff(chunks: &[&[u8]]) -> Vec<u8> {
    [&b"RIFF\0\0\0\0ACON"[..], &chunks.concat()].concat()
}

fn chunk(tag: [u8; 4], stated: u32, contents: &[u8]) -> Vec<u8> {
    [&tag[..], &stated.to_le_bytes(), contents].concat()
}

#[test]
fn an_animated_cursor_is_told_by_the_first_header_that_does_not_state_36_bytes() {
    let list = chunk(*b"LIST", 0, b"fram");
    let bad = chunk(*b"anih", 37, &[0; 38]);
    let good = chunk(*b"anih", 36, &[0; 36]);
    let up_to_a_list_at = |at: usize| {
        let contents = at - 12 - 8;
        chunk(
            *b"junk",
            u32::try_from(contents).unwrap(),
            &vec![0; contents],
        )
    };
    let mut cases = vec![
        ("36 bytes", riff(&[&good]), false),
        ("35 bytes", riff(&[&chunk(*b"anih", 35, &[0; 36])]), true),
        (
            "no bytes, ending the file",
            riff(&[&chunk(*b"anih", 0, &[])]),
            true,
        ),
        ("cut short in its size", riff(&[&bad[..7]]), false),
        ("behind 36 bytes", riff(&[&good, &bad]), true),
        ("behind 999 lists", riff(&[&list.repeat(999), &bad]), true),
        (
            "behind 1000 lists",
            riff(&[&list.repeat(1000), &bad]),
            false,
        ),
        (
            "behind 999 lists twice",
            riff(&[&list.repeat(999), &good, &list.repeat(999), &bad]),
            true,
        ),
        ("in a list cut short", riff(&[&list[..10]]), false),
        (
            "behind an odd chunk",
            riff(&[&chunk(*b"junk", 1, b"xx"), &bad]),
            true,
        ),
        (
            "behind another file",
            riff(&[&chunk(*b"RIFX", 0, b""), &bad]),
            false,
        ),
    ];
    for at in (4080..=4100).step_by(2) {
        cases.push((
            "in a list at the edge of a read",
            riff(&[&up_to_a_list_at(at), &list, &bad]),
            true,
        ));
    }
    for (what, file, reported) in cases {
        let expected: &[Fact] = if reported {
            &[Fact::CursorHeaderOfAnotherSize]
        } else {
            &[]
        };
        let looked = looked_through(&RIFF_FILES, ObjectKind::Riff, &file.as_slice());
        assert_eq!(looked.facts, expected, "{what}, {} bytes", file.len());
    }
}

fn entered_as_yc(form: Form, count: u32, place: u32, placed_bytes: u32) -> Marked {
    let section_at = match form {
        Form::One => place,
        Form::Two => place.wrapping_sub(0x10),
        Form::Three => place.wrapping_add(0x18),
    };
    let stub = stub(form, count, &first_decryptor(), 0x40_218c);
    with_a_packing_section_placed_at(section_at, placed_bytes, &stub)
}

#[test]
fn yc_is_reported_when_its_first_layer_runs_past_the_last_position_a_file_can_have() {
    const LAYER_AT: u32 = 0xc6;
    for form in [Form::One, Form::Two, Form::Three] {
        for count in [0x801_u32, 0xb97, 0x1fff] {
            let runs_past = 0u32.wrapping_sub(LAYER_AT + count);
            let starts_past = 0u32.wrapping_sub(LAYER_AT);
            for (what, place, reported, not_unpacked) in [
                ("ends at the last position", runs_past - 1, false, false),
                ("ends a byte past it", runs_past, true, true),
                ("starts at it", starts_past - 1, true, true),
                ("starts a byte past it", starts_past, false, true),
                ("starts four gibibytes behind", u32::MAX, false, true),
            ] {
                let marked = entered_as_yc(form, count, place, 0);
                let looked = in_the_executable(&marked.bytes());
                let expected: &[Fact] = if reported {
                    &[Fact::UnpackingReadsPastTheFile]
                } else {
                    &[]
                };
                assert_eq!(looked.facts, expected, "{what}: {count:#x}");
                assert_eq!(
                    !looked.refusals.is_empty(),
                    not_unpacked,
                    "{what}: {count:#x}"
                );
            }
            let kept_nowhere = entered_as_yc(form, count, runs_past, 0x200);
            assert_eq!(in_the_executable(&kept_nowhere.bytes()).facts, &[]);
        }
    }
    let place = 0xffff_e800_u32;
    let end_of_the_layer = place.wrapping_add(LAYER_AT + 0x1fff);
    for (length, reported) in [(end_of_the_layer, true), (end_of_the_layer - 1, false)] {
        let cut =
            entered_as_yc(Form::One, 0x1fff, place, 0).cut_to(usize::try_from(length).unwrap());
        let expected: &[Fact] = if reported {
            &[Fact::UnpackingReadsPastTheFile]
        } else {
            &[]
        };
        assert_eq!(
            in_the_executable(&cut.bytes()).facts,
            expected,
            "{length:#x}"
        );
    }
}
