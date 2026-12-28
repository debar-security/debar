#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/marked_executables.rs"]
#[allow(dead_code)]
mod marked_executables;
#[path = "builders/yc_packed.rs"]
#[allow(dead_code)]
mod yc_packed;

use std::path::Path;

use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, detections, native_scan,
    scratch_directory, write_file,
};
use marked_executables::{
    KRIZ, MAGISTR_A, MAGISTR_A_DAMAGED, MAGISTR_B, MAGISTR_B_DAMAGED, Marked, PARITE, POLIPOS,
    all_of_them, kriz, magistr_a, magistr_a_damaged, magistr_b, magistr_b_damaged, parite, polipos,
    polipos_called_from, with_a_packing_section_placed_at,
};
use serde_json::{Value, json};
use yc_packed::{Form, first_decryptor, stub};

const CURSOR: &str = "Heuristics.Exploit.W32.MS05-002";
const PAST_THE_LAST_POSITION: &str = "Heuristics.BoundsCheck";
const STRONG: &str = "Test.Plain.UNOFFICIAL";
const IMPORTS: &str = "Test.Imports.UNOFFICIAL";
const STRONGLY_DETECTED: &[u8] = b"a text holding PLAINMARK and more";
const LITTLE_WORK: &str = "--limits.scan-work=1ms";
const MOST_LISTS_IN_A_ROW: usize = 1000;

struct Databases {
    directory: ScratchDirectory,
    compiled: CompiledImage,
}

impl Databases {
    fn with(test: &str, switches: Option<&str>) -> Self {
        let switches = switches.map(|line| ("own.cfg", line));
        Self::holding(test, switches.as_slice())
    }

    fn holding(test: &str, others: &[(&str, &str)]) -> Self {
        let directory = scratch_directory(test).unwrap();
        let databases = directory.join("databases");
        std::fs::create_dir(&databases).unwrap();
        let plain = ("own.ndb", "Test.Plain:0:*:504c41494e4d41524b\n");
        for (name, lines) in others.iter().chain([&plain]) {
            write_file(&databases.join(name), lines.as_bytes()).unwrap();
        }
        let compiled = compile(&databases, &directory, "built-in").unwrap();
        Self {
            directory,
            compiled,
        }
    }

    fn input(&self, contents: &[u8]) -> std::path::PathBuf {
        let input = Path::new(&*self.directory).join("input");
        write_file(&input, contents).unwrap();
        input
    }

    fn objects(&self, contents: &[u8]) -> Vec<Value> {
        let input = self.input(contents);
        comparison_report_objects(
            &self.compiled.image,
            &["--every-match"],
            &input,
            &self.directory,
        )
        .unwrap()
    }

    fn alerts(&self, contents: &[u8]) -> Vec<String> {
        let mut names = detections(&self.objects(contents)[0]);
        names.sort_unstable();
        names
    }

    fn native(&self, settings: &[&str], contents: &[u8]) -> Value {
        native_scan(&self.compiled.image, settings, &self.input(contents)).unwrap()
    }
}

#[test]
fn a_32_bit_windows_executable_carrying_the_marks_of_an_old_file_infector_is_reported_by_the_infectors_name()
 {
    const REQUIREMENT: &str = "A 32-Bit Windows Executable Carrying The Marks Of An Old File Infector Is Reported By The Infector's Name";
    let databases = Databases::with("old-file-infectors", None);
    let each: [(&str, Marked); 7] = [
        (PARITE, parite()),
        (KRIZ, kriz()),
        (MAGISTR_A, magistr_a()),
        (MAGISTR_B, magistr_b()),
        (MAGISTR_A_DAMAGED, magistr_a_damaged()),
        (MAGISTR_B_DAMAGED, magistr_b_damaged()),
        (POLIPOS, polipos()),
    ];
    for (name, marked) in &each {
        assert_eq!(databases.alerts(&marked.bytes()), [*name], "{REQUIREMENT}");
        assert_eq!(
            databases.alerts(&marked.clone().made_64_bit().bytes()),
            Vec::<String>::new(),
            "{REQUIREMENT}: {name} in 64 bits"
        );
        let in_a_library: &[&str] = if *name == KRIZ { &[KRIZ] } else { &[] };
        assert_eq!(
            databases.alerts(&marked.clone().made_a_library().bytes()),
            in_a_library,
            "{REQUIREMENT}: {name} in a library"
        );
    }
    let mut all = vec![PARITE, KRIZ, MAGISTR_A, POLIPOS];
    all.sort_unstable();
    assert_eq!(
        databases.alerts(&all_of_them().bytes()),
        all,
        "{REQUIREMENT}"
    );

    let infected = Member::deflated("infected.exe", &polipos().bytes());
    let plain = Member::stored("plain", STRONGLY_DETECTED);
    for (members, expected) in [
        (&[infected.clone()][..], POLIPOS),
        (&[infected.clone(), plain], STRONG),
    ] {
        let native = databases.native(&[], &zip_archive(members));
        assert_eq!(
            native["detections"],
            json!([{ "name": expected }]),
            "{REQUIREMENT}"
        );
    }

    for (lacking, marked) in [
        (
            "bytes behind its entry point",
            parite().cut_to(0x600 + 4095),
        ),
        (
            "bytes of its body in the last section",
            kriz().cut_to(0x600 + 0xfd1),
        ),
        (
            "a last section it writes to",
            magistr_a().with_its_last_section_read_only(),
        ),
        ("its stack", polipos().with_a_stack_of(0x7_ffff)),
        (
            "a call that leads to its start",
            polipos_called_from(&[(0x100, 0x7000)], 0x1000),
        ),
    ] {
        assert_eq!(
            databases.alerts(&marked.bytes()),
            Vec::<String>::new(),
            "{REQUIREMENT}: without {lacking}"
        );
    }

    let archive = zip_archive(&[infected]);
    let embedded = [&[0x90; 600][..], &kriz().bytes()].concat();
    for (name, holder) in [(POLIPOS, archive), (KRIZ, embedded)] {
        let objects = databases.objects(&holder);
        assert_eq!(
            detections(&objects[0]),
            Vec::<String>::new(),
            "{REQUIREMENT}"
        );
        assert_eq!(detections(&objects[1]), [name], "{REQUIREMENT}");
    }

    let calls_to_nothing: Vec<(u32, u32)> = (0..0x10_0000 / 5).map(|at| (at * 5, 0x40)).collect();
    let laborious = polipos_called_from(&calls_to_nothing, 0x10_0000).bytes();
    let unfinished = databases.native(&[LITTLE_WORK], &laborious);
    assert!(
        unfinished["findings"].to_string().contains("scan-work"),
        "{REQUIREMENT}: {unfinished}"
    );
}

#[derive(Clone, Copy)]
enum Order {
    Little,
    Big,
}

impl Order {
    const fn word(self, value: u32) -> [u8; 4] {
        match self {
            Self::Little => value.to_le_bytes(),
            Self::Big => value.to_be_bytes(),
        }
    }

    fn chunk(self, tag: [u8; 4], stated: usize, contents: &[u8]) -> Vec<u8> {
        [
            &tag[..],
            &self.word(u32::try_from(stated).unwrap()),
            contents,
        ]
        .concat()
    }

    fn header_of(self, bytes: usize) -> Vec<u8> {
        self.chunk(*b"anih", bytes, &vec![0; bytes])
    }

    fn cursor(self, chunks: &[&[u8]]) -> Vec<u8> {
        self.riff_file(*b"ACON", chunks)
    }

    fn riff_file(self, form: [u8; 4], chunks: &[&[u8]]) -> Vec<u8> {
        let contents = [&form[..], &chunks.concat()].concat();
        let tag = match self {
            Self::Little => *b"RIFF",
            Self::Big => *b"RIFX",
        };
        self.chunk(tag, contents.len(), &contents)
    }
}

#[test]
fn an_animated_cursor_whose_header_is_not_of_its_one_size_is_reported() {
    const REQUIREMENT: &str = "An Animated Cursor Whose Header Is Not Of Its One Size Is Reported As Heuristics.Exploit.W32.MS05-002";
    let databases = Databases::with("animated-cursors", None);
    for order in [Order::Little, Order::Big] {
        let (good, bad) = (order.header_of(36), order.header_of(37));
        let list = |tag: [u8; 4]| order.chunk(tag, 0, b"fram");
        let lists = |count: usize| list(*b"LIST").repeat(count);
        let empty = order.chunk(*b"junk", 0, &[]);
        for (what, reported, file) in [
            ("a header of 36 bytes", false, order.cursor(&[&good])),
            ("a header of 37 bytes", true, order.cursor(&[&bad])),
            (
                "a header of no bytes",
                true,
                order.cursor(&[&order.header_of(0)]),
            ),
            ("a second header", true, order.cursor(&[&good, &bad])),
            (
                "a header behind an odd chunk",
                true,
                order.cursor(&[&order.chunk(*b"INAM", 3, b"abc\0"), &bad]),
            ),
            (
                "a header behind an odd chunk with no byte behind it",
                false,
                order.cursor(&[&order.chunk(*b"INAM", 3, b"abc"), &bad]),
            ),
            (
                "a header behind another RIFF",
                false,
                order.cursor(&[&order.riff_file(*b"ACON", &[&good]), &bad]),
            ),
            (
                "a header behind a chunk past the end",
                false,
                order.cursor(&[&order.chunk(*b"seq ", 0xffff, b""), &bad]),
            ),
            (
                "a header behind many lists in a row",
                true,
                order.cursor(&[&lists(MOST_LISTS_IN_A_ROW - 1), &bad]),
            ),
            (
                "a header behind too many lists in a row",
                false,
                order.cursor(&[&lists(MOST_LISTS_IN_A_ROW), &bad]),
            ),
            (
                "a header behind as many lists with a chunk between",
                true,
                order.cursor(&[&lists(600), &empty, &lists(600), &bad]),
            ),
            ("a sound", false, order.riff_file(*b"WAVE", &[&bad])),
        ] {
            let expected: &[&str] = if reported { &[CURSOR] } else { &[] };
            assert_eq!(databases.alerts(&file), expected, "{REQUIREMENT}: {what}");
        }
        for tag in [*b"LIST", *b"PROP", *b"FORM", *b"CAT "] {
            assert_eq!(
                databases.alerts(&order.cursor(&[&list(tag), &bad])),
                [CURSOR],
                "{REQUIREMENT}: a header in {tag:?}"
            );
        }
        let laborious = order.cursor(&[&empty.repeat(1 << 20), &bad]);
        assert_eq!(databases.alerts(&laborious), [CURSOR], "{REQUIREMENT}");
        let unfinished = databases.native(&[LITTLE_WORK], &laborious);
        assert!(
            unfinished["findings"].to_string().contains("scan-work"),
            "{REQUIREMENT}: {unfinished}"
        );
    }
    let cursor = Member::stored(
        "a.ani",
        &Order::Little.cursor(&[&Order::Little.header_of(40)]),
    );
    let both = zip_archive(&[cursor, Member::stored("plain", STRONGLY_DETECTED)]);
    assert_eq!(
        databases.native(&[], &both)["detections"],
        json!([{ "name": STRONG }]),
        "{REQUIREMENT}"
    );
    let also_strong = Order::Little.cursor(&[
        &Order::Little.header_of(40),
        &Order::Little.chunk(*b"junk", STRONGLY_DETECTED.len(), STRONGLY_DETECTED),
    ]);
    for (settings, name) in [
        (&[][..], STRONG),
        (&["--matching.heuristic-precedence=true"], CURSOR),
    ] {
        assert_eq!(
            databases.native(settings, &also_strong)["detections"],
            json!([{ "name": name }]),
            "{REQUIREMENT}: {settings:?}"
        );
    }
}

fn magistr_importing_one_function() -> Marked {
    const DIRECTORIES_AT: usize = 0x98 + 92;
    let marked = magistr_a();
    let code = marked.sections[0].clone();
    let at = usize::try_from(code.at).unwrap();
    [
        (DIRECTORIES_AT, 16),
        (DIRECTORIES_AT + 12, code.address),
        (DIRECTORIES_AT + 16, 40),
        (at + 12, code.address + 0x40),
        (at + 16, code.address + 0x50),
        (at + 0x50, code.address + 0x60),
    ]
    .iter()
    .fold(marked, |marked, (at, field)| {
        marked.planting(*at, &field.to_le_bytes())
    })
    .planting(at + 0x40, b"a.dll")
    .planting(at + 0x62, b"f")
}

#[test]
fn the_imports_of_an_executable_are_judged_before_the_marks_of_an_infector() {
    let imports = "f0ae30626674b4e48c105b7ebf69bd29:*:Test.Imports:90\n";
    let databases = Databases::holding("imports-before-marks", &[("own.imp", imports)]);
    let precedence = "--matching.heuristic-precedence=true";
    for (settings, contents, name) in [
        (&[][..], magistr_importing_one_function(), IMPORTS),
        (&[precedence], magistr_importing_one_function(), IMPORTS),
        (&[precedence], magistr_a(), MAGISTR_A),
    ] {
        assert_eq!(
            databases.native(settings, &contents.bytes())["detections"],
            json!([{ "name": name }]),
            "{settings:?}"
        );
    }
    assert_eq!(
        databases.alerts(&magistr_importing_one_function().bytes()),
        [MAGISTR_A, IMPORTS]
    );
}

const FIRST_LAYER_AT: u32 = 0xc6;
const FIRST_LAYER_BYTES: u32 = 0xb97;

fn with_its_first_layer_ending(past_four_gibibytes: u32) -> Marked {
    let place = past_four_gibibytes.wrapping_sub(FIRST_LAYER_AT + FIRST_LAYER_BYTES);
    let stub = stub(Form::One, FIRST_LAYER_BYTES, &first_decryptor(), 0x40_218c);
    with_a_packing_section_placed_at(place, 0, &stub)
}

#[test]
fn a_yc_packed_executable_whose_first_layer_runs_past_the_last_position_a_file_can_have_is_reported()
 {
    const REQUIREMENT: &str = "A yC-Packed Executable Whose First Layer Runs Past The Last Position A File Can Have Is Reported As Heuristics.BoundsCheck";
    let reported = json!([{ "name": PAST_THE_LAST_POSITION }]);
    let nothing = json!([]);
    let databases = Databases::with("past-the-last-position", None);
    for (past, detections, damaged) in [
        (u32::MAX, &nothing, false),
        (0, &reported, true),
        (FIRST_LAYER_BYTES - 1, &reported, true),
        (FIRST_LAYER_BYTES, &nothing, true),
    ] {
        let result = databases.native(&[], &with_its_first_layer_ending(past).bytes());
        assert_eq!(&result["detections"], detections, "{REQUIREMENT}: {past}");
        assert_eq!(
            result["findings"].to_string().contains("damaged-structure"),
            damaged,
            "{REQUIREMENT}: {past}: {result}"
        );
    }
    let packed = with_its_first_layer_ending(0).bytes();
    let short = with_its_first_layer_ending(0x600);
    for (length, alerts) in [(0x600, &[PAST_THE_LAST_POSITION][..]), (0x5ff, &[])] {
        assert_eq!(
            databases.alerts(&short.clone().cut_to(length).bytes()),
            alerts,
            "{REQUIREMENT}: {length:#x} bytes"
        );
    }
    let archive = zip_archive(&[
        Member::deflated("packed.exe", &packed),
        Member::stored("plain", STRONGLY_DETECTED),
    ]);
    assert_eq!(
        databases.native(&[], &archive)["detections"],
        json!([{ "name": STRONG }]),
        "{REQUIREMENT}"
    );
    for (named, lines, alerts) in [
        (
            "every-other",
            "PE:0xfff70\nOTHER:0x7fbb\n",
            &[PAST_THE_LAST_POSITION][..],
        ),
        ("yc", "PE:0xffb7f\n", &[]),
    ] {
        let databases = Databases::with(&format!("past-the-last-position-{named}"), Some(lines));
        assert_eq!(databases.alerts(&packed), alerts, "{REQUIREMENT}: {lines}");
    }
}

#[test]
fn a_switch_line_turns_each_built_in_alert_off_by_itself() {
    const REQUIREMENT: &str = "A Switch Line Turns Each Built-In Alert Off By Itself";
    let cursor = Order::Little.cursor(&[&Order::Little.header_of(40)]);
    for (switch, line, off) in [
        ("executable-parite-check", "PE:0xfff7e\n", PARITE),
        ("executable-kriz-check", "PE:0xfff7d\n", KRIZ),
        ("executable-magistr-check", "PE:0xfff7b\n", MAGISTR_A),
        ("executable-polipos-check", "PE:0xfff77\n", POLIPOS),
        ("other-riff", "OTHER:0x7fbb\n", CURSOR),
    ] {
        let databases = Databases::with(&format!("built-in-off-{switch}"), Some(line));
        let mut expected: Vec<&str> = [PARITE, KRIZ, MAGISTR_A, POLIPOS]
            .into_iter()
            .filter(|name| *name != off)
            .collect();
        expected.sort_unstable();
        assert_eq!(
            databases.alerts(&all_of_them().bytes()),
            expected,
            "{REQUIREMENT}: {switch}"
        );
        let of_the_cursor: &[&str] = if off == CURSOR { &[] } else { &[CURSOR] };
        assert_eq!(
            databases.alerts(&cursor),
            of_the_cursor,
            "{REQUIREMENT}: {switch}"
        );
        for file in [&cursor, &all_of_them().bytes()] {
            let result = databases.native(&[], file);
            assert!(
                !result.to_string().contains("database-switch"),
                "{REQUIREMENT}: {result}"
            );
        }
        let switched_off = databases.compiled.account["switched_off"]
            .as_array()
            .unwrap();
        assert_eq!(switched_off.len(), 1, "{REQUIREMENT}: {switched_off:?}");
        assert_eq!(switched_off[0]["switch"], switch, "{REQUIREMENT}");
    }
}
