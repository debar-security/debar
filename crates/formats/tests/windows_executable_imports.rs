#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::cell::RefCell;
use std::ops::Range;

use debar_formats::{
    BoundedMemory, ContentSwitches, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA,
    DEFAULT_MOST_EXECUTABLE_IMPORTS, DecoderHistoryHeld, ExecutableImports, FormatModule,
    ImportsDigested, ImportsWanted, InfectorLookedFor, InfectorsLookedFor, Limit, ModuleContext,
    ModuleOutput, Object, PACKED_EXECUTABLES, PartOutcome, ProducedBytesHeld, Reached, Room,
    executable_imports,
};
use debar_image::ObjectKind;
use debar_matching::{DigestNeed, ObjectDigests, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

const SECTION_ADDRESS: u32 = 0x1000;
const SECTION_AT: usize = 0x200;
const NEW_HEADER_AT: usize = 0x80;
const OPTIONAL_HEADER_AT: usize = NEW_HEADER_AT + 24;
const OPTIONAL_HEADER_BYTES: usize = 0xe0;
const IMPORT_DIRECTORY_AT: usize = OPTIONAL_HEADER_AT + 96 + 8;
const PE32: u16 = 0x10b;
const PE32_PLUS: u16 = 0x20b;
const ALL: DigestNeed = DigestNeed {
    md5: true,
    sha1: true,
    sha256: true,
};
const ALL_ZERO_TAIL: usize = 0x200;

enum Import<'n> {
    Named(&'n [u8]),
    Numbered(u16),
    At(u32),
}

use Import::{At, Named, Numbered};

struct Program {
    bytes: Vec<u8>,
    libraries: usize,
}

fn put(bytes: &mut [u8], at: usize, field: &[u8]) {
    bytes[at..at + field.len()].copy_from_slice(field);
}

fn address_of(section_offset: usize) -> u32 {
    SECTION_ADDRESS + u32::try_from(section_offset).unwrap()
}

impl Program {
    fn importing(libraries: &[(&[u8], &[Import<'_>])]) -> Self {
        let mut section = vec![0; 20 * (libraries.len() + 1)];
        for (index, (library, functions)) in libraries.iter().enumerate() {
            let addresses: Vec<u32> = functions
                .iter()
                .map(|function| match function {
                    Named(name) => {
                        let at = address_of(section.len());
                        section.extend_from_slice(&[7, 0]);
                        section.extend_from_slice(name);
                        section.push(0);
                        at
                    }
                    Numbered(ordinal) => 0x8000_0000 | u32::from(*ordinal),
                    At(address) => *address,
                })
                .chain([0])
                .collect();
            let library_at = address_of(section.len());
            section.extend_from_slice(library);
            section.push(0);
            let functions_at = address_of(section.len());
            for address in addresses {
                section.extend_from_slice(&address.to_le_bytes());
            }
            put(&mut section, 20 * index + 12, &library_at.to_le_bytes());
            put(&mut section, 20 * index + 16, &functions_at.to_le_bytes());
        }
        section.resize(section.len() + ALL_ZERO_TAIL, 0);
        Self::holding(&section, libraries.len())
    }

    fn holding(section: &[u8], libraries: usize) -> Self {
        let mut bytes = vec![0; SECTION_AT];
        let length = u32::try_from(section.len()).unwrap();
        put(&mut bytes, 0, b"MZ\x90\0");
        put(&mut bytes, 0x3c, &0x80u32.to_le_bytes());
        put(&mut bytes, NEW_HEADER_AT, b"PE\0\0");
        put(&mut bytes, NEW_HEADER_AT + 6, &1u16.to_le_bytes());
        put(&mut bytes, NEW_HEADER_AT + 20, &0xe0u16.to_le_bytes());
        put(&mut bytes, OPTIONAL_HEADER_AT, &PE32.to_le_bytes());
        for (at, field) in [
            (16, SECTION_ADDRESS),
            (32, 0x1000),
            (36, 0x200),
            (60, 0x200),
            (92, 16),
        ] {
            put(&mut bytes, OPTIONAL_HEADER_AT + at, &field.to_le_bytes());
        }
        let table = OPTIONAL_HEADER_AT + 0xe0;
        for (at, field) in [
            (8, length),
            (12, SECTION_ADDRESS),
            (16, length),
            (20, 0x200),
        ] {
            put(&mut bytes, table + at, &field.to_le_bytes());
        }
        bytes.extend_from_slice(section);
        let mut program = Self { bytes, libraries };
        let table_bytes = u32::try_from(20 * (libraries + 1)).unwrap();
        program.table(SECTION_ADDRESS, table_bytes);
        program
    }

    fn table(&mut self, address: u32, size: u32) {
        put(&mut self.bytes, IMPORT_DIRECTORY_AT, &address.to_le_bytes());
        put(
            &mut self.bytes,
            IMPORT_DIRECTORY_AT + 4,
            &size.to_le_bytes(),
        );
    }

    fn widen_its_optional_header(&mut self) {
        let section_header_at = OPTIONAL_HEADER_AT + OPTIONAL_HEADER_BYTES;
        let widened = OPTIONAL_HEADER_BYTES + 16;
        self.bytes.copy_within(
            section_header_at..section_header_at + 40,
            OPTIONAL_HEADER_AT + widened,
        );
        put(
            &mut self.bytes,
            NEW_HEADER_AT + 20,
            &u16::try_from(widened).unwrap().to_le_bytes(),
        );
        self.bytes.copy_within(
            IMPORT_DIRECTORY_AT..IMPORT_DIRECTORY_AT + 8,
            IMPORT_DIRECTORY_AT + 16,
        );
    }

    fn library_field(&mut self, library: usize, at: usize, value: u32) {
        put(
            &mut self.bytes,
            SECTION_AT + 20 * library + at,
            &value.to_le_bytes(),
        );
    }

    fn library_field_now(&self, library: usize, at: usize) -> u32 {
        let at = SECTION_AT + 20 * library + at;
        u32::from_le_bytes(self.bytes[at..at + 4].try_into().unwrap())
    }

    fn found(&self) -> ExecutableImports {
        imports_of(&self.bytes, DEFAULT_MOST_EXECUTABLE_IMPORTS)
    }
}

fn imports_of(bytes: &[u8], most_functions: u64) -> ExecutableImports {
    executable_imports(
        &bytes,
        &WorkMeter::unlimited(),
        ImportsWanted {
            digests: ALL,
            most_functions,
        },
    )
    .unwrap()
}

fn digested(text: &str) -> ExecutableImports {
    ExecutableImports::Digested(ImportsDigested {
        text_length: u64::try_from(text.len()).unwrap(),
        digests: ObjectDigests::of(text.as_bytes(), ALL),
    })
}

#[test]
fn a_programs_imports_are_digested_as_one_lowercase_text_of_library_and_function() {
    let program = Program::importing(&[
        (b"KERNEL32.dll", &[Named(b"ExitProcess"), Named(b"Sleep_2")]),
        (b"USER32.DLL", &[Named(b"MessageBoxA")]),
    ]);

    assert_eq!(
        program.found(),
        digested("kernel32.exitprocess,kernel32.sleep_2,user32.messageboxa")
    );
}

#[test]
fn only_the_first_dot_and_three_extensions_end_a_librarys_name() {
    for (library, shown) in [
        (&b"a.dll"[..], "a"),
        (b"a.ocx", "a"),
        (b"a.SYS", "a"),
        (b"a.dllx", "a"),
        (b"a.b.dll", "a.b.dll"),
        (b"a.exe", "a.exe"),
        (b"a", "a"),
        (b".dll", ""),
    ] {
        assert_eq!(
            Program::importing(&[(library, &[Named(b"f")])]).found(),
            digested(&format!("{shown}.f")),
            "{}",
            String::from_utf8_lossy(library)
        );
    }
}

#[test]
fn an_ordinal_of_a_winsock_or_ole_automation_library_is_named_and_any_other_numbered() {
    for (library, ordinal, text) in [
        (&b"WS2_32.dll"[..], 1, "ws2_32.accept"),
        (b"wsock32.dll", 115, "wsock32.wsastartup"),
        (b"wsock32.dll", 1140, "wsock32.ord1140"),
        (b"oleaut32.dll", 2, "oleaut32.sysallocstring"),
        (b"oleaut32.dll", 1, "oleaut32.ord1"),
        (b"mfc42.dll", 65535, "mfc42.ord65535"),
        (b"ws2_32", 1, "ws2_32.ord1"),
        (b"ws2_32.dllx", 1, "ws2_32.accept"),
        (b"oleaut32.dll.a", 2, "oleaut32.sysallocstring"),
    ] {
        assert_eq!(
            Program::importing(&[(library, &[Numbered(ordinal)])]).found(),
            digested(text)
        );
    }
}

#[test]
fn the_list_of_names_is_read_before_the_list_of_addresses_when_it_lies_in_the_file() {
    let mut program = Program::importing(&[(b"a.dll", &[Named(b"f")]), (b"b.dll", &[Named(b"g")])]);
    let of_the_second = program.library_field_now(1, 16);
    program.library_field(0, 0, of_the_second);
    assert_eq!(program.found(), digested("a.g,b.g"));

    program.library_field(0, 0, 0x00ff_0000);
    assert_eq!(program.found(), digested("a.f,b.g"));
}

#[test]
fn a_table_ends_at_a_library_without_a_name_and_at_its_stated_size() {
    let libraries: [(&[u8], &[Import<'_>]); 3] = [
        (b"a.dll", &[Named(b"f")]),
        (b"b.dll", &[Named(b"g")]),
        (b"c.dll", &[Named(b"h")]),
    ];
    let mut program = Program::importing(&libraries);
    for (size, text) in [
        (80, "a.f,b.g,c.h"),
        (61, "a.f,b.g,c.h"),
        (60, "a.f,b.g"),
        (21, "a.f"),
        (20, ""),
        (1, ""),
    ] {
        program.table(SECTION_ADDRESS, size);
        assert_eq!(program.found(), digested(text), "{size}");
    }
    program.table(SECTION_ADDRESS, 80);
    program.library_field(1, 12, 0);
    assert_eq!(program.found(), digested("a.f"));
}

#[test]
fn only_the_first_1024_libraries_are_read() {
    let library: (&[u8], &[Import<'_>]) = (b"a.dll", &[Named(b"f")]);
    let text = |count: usize| vec!["a.f"; count].join(",");
    for (libraries, read) in [(1023, 1023), (1024, 1024), (1025, 1024)] {
        let program = Program::importing(&vec![library; libraries]);
        assert_eq!(program.libraries, libraries);
        assert_eq!(program.found(), digested(&text(read)), "{libraries}");
    }
}

#[test]
fn a_name_is_read_to_its_zero_or_for_256_bytes() {
    let long = [b'n'; 300];
    let program = Program::importing(&[(&long, &[Named(&long)])]);
    let read = "n".repeat(256);

    assert_eq!(program.found(), digested(&format!("{read}.{read}")));
}

#[test]
fn names_about_as_far_apart_as_is_read_at_once_are_all_read() {
    let read_at_once = 4096;
    let longest_name = 256;
    for apart in read_at_once - longest_name - 2..=read_at_once + 2 {
        let mut first = vec![0; apart - 3];
        first[0] = b'f';
        let program = Program::importing(&[(b"a.dll", &[Named(&first), Named(b"g")])]);

        assert_eq!(program.found(), digested("a.f,a.g"), "{apart}");
    }
}

#[test]
fn a_function_named_too_near_the_end_of_the_file_is_left_out() {
    let mut program = Program::importing(&[(
        b"a.dll",
        &[
            Named(b"f"),
            At(0x1000 + 0x400 - 258),
            At(0x1000 + 0x400 - 257),
        ],
    )]);
    program.bytes.resize(SECTION_AT + 0x400, 0);
    for at in [8, 16] {
        put(
            &mut program.bytes,
            OPTIONAL_HEADER_AT + 0xe0 + at,
            &0x400u32.to_le_bytes(),
        );
    }

    assert_eq!(program.found(), digested("a.f,a."));
}

#[test]
fn a_function_named_outside_the_file_is_named_by_the_files_first_bytes() {
    let mut program = Program::importing(&[(b"a.dll", &[Named(b"f"), At(0x00ff_0000)])]);
    assert_eq!(program.found(), ExecutableImports::NoReadableTable);

    put(&mut program.bytes, 2, b"ab\0");
    assert_eq!(program.found(), digested("a.f,a.ab"));
}

#[test]
fn a_table_that_cannot_be_read_whole_gives_no_digest() {
    let whole = || Program::importing(&[(b"a.dll", &[Named(b"f")])]);
    let length = u32::try_from(whole().bytes.len()).unwrap();
    for (address, size) in [
        (0, 40),
        (SECTION_ADDRESS, 0),
        (0x00ff_0000, 40),
        (SECTION_ADDRESS, length),
        (SECTION_ADDRESS, u32::MAX),
    ] {
        let mut program = whole();
        program.table(address, size);
        assert_eq!(
            program.found(),
            ExecutableImports::NoReadableTable,
            "{address:x} {size:x}"
        );
    }
    for (field, value) in [(12, 0x00ff_0000), (16, 0x00ff_0000)] {
        let mut program = whole();
        program.library_field(0, field, value);
        assert_eq!(program.found(), ExecutableImports::NoReadableTable);
    }
    assert_eq!(
        Program::importing(&[(b"a.dll", &[Named(b"f"), Named(b"?g@@YAXXZ")])]).found(),
        ExecutableImports::NoReadableTable
    );
}

#[test]
fn an_import_table_the_header_does_not_count_among_its_directories_gives_no_digest() {
    let mut program = Program::importing(&[(b"a.dll", &[Named(b"f")])]);
    for (directories, found) in [
        (0, ExecutableImports::NoReadableTable),
        (1, ExecutableImports::NoReadableTable),
        (2, digested("a.f")),
        (16, digested("a.f")),
    ] {
        put(
            &mut program.bytes,
            OPTIONAL_HEADER_AT + 92,
            &u32::to_le_bytes(directories),
        );
        assert_eq!(program.found(), found, "{directories}");
    }
}

#[test]
fn a_librarys_name_may_hold_any_byte() {
    let program = Program::importing(&[(b"\xffA b.dll", &[Named(b"f")])]);
    let text = b"\xffa b.f";

    assert_eq!(
        program.found(),
        ExecutableImports::Digested(ImportsDigested {
            text_length: 6,
            digests: ObjectDigests::of(text, ALL),
        })
    );
}

#[test]
fn a_64_bit_programs_imports_are_not_read() {
    let mut program = Program::importing(&[(b"a.dll", &[Named(b"f")])]);
    program.widen_its_optional_header();
    assert_eq!(program.found(), digested("a.f"));

    put(
        &mut program.bytes,
        OPTIONAL_HEADER_AT,
        &PE32_PLUS.to_le_bytes(),
    );
    assert_eq!(program.found(), ExecutableImports::NoReadableTable);
}

#[test]
fn a_section_that_starts_beyond_the_end_of_the_file_is_as_if_it_were_not_listed() {
    let mut program = Program::importing(&[(b"a.dll", &[Named(b"f")])]);
    let second_section_at = OPTIONAL_HEADER_AT + OPTIONAL_HEADER_BYTES + 40;
    put(&mut program.bytes, NEW_HEADER_AT + 6, &2u16.to_le_bytes());
    for (at, field) in [(12, 0x8000_0000), (16, 0x200), (20, 0x0100_0000)] {
        put(
            &mut program.bytes,
            second_section_at + at,
            &u32::to_le_bytes(field),
        );
    }
    assert_eq!(program.found(), digested("a.f"));

    put(
        &mut program.bytes,
        second_section_at + 20,
        &0x200u32.to_le_bytes(),
    );
    assert_eq!(program.found(), ExecutableImports::NoReadableTable);
}

#[test]
fn a_table_naming_more_functions_than_the_most_gives_no_digest() {
    let program = Program::importing(&[
        (b"a.dll", &[Named(b"f"), Numbered(7)]),
        (b"b.dll", &[Named(b"g")]),
    ]);

    assert_eq!(imports_of(&program.bytes, 3), digested("a.f,a.ord7,b.g"));
    assert_eq!(
        imports_of(&program.bytes, 2),
        ExecutableImports::MoreThanTheMost
    );
}

#[test]
fn a_list_read_again_by_every_library_stops_when_the_work_is_spent() {
    let functions: Vec<Import<'_>> = (0..2000).map(|_| Named(b"f")).collect();
    let mut program = Program::importing(&vec![(&b"a.dll"[..], &functions[..]); 40]);
    let first = program.library_field_now(0, 16);
    for library in 1..40 {
        program.library_field(library, 16, first);
    }
    let wanted = ImportsWanted {
        digests: ALL,
        most_functions: DEFAULT_MOST_EXECUTABLE_IMPORTS,
    };
    let budget = 10_000;
    let work = WorkMeter::allowing(budget);

    assert!(matches!(
        executable_imports(&program.bytes.as_slice(), &work, wanted),
        Err(InputError::WorkSpent)
    ));
    assert!(work.spent() < 2 * budget);
}

fn walked(
    program: &dyn ObjectBytes,
    wanted: ImportsWanted,
    last_part: Option<PartOutcome>,
) -> (Vec<ImportsDigested>, Vec<Reached>) {
    let mut context = ModuleContext::new(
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
            records_wanted: true,
            current_kind: ObjectKind::WindowsExecutable,
            text_normalised_in_pieces_of: None,
        },
        last_part,
        WorkMeter::unlimited(),
        &ProducedBytesHeld::default(),
        &DecoderHistoryHeld::default(),
        &BoundedMemory::default(),
    )
    .digesting_imports(wanted)
    .following(ContentSwitches {
        infectors: [
            InfectorLookedFor::Parite,
            InfectorLookedFor::Kriz,
            InfectorLookedFor::Magistr,
            InfectorLookedFor::Polipos,
        ]
        .into_iter()
        .fold(InfectorsLookedFor::EVERY_ONE, InfectorsLookedFor::without),
        ..ContentSwitches::EVERY_ONE_ON
    });
    let object = Object::borrowed(program, WorkMeter::unlimited());
    let mut outputs = PACKED_EXECUTABLES.open(object, &mut context).unwrap();
    let mut found = Vec::new();
    while let Some(output) = outputs.next(&mut context).unwrap() {
        if let ModuleOutput::ExecutableImports(imports) = output {
            found.push(imports);
        }
    }
    (found, context.into_refusals())
}

struct ReadsNoted<'b> {
    bytes: &'b [u8],
    reads: RefCell<Vec<Range<usize>>>,
}

impl ObjectBytes for ReadsNoted<'_> {
    fn length(&self) -> u64 {
        self.bytes.length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let start = usize::try_from(offset).unwrap();
        self.reads.borrow_mut().push(start..start + into.len());
        self.bytes.read_at(offset, into)
    }
}

#[test]
fn where_the_import_table_lies_is_read_only_when_imports_are_wanted() {
    let program = Program::importing(&[(b"a.dll", &[Named(b"f")])]).bytes;
    let reads_it = |digests: DigestNeed| {
        let noted = ReadsNoted {
            bytes: &program,
            reads: RefCell::default(),
        };
        let wanted = ImportsWanted {
            digests,
            most_functions: DEFAULT_MOST_EXECUTABLE_IMPORTS,
        };
        walked(&noted, wanted, None);
        noted
            .reads
            .take()
            .iter()
            .any(|read| read.contains(&IMPORT_DIRECTORY_AT))
    };

    assert!(reads_it(ALL));
    assert!(!reads_it(DigestNeed::default()));
}

#[test]
fn the_walk_over_an_executable_gives_its_imports_once_when_they_are_wanted() {
    let program = Program::importing(&[(b"a.dll", &[Named(b"f"), Named(b"g")])]).bytes;
    let wanted = ImportsWanted {
        digests: ALL,
        most_functions: 2,
    };
    let ExecutableImports::Digested(imports) = digested("a.f,a.g") else {
        panic!("a text is digested");
    };

    assert_eq!(
        walked(&program.as_slice(), wanted, None),
        (vec![imports], vec![])
    );
    assert_eq!(
        walked(&program.as_slice(), ImportsWanted::NONE, None),
        (vec![], vec![])
    );
    assert_eq!(
        walked(
            &program.as_slice(),
            wanted,
            Some(PartOutcome::StoppedByAProgram)
        ),
        (vec![], vec![])
    );
    assert_eq!(
        walked(
            &program.as_slice(),
            ImportsWanted {
                most_functions: 1,
                ..wanted
            },
            None
        ),
        (vec![], vec![Reached::Silently(Limit::ExecutableImports)])
    );
}
