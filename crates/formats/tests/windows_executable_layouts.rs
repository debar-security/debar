#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation
)]

use debar_formats::{
    BoundedMemory, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA, DecoderHistoryHeld,
    FormatModule, ModuleContext, ModuleOutput, Object, ProducedBytesHeld, Room,
    RoomForVersionInformation, WINDOWS_EXECUTABLE_SECTIONS, executable_layout,
};
use debar_image::ObjectKind;
use debar_matching::{ExecutableLayout, ExecutableSection, VersionInformationNeed, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

const NEW_HEADER_AT: usize = 0x80;

#[derive(Clone)]
struct Section {
    virtual_address: u32,
    virtual_size: u32,
    raw_pointer: u32,
    raw_size: u32,
}

#[derive(Clone)]
struct Pe {
    dos_magic: &'static [u8; 2],
    new_header_at: u32,
    optional_magic: u16,
    optional_header_bytes: u16,
    data_directories: u32,
    entry_point_address: u32,
    section_alignment: u32,
    file_alignment: u32,
    headers_bytes: u32,
    sections: Vec<Section>,
    length: usize,
}

impl Pe {
    fn new() -> Self {
        Self {
            dos_magic: b"MZ",
            new_header_at: NEW_HEADER_AT as u32,
            optional_magic: 0x10b,
            optional_header_bytes: 0xe0,
            data_directories: 16,
            entry_point_address: 0x1010,
            section_alignment: 0x1000,
            file_alignment: 0x200,
            headers_bytes: 0x200,
            sections: vec![
                Section {
                    virtual_address: 0x1000,
                    virtual_size: 0x200,
                    raw_pointer: 0x200,
                    raw_size: 0x200,
                },
                Section {
                    virtual_address: 0x2000,
                    virtual_size: 0x400,
                    raw_pointer: 0x400,
                    raw_size: 0x400,
                },
            ],
            length: 0x800,
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let mut bytes = vec![0u8; self.length.max(0x400)];
        let mut put = |at: usize, field: &[u8]| bytes[at..at + field.len()].copy_from_slice(field);
        put(0, self.dos_magic);
        put(0x3c, &self.new_header_at.to_le_bytes());
        put(NEW_HEADER_AT, b"PE\0\0");
        put(
            NEW_HEADER_AT + 6,
            &(self.sections.len() as u16).to_le_bytes(),
        );
        put(
            NEW_HEADER_AT + 20,
            &self.optional_header_bytes.to_le_bytes(),
        );
        let optional = NEW_HEADER_AT + 24;
        put(optional, &self.optional_magic.to_le_bytes());
        put(optional + 16, &self.entry_point_address.to_le_bytes());
        put(optional + 32, &self.section_alignment.to_le_bytes());
        put(optional + 36, &self.file_alignment.to_le_bytes());
        put(optional + 60, &self.headers_bytes.to_le_bytes());
        let directories_count_at = if self.optional_magic == 0x20b {
            108
        } else {
            92
        };
        put(
            optional + directories_count_at,
            &self.data_directories.to_le_bytes(),
        );
        let table = optional + usize::from(self.optional_header_bytes);
        for (index, section) in self.sections.iter().enumerate() {
            let at = table + index * 40;
            put(at + 8, &section.virtual_size.to_le_bytes());
            put(at + 12, &section.virtual_address.to_le_bytes());
            put(at + 16, &section.raw_size.to_le_bytes());
            put(at + 20, &section.raw_pointer.to_le_bytes());
        }
        bytes.truncate(self.length);
        bytes
    }

    fn headers_then_zeros(&self) -> HeadersThenZeros {
        let headers = Self {
            length: 0x400,
            ..self.clone()
        };
        HeadersThenZeros {
            headers: headers.bytes(),
            length: self.length as u64,
        }
    }

    fn hashed_windows(&self) -> Result<Vec<(u32, u32)>, &'static str> {
        let object = self.headers_then_zeros();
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
                records_wanted: false,
                current_kind: ObjectKind::WindowsExecutable,
                text_normalised_in_pieces_of: None,
            },
            None,
            WorkMeter::unlimited(),
            &ProducedBytesHeld::default(),
            &DecoderHistoryHeld::default(),
            &debar_formats::BoundedMemory::default(),
        );
        let mut sections = WINDOWS_EXECUTABLE_SECTIONS
            .open(
                Object::borrowed(&object, WorkMeter::unlimited()),
                &mut context,
            )
            .unwrap();
        let mut windows = Vec::new();
        while let Some(output) = sections.next(&mut context).unwrap() {
            let ModuleOutput::ExecutableSections(table) = output else {
                return Err("only sections are given");
            };
            windows.extend(
                table
                    .iter()
                    .map(|ExecutableSection { start, length }| (*start, *length)),
            );
        }
        Ok(windows)
    }

    fn layout(&self) -> Option<ExecutableLayout> {
        executable_layout(
            ObjectKind::WindowsExecutable,
            &self.bytes().as_slice(),
            &WorkMeter::unlimited(),
            VersionInformationNeed::Wanted,
            &mut RoomForVersionInformation::within(&BoundedMemory::default()),
        )
        .unwrap()
    }

    fn entry_point(&self) -> Option<u32> {
        self.layout().map(|layout| layout.entry_point)
    }

    fn section_starts(&self) -> Option<Vec<(u32, u32)>> {
        self.layout().map(|layout| {
            layout
                .sections
                .iter()
                .map(|ExecutableSection { start, length }| (*start, *length))
                .collect()
        })
    }
}

struct HeadersThenZeros {
    headers: Vec<u8>,
    length: u64,
}

impl ObjectBytes for HeadersThenZeros {
    fn length(&self) -> u64 {
        self.length
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        for (at, byte) in (offset..).zip(into.iter_mut()) {
            *byte = self.headers.get(at as usize).copied().unwrap_or(0);
        }
        Ok(())
    }
}

#[test]
fn the_entry_point_maps_through_its_section_and_every_section_is_listed() {
    let pe = Pe::new();
    assert_eq!(pe.entry_point(), Some(0x210));
    assert_eq!(
        pe.section_starts(),
        Some(vec![(0x200, 0x200), (0x400, 0x400)])
    );
}

#[test]
fn the_machine_and_an_unknown_optional_header_magic_are_not_checked() {
    let mut pe = Pe::new();
    pe.optional_magic = 0x1234;
    assert_eq!(pe.entry_point(), Some(0x210));
    pe.dos_magic = b"ZM";
    assert_eq!(pe.entry_point(), Some(0x210));
}

#[test]
fn a_pe32_plus_optional_header_needs_its_longer_fixed_part() {
    let mut pe = Pe::new();
    pe.optional_magic = 0x20b;
    pe.data_directories = 0;
    pe.optional_header_bytes = 0x70;
    assert_eq!(pe.entry_point(), Some(0x210));
    pe.optional_header_bytes = 0x6f;
    assert_eq!(pe.entry_point(), None);
}

#[test]
fn an_optional_header_too_small_for_its_data_directories_fails() {
    let mut pe = Pe::new();
    pe.optional_header_bytes = 0x5f;
    pe.data_directories = 0;
    assert_eq!(pe.entry_point(), None);
    pe.optional_header_bytes = 0x60;
    assert_eq!(pe.entry_point(), Some(0x210));
    pe.optional_header_bytes = 0xdf;
    pe.data_directories = 16;
    assert_eq!(pe.entry_point(), None);
    pe.optional_header_bytes = 0xe0;
    pe.data_directories = 99;
    assert_eq!(pe.entry_point(), Some(0x210));
}

#[test]
fn the_section_table_follows_the_declared_optional_header_size() {
    let mut pe = Pe::new();
    pe.optional_header_bytes = 0x100;
    assert_eq!(
        pe.section_starts(),
        Some(vec![(0x200, 0x200), (0x400, 0x400)])
    );
}

#[test]
fn a_header_without_its_magics_sections_or_new_header_fails() {
    let mut pe = Pe::new();
    pe.sections.clear();
    assert_eq!(pe.entry_point(), None);
    let mut pe = Pe::new();
    pe.dos_magic = b"MX";
    assert_eq!(pe.entry_point(), None);
    let mut pe = Pe::new();
    pe.new_header_at = 0;
    assert_eq!(pe.entry_point(), None);
    let mut pe = Pe::new();
    pe.new_header_at = 0x000f_fff0;
    assert_eq!(pe.entry_point(), None);
    let short = &Pe::new().bytes()[..0x3f];
    assert_eq!(
        executable_layout(
            ObjectKind::WindowsExecutable,
            &short,
            &WorkMeter::unlimited(),
            VersionInformationNeed::Wanted,
            &mut RoomForVersionInformation::within(&BoundedMemory::default())
        )
        .unwrap(),
        None
    );
}

#[test]
fn an_entry_point_inside_the_headers_aligned_up_to_the_section_alignment_is_its_own_offset() {
    let mut pe = Pe::new();
    pe.entry_point_address = 0x300;
    assert_eq!(pe.entry_point(), Some(0x300));
    pe.entry_point_address = 0x900;
    assert_eq!(pe.entry_point(), None);
    pe.entry_point_address = 0x100;
    pe.headers_bytes = 0xffff_f001;
    assert_eq!(pe.entry_point(), None);
    pe.headers_bytes = 0x1000;
    assert_eq!(pe.entry_point(), Some(0x100));
    pe.entry_point_address = 0;
    pe.headers_bytes = 0;
    assert_eq!(pe.entry_point(), None);
    pe.headers_bytes = 0x200;
    assert_eq!(pe.entry_point(), Some(0));
}

#[test]
fn an_entry_point_beyond_a_sections_raw_data_fails() {
    let mut pe = Pe::new();
    pe.sections[0].virtual_size = 0x1000;
    pe.entry_point_address = 0x1300;
    assert_eq!(pe.entry_point(), None);
}

#[test]
fn the_last_section_in_the_table_holding_the_entry_point_maps_it() {
    let mut pe = Pe::new();
    pe.sections[1].virtual_address = 0x1000;
    assert_eq!(pe.entry_point(), Some(0x410));
}

#[test]
fn sections_are_aligned_to_the_file_alignment_or_its_fallback() {
    let mut pe = Pe::new();
    pe.file_alignment = 0x1000;
    assert_eq!(pe.section_starts().unwrap()[0], (0x200, 0x200));

    let mut pe = Pe::new();
    pe.file_alignment = 0x180;
    pe.sections[0].raw_pointer = 0x210;
    pe.sections[0].raw_size = 0x100;
    pe.sections[1].raw_pointer = 0x480;
    pe.sections[1].raw_size = 0x300;
    assert_eq!(
        pe.section_starts(),
        Some(vec![(0x180, 0x180), (0x480, 0x300)])
    );
    assert_eq!(pe.entry_point(), Some(0x190));
    pe.sections[1].raw_pointer = 0x400;
    assert_eq!(pe.section_starts().unwrap()[0], (0x200, 0x200));

    let mut pe = Pe::new();
    pe.file_alignment = 0;
    pe.sections[0].raw_pointer = 0x210;
    pe.sections[0].raw_size = 0x1f0;
    assert_eq!(pe.section_starts().unwrap()[0], (0x210, 0x1f0));
    assert_eq!(pe.entry_point(), Some(0x220));
}

#[test]
fn section_addresses_are_aligned_to_the_section_alignment() {
    let mut pe = Pe::new();
    pe.section_alignment = 0;
    pe.sections[0].virtual_address = 0x1010;
    assert_eq!(pe.entry_point(), Some(0x200));

    let mut pe = Pe::new();
    pe.sections[0].virtual_address = 0x1010;
    pe.entry_point_address = 0x1008;
    assert_eq!(pe.entry_point(), Some(0x208));
}

#[test]
fn a_section_past_the_end_is_cut_and_one_beyond_the_file_is_kept_empty() {
    let mut pe = Pe::new();
    pe.sections[1].raw_size = 0x10000;
    pe.entry_point_address = 0x23f0;
    assert_eq!(pe.entry_point(), Some(0x7f0));
    assert_eq!(pe.section_starts().unwrap()[1], (0x400, 0x400));
    pe.entry_point_address = 0x2400;
    assert_eq!(pe.entry_point(), None);

    let mut pe = Pe::new();
    pe.sections.insert(
        1,
        Section {
            virtual_address: 0x3000,
            virtual_size: 0x200,
            raw_pointer: 0x10000,
            raw_size: 0x200,
        },
    );
    assert_eq!(
        pe.section_starts(),
        Some(vec![(0x200, 0x200), (0x10000, 0), (0x400, 0x400)])
    );
}

#[test]
fn a_section_value_with_its_sign_bit_set_fails_unless_cut_or_emptied_first() {
    let mut pe = Pe::new();
    pe.sections[1].raw_size = 0xffff_ff00;
    assert_eq!(pe.entry_point(), None);
    pe.sections[1].raw_size = 0x8000_0000;
    assert_eq!(pe.entry_point(), Some(0x210));

    let mut pe = Pe::new();
    pe.sections[1].virtual_size = 0x8000_0000;
    assert_eq!(pe.entry_point(), None);
    let mut pe = Pe::new();
    pe.sections[1].virtual_address = 0x8000_0000;
    assert_eq!(pe.entry_point(), None);
    let mut pe = Pe::new();
    pe.sections[1].raw_pointer = 0x8000_0000;
    assert_eq!(pe.entry_point(), Some(0x210));
}

#[test]
fn many_sections_are_accepted() {
    let mut pe = Pe::new();
    pe.length = 0x4000;
    pe.sections.extend((0..198).map(|_| Section {
        virtual_address: 0x9000,
        virtual_size: 0,
        raw_pointer: 0,
        raw_size: 0,
    }));
    assert_eq!(pe.section_starts().unwrap().len(), 200);
}

const ONE_GIBIBYTE: u32 = 1 << 30;

#[test]
fn a_section_of_exactly_one_gibibyte_is_hashed_and_a_longer_one_is_not() {
    let mut pe = Pe::new();
    pe.sections[1].virtual_size = ONE_GIBIBYTE;
    pe.sections[1].raw_size = ONE_GIBIBYTE;
    pe.length = 0x400 + ONE_GIBIBYTE as usize;

    assert_eq!(
        pe.hashed_windows().unwrap(),
        [(0x200, 0x200), (0x400, ONE_GIBIBYTE)]
    );

    pe.sections[1].virtual_size = ONE_GIBIBYTE + 0x200;
    pe.sections[1].raw_size = ONE_GIBIBYTE + 0x200;
    pe.length = 0x600 + ONE_GIBIBYTE as usize;

    assert_eq!(pe.hashed_windows().unwrap(), [(0x200, 0x200)]);
}

#[test]
fn the_hash_parse_fails_when_every_section_starts_beyond_the_file() {
    let mut pe = Pe::new();
    pe.sections = vec![
        Section {
            virtual_address: 0x1000,
            virtual_size: 0x200,
            raw_pointer: 0x1_0000,
            raw_size: 0x200,
        },
        Section {
            virtual_address: 0x2000,
            virtual_size: 0x200,
            raw_pointer: 0x2_0000,
            raw_size: 0x200,
        },
    ];

    assert_eq!(pe.hashed_windows().unwrap(), []);
}

#[test]
fn removing_missing_sections_leaves_the_rest_hashed_while_one_remains() {
    let mut pe = Pe::new();
    pe.sections.insert(
        0,
        Section {
            virtual_address: 0x3000,
            virtual_size: 0x200,
            raw_pointer: 0x1_0000,
            raw_size: 0x200,
        },
    );

    assert_eq!(
        pe.hashed_windows().unwrap(),
        [(0x200, 0x200), (0x400, 0x400)]
    );
}

#[test]
fn a_program_states_a_length_up_to_the_furthest_end_of_its_headers_sections_and_certificates() {
    const CERTIFICATE_TABLE_AT: usize = NEW_HEADER_AT + 24 + 128;
    let stated = |pe: &Pe, certificates: Option<(u32, u32)>| {
        let mut bytes = pe.bytes();
        if let Some((offset, length)) = certificates {
            let entry = [offset.to_le_bytes(), length.to_le_bytes()].concat();
            bytes[CERTIFICATE_TABLE_AT..CERTIFICATE_TABLE_AT + 8].copy_from_slice(&entry);
        }
        let object = Object::held(bytes, WorkMeter::unlimited());
        WINDOWS_EXECUTABLE_SECTIONS
            .length_it_states(&object)
            .unwrap()
    };
    let sound = Pe::new();
    let mut last_goes_on = Pe::new();
    last_goes_on.sections[1].raw_size = 0x4000;
    let mut first_goes_on = Pe::new();
    first_goes_on.sections[0].raw_size = 0x4000;
    let mut an_empty_one_far_away = Pe::new();
    an_empty_one_far_away.sections[1].raw_size = 0;
    an_empty_one_far_away.sections[1].raw_pointer = 0x9000;
    let mut headers_past_the_sections = Pe::new();
    headers_past_the_sections.headers_bytes = 0x1000;
    headers_past_the_sections.entry_point_address = 0x10;
    for (pe, certificates, length) in [
        (&sound, None, 0x800),
        (&sound, Some((0x800, 0x300)), 0xb00),
        (&sound, Some((0x100, 0x300)), 0x800),
        (&last_goes_on, None, 0x4400),
        (&first_goes_on, None, 0x4200),
        (&an_empty_one_far_away, None, 0x400),
        (&headers_past_the_sections, None, 0x1000),
    ] {
        assert_eq!(stated(pe, certificates), Some(length));
    }
}
