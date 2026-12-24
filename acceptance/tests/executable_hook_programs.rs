#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;

use acceptance::windows_executable::{WindowsExecutable, WindowsSection, with_resource_directory};
use acceptance::{
    comparison_report_objects, detections, official_image, scratch_directory, write_file,
};

const ALIGNMENT: u32 = 0x1000;
const FILE_ALIGNMENT: usize = 0x200;
const HEADERS: usize = 0x400;
const SECTION_NAMES_AT: usize = 0x80 + 24 + 224;
const SECTION_ENTRY_BYTES: usize = 40;
const BASE_OF_DATA_AT: usize = 0x80 + 24 + 24;
const RESOURCES_ADDRESS: u32 = 2 * ALIGNMENT;
const RETURN: u8 = 0xc3;
const NOTHING: u8 = 0x90;

const ENTRY_IN_PDATA: &str = "BC.Win.Packed.Locky-31475";
const MANY_ONE_BYTE_INSTRUCTIONS: &str = "BC.Win.Trojan.Swrort-17210";
const RESOURCES_NAMED_IN_CHINESE: &str = "BC.Win.Packed.ConfuserEx-6428556-1";

fn program(sections: &[(&[u8], Vec<u8>)], entry_point_address: u32, after_it: &[u8]) -> Vec<u8> {
    let mut placed = Vec::new();
    let mut length = HEADERS;
    for (number, (_, contents)) in (1u32..).zip(sections) {
        let raw_size = contents.len().next_multiple_of(FILE_ALIGNMENT);
        placed.push(WindowsSection {
            virtual_address: number.checked_mul(ALIGNMENT).unwrap(),
            virtual_size: u32::try_from(raw_size).unwrap(),
            raw_pointer: u32::try_from(length).unwrap(),
            raw_size: u32::try_from(raw_size).unwrap(),
        });
        length = length.checked_add(raw_size).unwrap();
    }
    let mut bytes = WindowsExecutable {
        entry_point_address,
        section_alignment: ALIGNMENT,
        file_alignment: u32::try_from(FILE_ALIGNMENT).unwrap(),
        headers_size: u32::try_from(HEADERS).unwrap(),
        sections: placed,
        length,
    }
    .bytes();
    let mut raw_pointer = HEADERS;
    for (number, (name, contents)) in sections.iter().enumerate() {
        let entry = number.checked_mul(SECTION_ENTRY_BYTES).unwrap();
        put(
            &mut bytes,
            SECTION_NAMES_AT.checked_add(entry).unwrap(),
            name,
        );
        put(&mut bytes, raw_pointer, contents);
        raw_pointer = raw_pointer
            .checked_add(contents.len().next_multiple_of(FILE_ALIGNMENT))
            .unwrap();
    }
    bytes.extend_from_slice(after_it);
    bytes
}

fn put(bytes: &mut [u8], at: usize, field: &[u8]) {
    bytes
        .get_mut(at..at.checked_add(field.len()).unwrap())
        .unwrap()
        .copy_from_slice(field);
}

fn entering_a_section_named(name: &[u8], entry_point_address: u32) -> Vec<u8> {
    let code = [
        [RETURN; 64].as_slice(),
        b"__set_app_type\0.pdata\0\0_CIsin\0_CIcos\0",
    ]
    .concat();
    program(
        &[(b".text", code.clone()), (name, code)],
        entry_point_address,
        b"",
    )
}

fn one_byte_instructions_then_a_branch(instructions: usize) -> Vec<u8> {
    const BRANCH: [u8; 2] = [0x75, 0x00];
    let mut code = vec![NOTHING; instructions];
    code.extend(BRANCH);
    code.push(RETURN);
    let path = [
        b"NB10".as_slice(),
        &[1; 12],
        b"C:\\local0\\asf\\release\\build-2.2.14\\support\\Release\\ab.pdb\0",
    ]
    .concat();
    program(&[(b".text", code)], ALIGNMENT, &path)
}

fn metadata_naming_resources(first_letter: &str, declared: u32) -> Vec<u8> {
    let contents = [
        b"mscoree.dll\0System.Reflection\0System.Security\0".as_slice(),
        &0xbeef_caceu32.to_le_bytes(),
        &1u32.to_le_bytes(),
        &8u32.to_le_bytes(),
        &[0; 8],
        &2u32.to_le_bytes(),
        &declared.to_le_bytes(),
        b"  ",
        first_letter.as_bytes(),
        b".resources\0",
    ]
    .concat();
    let sections = [
        (b".text".as_slice(), contents),
        (b".rsrc", vec![0; 16]),
        (b".reloc", vec![0; 16]),
    ];
    let mut bytes = program(&sections, ALIGNMENT, b"");
    put(&mut bytes, BASE_OF_DATA_AT, &0u32.to_le_bytes());
    bytes
}

fn carrying_in_its_resources(build_path: &[u8], resource: (u32, u32), hidden: &[u8]) -> Vec<u8> {
    const ENTRY_AT: u32 = 0x48;
    const CONTENTS_AT: u32 = 0x60;
    const SUBDIRECTORY: u32 = 0x8000_0000;
    let mut tree = Vec::new();
    for (identifier, leads_to) in [
        (resource.0, SUBDIRECTORY | 0x18),
        (resource.1, SUBDIRECTORY | 0x30),
        (0, ENTRY_AT),
    ] {
        tree.extend([0; 14]);
        tree.extend(1u16.to_le_bytes());
        tree.extend(u32::to_le_bytes(identifier));
        tree.extend(u32::to_le_bytes(leads_to));
    }
    tree.extend(
        RESOURCES_ADDRESS
            .checked_add(CONTENTS_AT)
            .unwrap()
            .to_le_bytes(),
    );
    tree.extend(u32::try_from(hidden.len()).unwrap().to_le_bytes());
    tree.resize(usize::try_from(CONTENTS_AT).unwrap(), 0);
    tree.extend_from_slice(hidden);
    let length = u32::try_from(tree.len()).unwrap();
    let code = [&[RETURN; 32], build_path].concat();
    let mut bytes = program(&[(b".text", code), (b".rsrc", tree)], ALIGNMENT, b"");
    with_resource_directory(&mut bytes, RESOURCES_ADDRESS, length);
    bytes
}

fn carrying_a_page_inverted(identifier: u32, page: &[u8]) -> Vec<u8> {
    const PAGE: u32 = 0x17;
    let inverted: Vec<u8> = page.iter().map(|byte| !byte).collect();
    carrying_in_its_resources(
        b"script2exe\\Release\\hta2exe.pdb",
        (PAGE, identifier),
        &inverted,
    )
}

fn carrying_a_script_enciphered(key: &[u8], script: &[u8]) -> Vec<u8> {
    const ICON: u32 = 2;
    let mut hidden = vec![0; 0x38];
    hidden.extend(u32::try_from(script.len()).unwrap().to_le_bytes());
    hidden.extend(enciphered(key, script));
    carrying_in_its_resources(b"script2exe\\Release\\mywscript.pdb", (ICON, 0x81), &hidden)
}

fn enciphered(key: &[u8], text: &[u8]) -> Vec<u8> {
    let mut state: Vec<u8> = (0..=u8::MAX).collect();
    let at = |state: &[u8], index: u8| state.get(usize::from(index)).copied().unwrap();
    let mut second = 0u8;
    for (index, key_byte) in (0..=u8::MAX).zip(key.iter().cycle()) {
        second = second
            .wrapping_add(at(&state, index))
            .wrapping_add(*key_byte);
        state.swap(usize::from(index), usize::from(second));
    }
    let (mut first, mut second) = (0u8, 0u8);
    text.iter()
        .map(|byte| {
            first = first.wrapping_add(1);
            second = second.wrapping_add(at(&state, first));
            state.swap(usize::from(first), usize::from(second));
            let sum = at(&state, first).wrapping_add(at(&state, second));
            byte ^ at(&state, sum)
        })
        .collect()
}

#[test]
fn the_official_programs_of_the_two_hook_points_detect_what_the_reference_detects() {
    const PAGE_LOOKED_FOR: u32 = 0x82;
    const KEY: &[u8] = b"AgyUouKrxGu0q4lFjxxbWR4agvL7xFR0";
    let pdata = 2 * ALIGNMENT;
    let detected = entering_a_section_named(b".pdata", pdata);
    let page_holding_it = carrying_a_page_inverted(PAGE_LOOKED_FOR, &detected);
    let directory = scratch_directory("executable-hook-programs").unwrap();
    let image = &official_image().unwrap().image;
    for (what, contents, expected) in [
        (
            "an entry point in .pdata",
            detected.clone(),
            Some(ENTRY_IN_PDATA),
        ),
        (
            "an entry point at its last byte",
            entering_a_section_named(b".pdata", pdata | 0x1ff),
            Some(ENTRY_IN_PDATA),
        ),
        (
            "an entry point before it",
            entering_a_section_named(b".pdata", ALIGNMENT),
            None,
        ),
        (
            "a section of another name",
            entering_a_section_named(b".pdatb", pdata),
            None,
        ),
        (
            "51 one-byte instructions before a branch",
            one_byte_instructions_then_a_branch(51),
            Some(MANY_ONE_BYTE_INSTRUCTIONS),
        ),
        ("50 of them", one_byte_instructions_then_a_branch(50), None),
        (
            "resources named in Chinese",
            metadata_naming_resources("\u{4e00}", 0x19),
            Some(RESOURCES_NAMED_IN_CHINESE),
        ),
        (
            "a smaller size declared",
            metadata_naming_resources("\u{4e00}", 0x18),
            None,
        ),
        (
            "resources named in English",
            metadata_naming_resources("abc", 0x19),
            None,
        ),
        (
            "a program inverted in a page's place",
            page_holding_it.clone(),
            Some(ENTRY_IN_PDATA),
        ),
        (
            "the same in another resource",
            carrying_a_page_inverted(PAGE_LOOKED_FOR + 1, &detected),
            None,
        ),
        (
            "a program enciphered in a script's place",
            carrying_a_script_enciphered(KEY, &detected),
            Some(ENTRY_IN_PDATA),
        ),
        (
            "one program inside another inside a third",
            carrying_a_script_enciphered(KEY, &page_holding_it),
            Some(ENTRY_IN_PDATA),
        ),
        (
            "a script enciphered with another key",
            carrying_a_script_enciphered(b"another key", &detected),
            None,
        ),
    ] {
        let input = directory.join("program");
        write_file(&input, &contents).unwrap();
        let objects =
            comparison_report_objects(image, &["--every-match"], &input, &directory).unwrap();
        let names: BTreeSet<String> = objects.iter().flat_map(detections).collect();
        let expected: BTreeSet<String> = expected.into_iter().map(str::to_owned).collect();
        assert_eq!(names, expected, "{what}");
    }
}
