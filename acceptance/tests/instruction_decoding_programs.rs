#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use acceptance::windows_executable::{WindowsExecutable, WindowsSection, with_resource_directory};
use acceptance::{
    comparison_report_objects, detections, official_image, scratch_directory, write_file,
};

const ALIGNMENT: u32 = 0x1000;
const CODE_AT: u32 = 0x400;
const COUNTING: &str = "BC.Win.Virus.Ransom-9157.A";
const FOLLOWING_A_CALL: &str = "BC.Win.Virus.Virut-7001009-0";

const CONSTANT: [u8; 4] = [0x11, 0x22, 0x33, 0x04];
const ADD_TO_ECX: [u8; 2] = [0x81, 0xc1];
const ADD_TO_EDX: [u8; 2] = [0x81, 0xc2];
const SUBTRACT_FROM_ECX: [u8; 2] = [0x81, 0xe9];
const MOVE_TO_ECX: [u8; 1] = [0xb9];
const RETURN: u8 = 0xc3;

fn with_the_constant(opcode: &[u8]) -> Vec<u8> {
    [opcode, &CONSTANT].concat()
}

fn program(code: &[u8], resources: Option<&[u8]>) -> Vec<u8> {
    let sections: Vec<&[u8]> = [Some(code), resources].into_iter().flatten().collect();
    let mut placed = Vec::new();
    let mut raw_pointer = CODE_AT;
    for (number, contents) in (1u32..).zip(&sections) {
        let length = u32::try_from(contents.len()).unwrap();
        let raw_size = length.next_multiple_of(0x200);
        placed.push(WindowsSection {
            virtual_address: number.checked_mul(ALIGNMENT).unwrap(),
            virtual_size: length,
            raw_pointer,
            raw_size,
        });
        raw_pointer = raw_pointer.checked_add(raw_size).unwrap();
    }
    let mut bytes = WindowsExecutable {
        entry_point_address: ALIGNMENT,
        section_alignment: ALIGNMENT,
        file_alignment: 0x200,
        headers_size: CODE_AT,
        sections: placed,
        length: usize::try_from(raw_pointer).unwrap(),
    }
    .bytes();
    let mut raw_pointer = usize::try_from(CODE_AT).unwrap();
    for contents in sections {
        let end = raw_pointer.checked_add(contents.len()).unwrap();
        bytes
            .get_mut(raw_pointer..end)
            .unwrap()
            .copy_from_slice(contents);
        raw_pointer = end.next_multiple_of(0x200);
    }
    bytes
}

fn program_of_moves_additions_and_subtractions(moves: usize, others: usize) -> Vec<u8> {
    let (add, subtract) = (
        with_the_constant(&ADD_TO_ECX),
        with_the_constant(&SUBTRACT_FROM_ECX),
    );
    let mut code = [
        add.clone(),
        with_the_constant(&ADD_TO_EDX),
        add.repeat(others.saturating_sub(2)),
        subtract.repeat(others),
        with_the_constant(&MOVE_TO_ECX).repeat(moves),
    ]
    .concat();
    code.push(RETURN);
    program(&code, None)
}

fn program_calling_into_its_resources(between: &[u8], transfer: u8, called: u8) -> Vec<u8> {
    const CALLED_AT: usize = 0x40;
    let mut code = vec![RETURN];
    code.extend([0x90; 15]);
    code.extend([0x83, 0xc4, 0xe0]);
    code.extend(between);
    code.push(transfer);
    let after_the_transfer = code.len().checked_add(4).unwrap();
    let distance = 0x200usize
        .checked_add(CALLED_AT)
        .and_then(|target| target.checked_sub(after_the_transfer))
        .unwrap();
    code.extend(u32::try_from(distance).unwrap().to_le_bytes());
    code.push(RETURN);
    let mut resources = vec![0u8; 0x300];
    *resources.get_mut(CALLED_AT).unwrap() = called;
    let mut bytes = program(&code, Some(&resources));
    with_resource_directory(&mut bytes, 2 * ALIGNMENT, 0x200);
    bytes
}

#[test]
fn the_official_programs_that_decode_instructions_detect_what_the_reference_detects() {
    const PUSH_ALL: u8 = 0x60;
    const POP_ALL: u8 = 0x61;
    const CALL: u8 = 0xe8;
    const JUMP: u8 = 0xe9;
    let calling = program_calling_into_its_resources;
    let directory = scratch_directory("instruction-decoding-programs").unwrap();
    let image = &official_image().unwrap().image;
    for (what, contents, detected) in [
        (
            "600 instructions of three kinds",
            program_of_moves_additions_and_subtractions(100, 250),
            Some(COUNTING),
        ),
        (
            "one instruction fewer",
            program_of_moves_additions_and_subtractions(99, 250),
            None,
        ),
        (
            "too few moves",
            program_of_moves_additions_and_subtractions(30, 285),
            None,
        ),
        (
            "a call to code among the resources",
            calling(&[], CALL, PUSH_ALL),
            Some(FOLLOWING_A_CALL),
        ),
        (
            "the call 20 bytes on",
            calling(&[0x90; 20], CALL, PUSH_ALL),
            Some(FOLLOWING_A_CALL),
        ),
        (
            "the call's byte inside another instruction before it",
            calling(&[0xb8, CALL, 0, 0, 0], CALL, PUSH_ALL),
            Some(FOLLOWING_A_CALL),
        ),
        (
            "the call too far on",
            calling(&[0x90; 21], CALL, PUSH_ALL),
            None,
        ),
        ("a jump in its place", calling(&[], JUMP, PUSH_ALL), None),
        ("other code called", calling(&[], CALL, POP_ALL), None),
        (
            "bytes that are no instruction before the call",
            calling(&[0x0f, 0xff], CALL, PUSH_ALL),
            None,
        ),
    ] {
        let input = directory.join("program");
        write_file(&input, &contents).unwrap();
        let objects =
            comparison_report_objects(image, &["--every-match"], &input, &directory).unwrap();
        let expected: Vec<String> = detected.into_iter().map(str::to_owned).collect();
        assert_eq!(detections(objects.first().unwrap()), expected, "{what}");
    }
}
