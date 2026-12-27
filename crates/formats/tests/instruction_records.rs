#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/x86_instruction_form.rs"]
mod x86_instruction_form;

use debar_formats::{LONGEST_INSTRUCTION, instruction_record};
use debar_image::X86Operation as Op;
use x86_instruction_form::form;

const RECORD_BYTES: usize = 64;

const EAX: u8 = 0;
const ECX: u8 = 1;
const EBX: u8 = 3;
const EBP: u8 = 5;
const AX: u8 = 8;
const BX: u8 = 11;
const BP: u8 = 13;
const SI: u8 = 14;
const AH: u8 = 16;
const CL: u8 = 21;
const SS: u8 = 26;
const DS: u8 = 27;
const FS: u8 = 28;
const CR0: u8 = 30;
const ST0: u8 = 46;
const NO_REGISTER: u8 = 54;
const NO_SEGMENT: u8 = 99;

const BYTE: u8 = 0;
const WORD: u8 = 1;
const DOUBLE: u8 = 2;
const FAR: u8 = 3;
const QUAD: u8 = 4;
const TEN: u8 = 5;

type OperandRecord = [u8; 10];

fn valued(access: u8, described: u8, value: i64) -> OperandRecord {
    let mut record = [access, described, 0, 0, 0, 0, 0, 0, 0, 0];
    record
        .iter_mut()
        .skip(2)
        .zip(value.to_le_bytes())
        .for_each(|(place, byte)| *place = byte);
    record
}

fn immediate(size: u8, value: i64) -> OperandRecord {
    valued(1, size, value)
}

fn relative(size: u8, value: i64) -> OperandRecord {
    valued(2, size, value)
}

fn register(number: u8) -> OperandRecord {
    valued(3, number, 0)
}

fn memory(size: u8, scaled: u8, scale: u8, added: u8, displacement: i32) -> OperandRecord {
    let [d0, d1, d2, d3] = displacement.to_le_bytes();
    [4, size, scaled, added, scale, 0, d0, d1, d2, d3]
}

fn record(
    operation: Op,
    [operand_size, address_size, segment]: [u8; 3],
    operands: &[OperandRecord],
) -> [u8; RECORD_BYTES] {
    let mut bytes = form().number_of(operation).unwrap().to_le_bytes().to_vec();
    bytes.extend([operand_size, address_size, segment]);
    bytes.extend(operands.concat());
    bytes.resize(RECORD_BYTES, 0);
    bytes.try_into().unwrap()
}

const UNPREFIXED: [u8; 3] = [0, 0, NO_SEGMENT];
const WORD_OPERANDS: [u8; 3] = [1, 0, NO_SEGMENT];
const WORD_ADDRESSES: [u8; 3] = [0, 1, NO_SEGMENT];

fn assert_decodes(code: &[u8], expected: [u8; RECORD_BYTES]) {
    let mut followed = code.to_vec();
    followed.resize(LONGEST_INSTRUCTION, 0xcc);
    let decoded = instruction_record(&followed, &form()).unwrap();
    assert_eq!(
        decoded.bytes.get(..RECORD_BYTES),
        Some(&expected[..]),
        "{code:02x?}"
    );
    assert_eq!(decoded.instruction_length, code.len(), "{code:02x?}");
    assert_eq!(
        instruction_record(code, &form()),
        Some(decoded),
        "{code:02x?}"
    );
    for cut in 0..code.len() {
        assert_eq!(
            instruction_record(code.get(..cut).unwrap(), &form()),
            None,
            "{code:02x?} cut to {cut} bytes"
        );
    }
}

#[test]
fn an_instruction_gives_its_operation_and_its_operands_in_order() {
    assert_decodes(&[0x90], record(Op::Nop, UNPREFIXED, &[]));
    assert_decodes(
        &[0x31, 0xc9],
        record(Op::Xor, UNPREFIXED, &[register(ECX), register(ECX)]),
    );
    assert_decodes(
        &[0x8b, 0x5d, 0xf8],
        record(
            Op::Mov,
            UNPREFIXED,
            &[register(EBX), memory(DOUBLE, EBP, 1, NO_REGISTER, -8)],
        ),
    );
    assert_decodes(
        &[0xb4, 0x4c],
        record(Op::Mov, UNPREFIXED, &[register(AH), immediate(BYTE, 0x4c)]),
    );
    assert_decodes(
        &[0x69, 0xc1, 0x00, 0x00, 0x00, 0x80],
        record(
            Op::Imul,
            UNPREFIXED,
            &[
                register(EAX),
                register(ECX),
                immediate(DOUBLE, i64::from(i32::MIN)),
            ],
        ),
    );
    assert_decodes(
        &[0xc8, 0x10, 0x00, 0x01],
        record(
            Op::Enter,
            UNPREFIXED,
            &[immediate(WORD, 0x10), immediate(BYTE, 1)],
        ),
    );
    assert_decodes(
        &[0xd1, 0xc0],
        record(Op::Rol, UNPREFIXED, &[register(EAX), immediate(WORD, 1)]),
    );
    assert_decodes(
        &[0xd3, 0xc0],
        record(Op::Rol, UNPREFIXED, &[register(EAX), register(CL)]),
    );
    assert_decodes(
        &[0xf7, 0xc1, 0x01, 0x00, 0x00, 0x00],
        record(Op::Test, UNPREFIXED, &[register(ECX), immediate(DOUBLE, 1)]),
    );
    assert_decodes(
        &[0x0f, 0x22, 0xc0],
        record(Op::Mov, UNPREFIXED, &[register(CR0), register(EAX)]),
    );
    assert_decodes(
        &[0x0f, 0xb7, 0xc1],
        record(Op::Movzx, UNPREFIXED, &[register(EAX), register(AX + ECX)]),
    );
}

#[test]
fn a_branch_gives_its_distance_with_its_sign() {
    assert_decodes(
        &[0x75, 0xfe],
        record(Op::Jnz, UNPREFIXED, &[relative(BYTE, -2)]),
    );
    assert_decodes(
        &[0xe8, 0xfb, 0xff, 0xff, 0xff],
        record(Op::Call, UNPREFIXED, &[relative(DOUBLE, -5)]),
    );
    assert_decodes(
        &[0x66, 0xe9, 0x00, 0x80],
        record(
            Op::Jmp,
            WORD_OPERANDS,
            &[relative(WORD, i64::from(i16::MIN))],
        ),
    );
}

#[test]
fn an_address_gives_its_scaled_register_its_added_register_and_its_displacement() {
    let mov_from = |code: &[u8], address| {
        assert_decodes(code, record(Op::Mov, UNPREFIXED, &[register(EAX), address]));
    };
    mov_from(&[0x8b, 0x44, 0x8b, 0x10], memory(DOUBLE, ECX, 4, EBX, 0x10));
    mov_from(&[0x8b, 0x04, 0x23], memory(DOUBLE, EBX, 1, NO_REGISTER, 0));
    mov_from(
        &[0x8b, 0x04, 0x8d, 0x00, 0x10, 0x40, 0x00],
        memory(DOUBLE, ECX, 4, NO_REGISTER, 0x0040_1000),
    );
    mov_from(
        &[0x8b, 0x05, 0x00, 0x10, 0x40, 0x00],
        memory(DOUBLE, NO_REGISTER, 0, NO_REGISTER, 0x0040_1000),
    );
    mov_from(
        &[0xa1, 0x00, 0x10, 0x40, 0x00],
        memory(DOUBLE, NO_REGISTER, 0, NO_REGISTER, 0x0040_1000),
    );
}

#[test]
fn a_prefix_changes_the_sizes_it_names_and_the_last_segment_wins() {
    assert_decodes(
        &[0x66, 0x50],
        record(Op::Push, WORD_OPERANDS, &[register(AX)]),
    );
    assert_decodes(
        &[0x67, 0x8b, 0x02],
        record(
            Op::Mov,
            WORD_ADDRESSES,
            &[register(EAX), memory(DOUBLE, BP, 1, SI, 0)],
        ),
    );
    assert_decodes(
        &[0x67, 0x8b, 0x47, 0xff],
        record(
            Op::Mov,
            WORD_ADDRESSES,
            &[register(EAX), memory(DOUBLE, BX, 1, NO_REGISTER, -1)],
        ),
    );
    assert_decodes(
        &[0x36, 0x64, 0xa1, 0x30, 0x00, 0x00, 0x00],
        record(
            Op::Mov,
            [0, 0, FS],
            &[
                register(EAX),
                memory(DOUBLE, NO_REGISTER, 0, NO_REGISTER, 0x30),
            ],
        ),
    );
    assert_decodes(
        &[0x67, 0xa1, 0x34, 0xf2],
        record(
            Op::Mov,
            WORD_ADDRESSES,
            &[
                register(EAX),
                memory(DOUBLE, NO_REGISTER, 0, NO_REGISTER, 0xf234),
            ],
        ),
    );
    assert_decodes(
        &[0x67, 0x66, 0xa3, 0x34, 0x12],
        record(
            Op::Mov,
            [1, 1, NO_SEGMENT],
            &[
                memory(WORD, NO_REGISTER, 0, NO_REGISTER, 0x1234),
                register(AX),
            ],
        ),
    );
    assert_decodes(&[0x16], record(Op::Push, UNPREFIXED, &[register(SS)]));
    assert_decodes(&[0x1e], record(Op::Push, UNPREFIXED, &[register(DS)]));
    assert_decodes(&[0x60], record(Op::Pushad, UNPREFIXED, &[]));
    assert_decodes(&[0x66, 0x60], record(Op::Pusha, WORD_OPERANDS, &[]));
}

#[test]
fn an_operand_wider_than_a_register_gives_its_own_size() {
    let at_ecx = |size| memory(size, ECX, 1, NO_REGISTER, 0);
    assert_decodes(&[0xff, 0x19], record(Op::Call, UNPREFIXED, &[at_ecx(FAR)]));
    assert_decodes(
        &[0x66, 0xff, 0x19],
        record(Op::Call, WORD_OPERANDS, &[at_ecx(DOUBLE)]),
    );
    assert_decodes(
        &[0xff, 0xd9],
        record(Op::Call, UNPREFIXED, &[register(ECX)]),
    );
    assert_decodes(
        &[0x66, 0xff, 0xe9],
        record(Op::Jmp, WORD_OPERANDS, &[register(AX + ECX)]),
    );
    assert_decodes(
        &[0x0f, 0xc7, 0x09],
        record(Op::Cmpxchg8b, UNPREFIXED, &[at_ecx(QUAD)]),
    );
    assert_decodes(
        &[0x0f, 0x01, 0x11],
        record(Op::Lgdt, UNPREFIXED, &[at_ecx(FAR)]),
    );
    assert_decodes(
        &[0x9a, 0x01, 0x00, 0x00, 0x00, 0xff, 0xff],
        record(Op::Call, UNPREFIXED, &[immediate(FAR, 1 - (1 << 32))]),
    );
}

#[test]
fn a_floating_point_instruction_gives_its_stack_registers_or_its_memory() {
    assert_decodes(
        &[0xd8, 0xc3],
        record(Op::Fadd, UNPREFIXED, &[register(ST0), register(ST0 + 3)]),
    );
    assert_decodes(
        &[0xdc, 0xc3],
        record(Op::Fadd, UNPREFIXED, &[register(ST0 + 3), register(ST0)]),
    );
    assert_decodes(
        &[0xdb, 0x29],
        record(Op::Fld, UNPREFIXED, &[memory(TEN, ECX, 1, NO_REGISTER, 0)]),
    );
}

#[test]
fn what_programs_were_written_against_is_kept_where_it_differs_from_the_processor() {
    assert_decodes(&[0xf0], record(Op::Lock, UNPREFIXED, &[]));
    assert_decodes(&[0xf3], record(Op::RepeatWhileEqual, UNPREFIXED, &[]));
    assert_decodes(&[0x66, 0x61], record(Op::Popa, WORD_OPERANDS, &[]));
    assert_decodes(
        &[0x0f, 0x95, 0xc1],
        record(Op::Setnz, UNPREFIXED, &[register(CL)]),
    );
    assert_decodes(&[0xdf, 0xe1], record(Op::Fstsw, UNPREFIXED, &[]));
    assert_decodes(
        &[0xd9, 0xee],
        record(Op::Fldz, UNPREFIXED, &[register(ST0), register(ST0 + 6)]),
    );
    assert_decodes(
        &[0xd9, 0x41, 0xff],
        record(
            Op::Fld,
            UNPREFIXED,
            &[memory(DOUBLE, ECX, 1, NO_REGISTER, 0xff)],
        ),
    );
    assert_decodes(
        &[0x67, 0x8b, 0x06, 0x34, 0x12],
        record(
            Op::Mov,
            WORD_ADDRESSES,
            &[register(EAX), memory(DOUBLE, NO_REGISTER, 0, EAX, 0x1234)],
        ),
    );
}

#[test]
fn bytes_that_are_no_instruction_give_no_record() {
    let unknown: [&[u8]; 12] = [
        &[],
        &[0xd6],
        &[0xf1],
        &[0x0f, 0x0f],
        &[0x0f, 0x10, 0xc0],
        &[0x8d, 0xc0],
        &[0x8f, 0xc8],
        &[0x8e, 0xf0],
        &[0xc1, 0xf0, 0x01],
        &[0xff, 0xf8],
        &[0xd9, 0xd1],
        &[0x66; LONGEST_INSTRUCTION],
    ];
    for code in unknown {
        assert_eq!(instruction_record(code, &form()), None, "{code:02x?}");
    }
}
