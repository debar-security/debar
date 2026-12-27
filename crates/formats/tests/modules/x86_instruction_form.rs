use debar_image::{
    X86_OPERATIONS, X86InstructionPlaces, X86InstructionRecord, X86OperandKindNumbers,
    X86OperandPlaces, X86OperandSizeNumbers, X86RegisterNumbers,
};

pub fn form() -> X86InstructionRecord {
    X86InstructionRecord {
        bytes: 64,
        operation_numbers: (0u16..).take(X86_OPERATIONS).collect(),
        registers: X86RegisterNumbers {
            first_double: 0,
            first_word: 8,
            first_high_byte: 16,
            first_low_byte: 20,
            first_segment: 24,
            first_control: 30,
            first_debug: 38,
            first_floating_point: 46,
            none_in_an_address: 54,
            no_segment_named: 99,
        },
        operand_kinds: X86OperandKindNumbers {
            absent: 0,
            immediate: 1,
            relative: 2,
            register: 3,
            memory: 4,
        },
        operand_sizes: X86OperandSizeNumbers {
            byte: 0,
            word: 1,
            double: 2,
            far: 3,
            quad: 4,
            ten: 5,
            state: 6,
        },
        places: X86InstructionPlaces {
            operation: 0,
            operand_size_prefixed: 2,
            address_size_prefixed: 3,
            segment: 4,
            operands: [5, 15, 25],
            cleared_when_nothing_decodes: 35,
        },
        operand_places: X86OperandPlaces {
            kind: 0,
            size_or_register: 1,
            value: 2,
            scaled_register: 2,
            added_register: 3,
            scale: 4,
            displacement: 6,
        },
    }
}
