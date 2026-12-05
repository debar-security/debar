#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::cell::Cell;

use cap::Cap;
use debar_formats::embedded_certificates_last_first;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 16 * 1024 * 1024;
const HEADER_READ_ALLOWANCE: u64 = 64 * 1024;
const READS_PER_SIGNATURE_BYTE: u64 = 8;
const NEW_HEADER_AT: usize = 0x80;
const OPTIONAL_HEADER_AT: usize = NEW_HEADER_AT + 24;
const SECURITY_DIRECTORY_AT: usize = OPTIONAL_HEADER_AT + 96 + 4 * 8;
const HEADERS_END: usize = 0x400;
const SHORTEST_MODULUS: usize = 128;
const LONGEST_MODULUS: usize = 513;

struct CountedReads<'b> {
    bytes: &'b [u8],
    read: Cell<u64>,
}

impl ObjectBytes for CountedReads<'_> {
    fn length(&self) -> u64 {
        self.bytes.length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.read
            .set(self.read.get().saturating_add(ObjectBytes::length(&*into)));
        self.bytes.read_at(offset, into)
    }
}

#[expect(clippy::expect_used)]
fn put(bytes: &mut [u8], at: usize, field: &[u8]) {
    bytes
        .get_mut(at..at.saturating_add(field.len()))
        .expect("the field lies within the headers")
        .copy_from_slice(field);
}

#[expect(clippy::unwrap_used)]
fn signed_with(signature: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; HEADERS_END + 0x200];
    put(&mut bytes, 0, b"MZ");
    put(
        &mut bytes,
        0x3c,
        &u32::try_from(NEW_HEADER_AT).unwrap().to_le_bytes(),
    );
    put(&mut bytes, NEW_HEADER_AT, b"PE\0\0");
    put(&mut bytes, NEW_HEADER_AT + 6, &1u16.to_le_bytes());
    put(&mut bytes, NEW_HEADER_AT + 20, &0xe0u16.to_le_bytes());
    put(&mut bytes, OPTIONAL_HEADER_AT, &0x10bu16.to_le_bytes());
    put(
        &mut bytes,
        OPTIONAL_HEADER_AT + 16,
        &0x1000u32.to_le_bytes(),
    );
    put(
        &mut bytes,
        OPTIONAL_HEADER_AT + 32,
        &0x1000u32.to_le_bytes(),
    );
    put(&mut bytes, OPTIONAL_HEADER_AT + 36, &0x200u32.to_le_bytes());
    put(&mut bytes, OPTIONAL_HEADER_AT + 60, &0x400u32.to_le_bytes());
    put(&mut bytes, OPTIONAL_HEADER_AT + 92, &16u32.to_le_bytes());
    let section = OPTIONAL_HEADER_AT + 0xe0;
    put(&mut bytes, section + 8, &0x200u32.to_le_bytes());
    put(&mut bytes, section + 12, &0x1000u32.to_le_bytes());
    put(&mut bytes, section + 16, &0x200u32.to_le_bytes());
    put(&mut bytes, section + 20, &0x400u32.to_le_bytes());
    let table_at = u32::try_from(bytes.len()).unwrap();
    let table_size = u32::try_from(signature.len().saturating_add(8)).unwrap();
    put(&mut bytes, SECURITY_DIRECTORY_AT, &table_at.to_le_bytes());
    put(
        &mut bytes,
        SECURITY_DIRECTORY_AT + 4,
        &table_size.to_le_bytes(),
    );
    bytes.extend_from_slice(&table_size.to_le_bytes());
    bytes.extend_from_slice(&0x0200u16.to_le_bytes());
    bytes.extend_from_slice(&2u16.to_le_bytes());
    bytes.extend_from_slice(signature);
    bytes
}

#[expect(clippy::unwrap_used)]
fn set_memory_limit(bytes: usize) {
    ALLOCATOR.set_limit(bytes).unwrap();
}

#[expect(clippy::unwrap_used)]
fn certificate_moduli(object: &CountedReads<'_>) -> Vec<usize> {
    embedded_certificates_last_first(object, &WorkMeter::unlimited())
        .unwrap()
        .iter()
        .map(|certificate| certificate.modulus.len())
        .collect()
}

fn fuzzed(input: &[u8]) {
    let Some((chosen, rest)) = input.split_first() else {
        return;
    };
    let built;
    let object = if chosen & 1 == 0 {
        built = signed_with(rest);
        built.as_slice()
    } else {
        rest
    };
    set_memory_limit(ALLOCATOR.allocated().saturating_add(MEMORY_BOUND_BYTES));
    let counted = CountedReads {
        bytes: object,
        read: Cell::new(0),
    };
    let moduli = certificate_moduli(&counted);
    let length = ObjectBytes::length(object);
    assert!(
        counted.read.get()
            <= length
                .saturating_mul(READS_PER_SIGNATURE_BYTE)
                .saturating_add(HEADER_READ_ALLOWANCE)
    );
    set_memory_limit(usize::MAX);
    for modulus in moduli {
        assert!((SHORTEST_MODULUS..=LONGEST_MODULUS).contains(&modulus));
    }
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
