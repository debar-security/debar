#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::cell::Cell;

use cap::Cap;
use debar_formats::{
    ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA, DecoderHistoryHeld, FormatModule,
    ModuleContext, ModuleError, ModuleOutput, Object, ProducedBytesHeld, Room,
    WINDOWS_EXECUTABLE_SIGNATURES,
};
use debar_image::ObjectKind;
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
const UNLIMITED_WORK: u8 = 0xff;
const WORK_UNITS_PER_BUDGET_STEP: u64 = 4;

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

fn fresh_context() -> ModuleContext<'static> {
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
            current_kind: ObjectKind::WindowsExecutable,
            text_normalised_in_pieces_of: None,
        },
        None,
        WorkMeter::unlimited(),
        &ProducedBytesHeld::default(),
        &DecoderHistoryHeld::default(),
    )
}

#[expect(clippy::panic)]
fn certificate_moduli(object: &CountedReads<'_>, work: WorkMeter) -> Vec<usize> {
    let mut context = fresh_context();
    let mut moduli = Vec::new();
    let mut certificates =
        match WINDOWS_EXECUTABLE_SIGNATURES.open(Object::borrowed(object, work), &mut context) {
            Ok(certificates) => certificates,
            Err(ModuleError::Input(InputError::WorkSpent)) => return moduli,
            Err(error) => panic!("only the work budget stops the signature module: {error:?}"),
        };
    let mut ended = false;
    loop {
        match certificates.next(&mut context) {
            Ok(Some(ModuleOutput::EmbeddedCertificate(certificate))) => {
                assert!(!ended);
                moduli.push(certificate.modulus.len());
            }
            Ok(Some(ModuleOutput::EveryEmbeddedCertificateRead)) => {
                assert!(!ended);
                ended = true;
            }
            Ok(None) | Err(ModuleError::Input(InputError::WorkSpent)) => return moduli,
            Err(ModuleError::Damaged { at }) => {
                assert!(!ended);
                assert!(at < ObjectBytes::length(object));
                return moduli;
            }
            Ok(Some(_)) => panic!("the signature module yields only certificates"),
            Err(error) => {
                panic!("only the work budget and damage stop the signature module: {error:?}")
            }
        }
    }
}

fn fuzzed(input: &[u8]) {
    let Some((&chosen, rest)) = input.split_first() else {
        return;
    };
    let Some((&budget, rest)) = rest.split_first() else {
        return;
    };
    let work = if budget == UNLIMITED_WORK {
        WorkMeter::unlimited()
    } else {
        WorkMeter::allowing(u64::from(budget).saturating_mul(WORK_UNITS_PER_BUDGET_STEP))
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
    let moduli = certificate_moduli(&counted, work);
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
