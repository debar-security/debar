#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::cell::Cell;
use std::rc::Rc;

use cap::Cap;
use debar_formats::{
    ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA, DecoderHistoryHeld,
    FormatModule, ModuleContext, ModuleError, ModuleOutput, Object, PartBytes, ProducedBytesHeld,
    Production, Room, SignatureTrust, StoreError, StoreFault, TrustJudged, TrustMemory,
    WINDOWS_EXECUTABLE_SIGNATURES,
};
use debar_image::{ObjectKind, SecondsSinceTheEpoch};
use debar_matching::{CertificateUses, DigestNeed, TrustingRule, TrustingRules, WorkMeter};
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
const READ_BYTES_FOR_A_UNIT: u64 = 1024;
const DIGESTED_BYTES_FOR_A_UNIT: u64 = 256;
const BYTES_CHARGED_FOR_A_COMPARISON: u64 = 128;
const ROOM_TO_HOLD_CERTIFICATES: u64 = 1024 * 1024;
const JUDGED_AT: SecondsSinceTheEpoch = SecondsSinceTheEpoch(1_780_272_000);
const TRUSTED_ROOT_SUBJECT: [u8; 20] = [
    0xe0, 0x47, 0xc2, 0xa6, 0xa6, 0xb6, 0xc8, 0xb4, 0x50, 0xdf, 0x79, 0xca, 0xb9, 0xa7, 0xed, 0x44,
    0x8d, 0xa2, 0x96, 0x1d,
];
const TRUSTED_ROOT_MODULUS: [u8; 128] = [
    0xca, 0xbb, 0xcb, 0xf9, 0x4c, 0xec, 0x32, 0x32, 0x8d, 0x56, 0xce, 0xd8, 0x36, 0xb9, 0xb1, 0xac,
    0x69, 0x20, 0xa7, 0x19, 0x92, 0xa3, 0x46, 0xd0, 0xb1, 0x32, 0x9b, 0x78, 0x44, 0x82, 0xd4, 0x72,
    0xc1, 0xa4, 0xde, 0xf8, 0x29, 0xf8, 0xdd, 0x79, 0x03, 0x46, 0x77, 0xd8, 0xb8, 0x3b, 0x5a, 0xad,
    0xf0, 0xe8, 0x6a, 0x00, 0x9e, 0x56, 0x0d, 0x3d, 0x38, 0x3c, 0x00, 0x32, 0xdc, 0xf4, 0xab, 0x31,
    0xbd, 0x32, 0xd3, 0xea, 0x13, 0xd6, 0x45, 0x11, 0xa2, 0x39, 0x19, 0xd2, 0xbe, 0x7a, 0x49, 0xcf,
    0x17, 0x07, 0x29, 0xf1, 0xef, 0xca, 0xcf, 0xd9, 0x5d, 0xa4, 0x5d, 0xf1, 0x78, 0x87, 0xe8, 0xda,
    0x7e, 0xb3, 0xc6, 0x5d, 0x7b, 0xcc, 0x25, 0xc9, 0x9a, 0x2b, 0xe9, 0x5e, 0x68, 0xbb, 0xc8, 0x21,
    0x64, 0x23, 0xa3, 0xe8, 0x9a, 0xb0, 0xac, 0xc8, 0x6c, 0x91, 0x52, 0x85, 0x77, 0x53, 0x63, 0xff,
];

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
fn table_written_for(signature: &[u8]) -> (u64, u64) {
    (
        u64::try_from(HEADERS_END + 0x200).unwrap(),
        ObjectBytes::length(signature).saturating_add(8),
    )
}

#[expect(clippy::unwrap_used)]
fn set_memory_limit(bytes: usize) {
    ALLOCATOR.set_limit(bytes).unwrap();
}

fn trust(judging_work: WorkMeter) -> SignatureTrust {
    SignatureTrust {
        catalogued_programs: DigestNeed {
            sha1: true,
            sha256: true,
            md5: false,
        },
        rules: Rc::new(TrustingRules::listed_newest_first(vec![TrustingRule {
            subject: TRUSTED_ROOT_SUBJECT,
            serial: None,
            modulus: TRUSTED_ROOT_MODULUS.to_vec(),
            exponent: 65537,
            uses: CertificateUses {
                code_signing: true,
                time_stamping: true,
                certificate_signing: true,
            },
            not_before: SecondsSinceTheEpoch(0),
        }])),
        moment: Some(JUDGED_AT),
        work: judging_work,
        memory: TrustMemory::bounded_by(None),
    }
}

fn fresh_context(judging_work: Option<WorkMeter>) -> ModuleContext<'static> {
    ModuleContext::new(
        ContextOfTheObject {
            room: Room {
                scan_time_spent: false,
                largest_file: None,
                scan_bytes_left: None,
                files_left: None,
            },
            room_to_produce: if judging_work.is_some() {
                ROOM_TO_HOLD_CERTIFICATES
            } else {
                0
            },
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
    )
    .keeping_produced_bytes_in(&InMemory)
    .with_signature_trust(judging_work.map(trust))
}

#[expect(clippy::panic)]
fn certificate_moduli(
    object: &CountedReads<'_>,
    listing_work: WorkMeter,
    judging_work: Option<&WorkMeter>,
    table_written: Option<(u64, u64)>,
) -> Vec<usize> {
    let mut context = fresh_context(judging_work.cloned());
    let mut moduli = Vec::new();
    let mut certificates = match WINDOWS_EXECUTABLE_SIGNATURES
        .open(Object::borrowed(object, listing_work), &mut context)
    {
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
            Ok(Some(ModuleOutput::EveryEmbeddedCertificateRead { trust_judgement })) => {
                assert!(!ended);
                ended = true;
                let Some(judgement) = trust_judgement else {
                    continue;
                };
                let Some(judging_work) = judging_work else {
                    panic!("a judgement of trust is offered only when trust is configured")
                };
                match judgement.judged(&mut context) {
                    Ok(
                        TrustJudged::NotTrusted
                        | TrustJudged::TrustedIfCatalogued {
                            certificate_table: None,
                            ..
                        },
                    ) => {}
                    Ok(
                        TrustJudged::Trusted { certificate_table }
                        | TrustJudged::TrustedIfCatalogued {
                            certificate_table: Some(certificate_table),
                            ..
                        },
                    ) => {
                        assert!(judging_work.spent() > 0);
                        match certificate_table.bytes {
                            PartBytes::Window { offset, length } => assert!(
                                offset.checked_add(length) == Some(ObjectBytes::length(object))
                                    && table_written
                                        .is_none_or(|written| written == (offset, length))
                            ),
                            PartBytes::Kept(kept) => {
                                assert!(held_table_ends_the_object(
                                    object,
                                    kept.as_ref(),
                                    table_written
                                ));
                            }
                            PartBytes::Produced(_)
                            | PartBytes::HeldElsewhere { .. }
                            | PartBytes::Regenerable(_)
                            | PartBytes::KeptCopy { .. }
                            | PartBytes::Decoded { .. } => {
                                panic!(
                                    "a trusted table is the object's own end, as a window or held once"
                                )
                            }
                        }
                    }
                    Err(fault) => {
                        panic!("the judgement of trust keeps its table in memory: {fault:?}")
                    }
                }
            }
            Ok(None) | Err(ModuleError::Input(InputError::WorkSpent)) => return moduli,
            Ok(Some(ModuleOutput::EmbeddedCertificatesUnreadable { at })) => {
                assert!(!ended);
                assert!(at < ObjectBytes::length(object));
                ended = true;
            }
            Ok(Some(_)) => panic!("the signature module yields only certificates"),
            Err(error) => {
                panic!("only the work budget stops the signature module: {error:?}")
            }
        }
    }
}

fn held_table_ends_the_object(
    object: &CountedReads<'_>,
    kept: &dyn ObjectBytes,
    table_written: Option<(u64, u64)>,
) -> bool {
    let table_length = kept.length();
    let Some(offset) = ObjectBytes::length(object).checked_sub(table_length) else {
        return false;
    };
    let mut held = vec![0u8; usize::try_from(table_length).unwrap_or(0)];
    kept.read_at(0, &mut held).is_ok()
        && usize::try_from(offset)
            .ok()
            .and_then(|offset| object.bytes.get(offset..))
            == Some(held.as_slice())
        && table_written.is_none_or(|written| written == (offset, table_length))
}

fn work_allowed(budget: u8) -> WorkMeter {
    if budget == UNLIMITED_WORK {
        WorkMeter::unlimited()
    } else {
        WorkMeter::allowing(u64::from(budget).saturating_mul(WORK_UNITS_PER_BUDGET_STEP))
    }
}

fn reads_while_judging(reads_while_listing: u64, budget: u8) -> u64 {
    let units = u64::from(budget).saturating_mul(WORK_UNITS_PER_BUDGET_STEP);
    let charged_comparisons =
        units.saturating_mul(READ_BYTES_FOR_A_UNIT) / BYTES_CHARGED_FOR_A_COMPARISON;
    reads_while_listing
        .saturating_mul(charged_comparisons.saturating_add(1))
        .saturating_add(units.saturating_mul(DIGESTED_BYTES_FOR_A_UNIT))
}

fn fuzzed(input: &[u8]) {
    let Some((&chosen, rest)) = input.split_first() else {
        return;
    };
    let Some((&budget, rest)) = rest.split_first() else {
        return;
    };
    let trusting = chosen & 2 != 0 && budget != UNLIMITED_WORK;
    let built;
    let (object, table_written) = if chosen & 1 == 0 {
        built = signed_with(rest);
        (built.as_slice(), Some(table_written_for(rest)))
    } else {
        (rest, None)
    };
    set_memory_limit(ALLOCATOR.allocated().saturating_add(MEMORY_BOUND_BYTES));
    let length = ObjectBytes::length(object);
    let reads_while_listing = length
        .saturating_mul(READS_PER_SIGNATURE_BYTE)
        .saturating_add(HEADER_READ_ALLOWANCE);
    let listed = CountedReads {
        bytes: object,
        read: Cell::new(0),
    };
    let listing_alone = work_allowed(budget);
    let mut moduli = certificate_moduli(&listed, listing_alone.clone(), None, table_written);
    assert!(listed.read.get() <= reads_while_listing);
    if trusting {
        let judged = CountedReads {
            bytes: object,
            read: Cell::new(0),
        };
        let listing_beside_trust = work_allowed(budget);
        let judging_work = work_allowed(budget);
        moduli.extend(certificate_moduli(
            &judged,
            listing_beside_trust.clone(),
            Some(&judging_work),
            table_written,
        ));
        assert!(judged.read.get() <= reads_while_judging(reads_while_listing, budget));
        assert_eq!(listing_beside_trust.spent(), listing_alone.spent());
    }
    set_memory_limit(usize::MAX);
    for modulus in moduli {
        assert!((SHORTEST_MODULUS..=LONGEST_MODULUS).contains(&modulus));
    }
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}

struct InMemory;

struct Kept(Vec<u8>);

impl ByteStore for InMemory {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(Kept(Vec::new())))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _bytes: u64) {}
}

impl Production for Kept {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }

    fn length(&self) -> u64 {
        self.0.as_slice().length()
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.as_slice().read_at(offset, into)
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        Ok(())
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        Rc::new(*self)
    }
}

impl ObjectBytes for Kept {
    fn length(&self) -> u64 {
        self.0.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.as_slice().read_at(offset, into)
    }
}
