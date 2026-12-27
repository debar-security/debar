#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::rc::Rc;

use debar_formats::{
    ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA, DecoderHistoryHeld,
    FormatModule, HELD_CERTIFICATE_BYTES, ModuleContext, ModuleOutput, Object, ProducedBytesHeld,
    Production, Room, SignatureTrust, StoreError, StoreFault, TrustJudged, TrustJudgement,
    TrustMemory, WINDOWS_EXECUTABLE_SIGNATURES,
};
use debar_image::{ObjectKind, SecondsSinceTheEpoch};
use debar_matching::{CertificateUses, DigestNeed, TrustingRule, TrustingRules, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

const SIGNED_WITH_TRUST: &[u8] =
    include_bytes!("../../../fuzz/seeds/executable_signatures/trusted_through_a_rule");
const SEED_SETTINGS: usize = 2;
const SECURITY_DIRECTORY_AT: usize = 0x80 + 24 + 96 + 4 * 8;
const TABLE_HEADER_BYTES: usize = 8;
const TABLE_ALIGNMENT: usize = 8;
const SEQUENCE: u8 = 0x30;
const FIRST_CONTEXT: u8 = 0xa0;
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
const BYTES_DIGESTED_FOR_A_UNIT: u64 = 256;
const BYTES_READ_FOR_A_UNIT: u64 = 1024;
const SMALLEST_SEED_MODULUS_BYTES: u64 = 128;
const RULE_EXPONENT_BITS: u64 = 24;
const MODULAR_STEPS_PER_EXPONENT_BIT: u64 = 2;
const MODULUS_BYTES_PER_DIGESTED_BYTE: u64 = 32;
const LEAST_KEY_VERIFICATION_WORK: u64 = RULE_EXPONENT_BITS
    * MODULAR_STEPS_PER_EXPONENT_BIT
    * SMALLEST_SEED_MODULUS_BYTES
    * SMALLEST_SEED_MODULUS_BYTES
    / MODULUS_BYTES_PER_DIGESTED_BYTE
    / BYTES_DIGESTED_FOR_A_UNIT;
const CHECKSUM_BYTES: usize = 4;
const DIRECTORY_ENTRY_BYTES: usize = 8;
const LONG_AFTER_EVERY_EXPIRY: SecondsSinceTheEpoch = SecondsSinceTheEpoch(253_402_300_799);

fn the_trusting_root() -> TrustingRules {
    TrustingRules::listed_newest_first(vec![TrustingRule {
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
    }])
}

fn signed_executable() -> Vec<u8> {
    SIGNED_WITH_TRUST[SEED_SETTINGS..].to_vec()
}

fn rules(count: u16) -> TrustingRules {
    TrustingRules::listed_newest_first(
        (0..count)
            .map(|rule| rule.to_le_bytes()[0])
            .map(|seed| TrustingRule {
                subject: [seed; 20],
                serial: None,
                modulus: vec![seed.wrapping_add(1); 128],
                exponent: 65537,
                uses: CertificateUses {
                    code_signing: true,
                    time_stamping: true,
                    certificate_signing: true,
                },
                not_before: SecondsSinceTheEpoch(0),
            })
            .collect(),
    )
}

fn context(
    rules: Option<TrustingRules>,
    moment: Option<SecondsSinceTheEpoch>,
    trust_work: WorkMeter,
) -> ModuleContext<'static> {
    ModuleContext::new(
        ContextOfTheObject {
            room: Room {
                scan_time_spent: false,
                largest_file: None,
                scan_bytes_left: None,
                files_left: None,
            },
            room_to_produce: ROOM_TO_HOLD_CERTIFICATES,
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
    .with_signature_trust(rules.map(|rules| SignatureTrust {
        catalogued_programs: DigestNeed::default(),
        rules: Rc::new(rules),
        moment,
        work: trust_work,
        memory: TrustMemory::bounded_by(None),
    }))
}

fn authenticode_digested_bytes(executable: &[u8]) -> u64 {
    let table_length = usize::try_from(u32::from_le_bytes(
        executable[SECURITY_DIRECTORY_AT + 4..SECURITY_DIRECTORY_AT + 8]
            .try_into()
            .unwrap(),
    ))
    .unwrap();
    u64::try_from(executable.len() - table_length - CHECKSUM_BYTES - DIRECTORY_ENTRY_BYTES).unwrap()
}

fn work_judging(executable: Vec<u8>, rule_count: u16) -> u64 {
    work_walking(executable.clone(), Some(rules(rule_count)), Some(JUDGED_AT))
        - work_walking(executable, None, Some(JUDGED_AT))
}

fn work_walking(
    executable: Vec<u8>,
    rules: Option<TrustingRules>,
    moment: Option<SecondsSinceTheEpoch>,
) -> u64 {
    let work = WorkMeter::unlimited();
    let mut context = context(rules, moment, work.clone());
    let object = Object::held(executable, work.clone());
    let mut certificates = WINDOWS_EXECUTABLE_SIGNATURES
        .open(object, &mut context)
        .unwrap();
    while let Some(output) = certificates.next(&mut context).unwrap() {
        if let ModuleOutput::EveryEmbeddedCertificateRead { trust_judgement } = output {
            judged_trusted(trust_judgement, &mut context);
        }
    }
    work.spent()
}

struct Judged {
    work_after_listing: u64,
    trusted: bool,
}

struct InPiecesOfAByte {
    bytes: Kept,
    joined_up_to: u64,
}

impl ObjectBytes for InPiecesOfAByte {
    fn length(&self) -> u64 {
        ObjectBytes::length(&self.bytes)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.bytes.read_at(offset, into)
    }

    fn pieces_a_read_crosses(&self, offset: u64, length: u64) -> u64 {
        self.joined_up_to.saturating_sub(offset).min(length)
    }
}

#[test]
fn judging_an_executable_joined_from_pieces_is_charged_for_them_to_the_trust_time_alone() {
    let executable = signed_executable();
    let digested = authenticode_digested_bytes(&executable);
    let spent_judging = |bytes: Rc<dyn ObjectBytes>| {
        let (scan_work, trust_work) = (WorkMeter::unlimited(), WorkMeter::unlimited());
        let mut context = context(
            Some(the_trusting_root()),
            Some(JUDGED_AT),
            trust_work.clone(),
        );
        let mut certificates = WINDOWS_EXECUTABLE_SIGNATURES
            .open(Object::kept(bytes, scan_work.clone()), &mut context)
            .unwrap();
        while let Some(output) = certificates.next(&mut context).unwrap() {
            if let ModuleOutput::EveryEmbeddedCertificateRead { trust_judgement } = output {
                let before = (scan_work.spent(), trust_work.spent());
                assert!(judged_trusted(trust_judgement, &mut context));
                return (scan_work.spent() - before.0, trust_work.spent() - before.1);
            }
        }
        panic!("no judgement was handed on");
    };
    let (_, whole) = spent_judging(Rc::new(Kept(executable.clone())));
    let (to_the_scan, in_pieces) = spent_judging(Rc::new(InPiecesOfAByte {
        bytes: Kept(executable),
        joined_up_to: digested,
    }));
    assert_eq!(to_the_scan, 0);
    assert!(
        in_pieces >= whole + 4 * digested,
        "{digested} pieces digested were charged {whole} then {in_pieces}"
    );
}

fn judged_at(executable: Vec<u8>, moment: Option<SecondsSinceTheEpoch>) -> Judged {
    let work = WorkMeter::unlimited();
    let mut context = context(Some(the_trusting_root()), moment, work.clone());
    let object = Object::held(executable, work.clone());
    let mut certificates = WINDOWS_EXECUTABLE_SIGNATURES
        .open(object, &mut context)
        .unwrap();
    let mut listed_at = None;
    let mut trusted = false;
    while let Some(output) = certificates.next(&mut context).unwrap() {
        if let ModuleOutput::EveryEmbeddedCertificateRead { trust_judgement } = output {
            listed_at = Some(work.spent());
            trusted = judged_trusted(trust_judgement, &mut context);
        }
    }
    Judged {
        work_after_listing: work.spent() - listed_at.unwrap(),
        trusted,
    }
}

struct Element {
    tag: u8,
    header: usize,
    length: usize,
}

fn element_at(bytes: &[u8]) -> Element {
    let first = usize::from(bytes[1]);
    if first < 0x80 {
        return Element {
            tag: bytes[0],
            header: 2,
            length: first,
        };
    }
    let length_bytes = first & 0x7f;
    let length = bytes[2..2 + length_bytes]
        .iter()
        .fold(0usize, |length, byte| (length << 8) | usize::from(*byte));
    Element {
        tag: bytes[0],
        header: 2 + length_bytes,
        length,
    }
}

fn encoded(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut bytes = vec![tag];
    if contents.len() < 0x80 {
        bytes.push(u8::try_from(contents.len()).unwrap());
    } else {
        let significant: Vec<u8> = contents
            .len()
            .to_be_bytes()
            .into_iter()
            .skip_while(|byte| *byte == 0)
            .collect();
        bytes.push(0x80 | u8::try_from(significant.len()).unwrap());
        bytes.extend_from_slice(&significant);
    }
    bytes.extend_from_slice(contents);
    bytes
}

fn with_its_first_element_repeated(list: &[u8], copies: usize) -> Vec<u8> {
    let first = element_at(list);
    let whole = &list[..first.header + first.length];
    let mut repeated = whole.to_vec();
    for _ in 0..copies {
        repeated.extend_from_slice(whole);
    }
    repeated.extend_from_slice(&list[whole.len()..]);
    repeated
}

fn rewritten_inside(bytes: &[u8], path: &[usize], rewrite: &dyn Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let Some((&skipped, deeper)) = path.split_first() else {
        return rewrite(bytes);
    };
    let outer = element_at(bytes);
    let contents = &bytes[outer.header..outer.header + outer.length];
    let mut at = 0;
    for _ in 0..skipped {
        let sibling = element_at(&contents[at..]);
        at += sibling.header + sibling.length;
    }
    let target = element_at(&contents[at..]);
    let target_end = at + target.header + target.length;
    let rewritten = rewritten_inside(&contents[at..target_end], deeper, rewrite);
    let new_contents = [&contents[..at], &rewritten[..], &contents[target_end..]].concat();
    let mut whole = encoded(outer.tag, &new_contents);
    whole.extend_from_slice(&bytes[outer.header + outer.length..]);
    whole
}

fn with_a_certificate_repeated(executable: &[u8], copies: usize) -> Vec<u8> {
    let directory = &executable[SECURITY_DIRECTORY_AT..SECURITY_DIRECTORY_AT + 8];
    let table_at = usize::try_from(u32::from_le_bytes(directory[..4].try_into().unwrap())).unwrap();
    let signature = &executable[table_at + TABLE_HEADER_BYTES..];
    let content_info = element_at(signature);
    assert_eq!(content_info.tag, SEQUENCE);
    let content_info = &signature[..content_info.header + content_info.length];
    let repeat_in_the_list = |list: &[u8]| {
        let element = element_at(list);
        assert_eq!(element.tag, FIRST_CONTEXT);
        let contents = &list[element.header..element.header + element.length];
        encoded(
            FIRST_CONTEXT,
            &with_its_first_element_repeated(contents, copies),
        )
    };
    let rewritten = rewritten_inside(content_info, &[1, 0, 3], &repeat_in_the_list);
    let table_length = (rewritten.len() + TABLE_HEADER_BYTES).next_multiple_of(TABLE_ALIGNMENT);
    let mut repeated = executable[..table_at].to_vec();
    let table_length_written = u32::try_from(table_length).unwrap().to_le_bytes();
    repeated[SECURITY_DIRECTORY_AT + 4..SECURITY_DIRECTORY_AT + 8]
        .copy_from_slice(&table_length_written);
    repeated.extend_from_slice(&table_length_written);
    repeated.extend_from_slice(&executable[table_at + 4..table_at + TABLE_HEADER_BYTES]);
    repeated.extend_from_slice(&rewritten);
    repeated.resize(table_at + table_length, 0);
    repeated
}

const RULE_COUNTS_ABOVE_THE_LEAST_READ: [u16; 3] = [1, 50, 500];
const COPIES_BESIDE_THE_ORIGINAL: usize = 20;
const RULE_COUNTS_BOTH_PAST_THE_LEAST_READ: (u16, u16) = (100, 500);

#[test]
fn the_work_charged_for_trust_grows_with_the_trusting_rules() {
    let executable = signed_executable();
    let spent: Vec<u64> = RULE_COUNTS_ABOVE_THE_LEAST_READ
        .into_iter()
        .map(|count| work_judging(executable.clone(), count))
        .collect();
    assert!(spent[0] < spent[1] && spent[1] < spent[2], "{spent:?}");
}

#[test]
fn the_work_charged_for_trust_grows_with_a_repeated_certificate() {
    let executable = signed_executable();
    let rules = 10;
    let copies = 20;
    let once = work_judging(executable.clone(), rules);
    let repeated = work_judging(with_a_certificate_repeated(&executable, copies), rules);
    let fewest_compared_per_copy = 1 + u64::from(rules);
    let comparisons = u64::try_from(copies).unwrap()
        * fewest_compared_per_copy
        * u64::try_from(HELD_CERTIFICATE_BYTES).unwrap()
        / BYTES_READ_FOR_A_UNIT;
    assert!(
        repeated - once >= comparisons,
        "each repeated copy is compared with every held certificate and every rule: once {once}, repeated {repeated}, at least {comparisons} more"
    );
}

#[test]
fn each_certificate_read_is_charged_for_its_comparison_with_every_trusting_rule() {
    let executable = signed_executable();
    let repeated = with_a_certificate_repeated(&executable, COPIES_BESIDE_THE_ORIGINAL);
    let rules_judged_beside = |rules: u16| {
        work_judging(repeated.clone(), rules) - work_judging(executable.clone(), rules)
    };
    let (fewer_rules, more_rules) = RULE_COUNTS_BOTH_PAST_THE_LEAST_READ;
    let extra_work_for_the_copies =
        rules_judged_beside(more_rules).saturating_sub(rules_judged_beside(fewer_rules));
    let extra_rules = u64::from(more_rules - fewer_rules);
    let least_compared_for_the_copies = u64::try_from(COPIES_BESIDE_THE_ORIGINAL).unwrap()
        * extra_rules
        * u64::try_from(HELD_CERTIFICATE_BYTES).unwrap()
        / BYTES_READ_FOR_A_UNIT;
    assert!(
        extra_work_for_the_copies >= least_compared_for_the_copies,
        "each repeated copy is compared with every rule, however many: {extra_work_for_the_copies} more work for {extra_rules} more rules, at least {least_compared_for_the_copies} expected"
    );
}

#[test]
fn a_signer_out_of_date_is_judged_without_digesting_the_file_or_verifying_a_key() {
    let executable = signed_executable();
    let file_digest_work = authenticode_digested_bytes(&executable) / BYTES_DIGESTED_FOR_A_UNIT;
    let skipped_work = file_digest_work + LEAST_KEY_VERIFICATION_WORK;
    let in_date = judged_at(executable.clone(), Some(JUDGED_AT));
    assert!(in_date.trusted);
    assert!(
        in_date.work_after_listing >= file_digest_work,
        "an in-date signer digests the file: {} against {file_digest_work}",
        in_date.work_after_listing
    );
    for (moment, case) in [
        (Some(LONG_AFTER_EVERY_EXPIRY), "expired"),
        (None, "with no moment"),
    ] {
        let out_of_date = judged_at(executable.clone(), moment);
        assert!(!out_of_date.trusted, "{case}");
        assert!(
            out_of_date.work_after_listing + skipped_work <= in_date.work_after_listing,
            "{case}: judging spends {} units against {} for an in-date signer, which also digests the file ({file_digest_work}) and verifies at least one key ({LEAST_KEY_VERIFICATION_WORK})",
            out_of_date.work_after_listing,
            in_date.work_after_listing
        );
    }
}

#[test]
fn every_certificate_is_listed_for_blocking_before_any_trust_work() {
    let listing_alone = work_walking(signed_executable(), None, Some(JUDGED_AT));
    let work = WorkMeter::allowing(listing_alone + 1);
    let trust_work = WorkMeter::allowing(1);
    let mut context = context(
        Some(the_trusting_root()),
        Some(JUDGED_AT),
        trust_work.clone(),
    );
    let object = Object::held(signed_executable(), work.clone());
    let mut certificates = WINDOWS_EXECUTABLE_SIGNATURES
        .open(object, &mut context)
        .unwrap();
    let mut listed = 0;
    let trust_judgement = loop {
        match certificates.next(&mut context) {
            Ok(Some(ModuleOutput::EmbeddedCertificate(_))) => listed += 1,
            Ok(Some(ModuleOutput::EveryEmbeddedCertificateRead { trust_judgement })) => {
                break trust_judgement;
            }
            Ok(Some(_)) => {}
            Ok(None) => panic!("the listing ended before every certificate was read"),
            Err(error) => panic!("listing for blocking ran out of work after {listed}: {error}"),
        }
    };
    assert!(
        listed >= 2,
        "every embedded certificate is listed: {listed}"
    );
    assert!(
        !judged_trusted(trust_judgement, &mut context),
        "trust work past its own allowance leaves the executable untrusted"
    );
    assert!(
        trust_work.ran_out(),
        "the judgement spent the trust allowance"
    );
    assert!(
        !work.ran_out() && work.spent() <= listing_alone + 1,
        "trust work never draws on the scan's own work: {} spent beside {listing_alone} for listing",
        work.spent()
    );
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

fn judged_trusted<'o>(
    trust_judgement: Option<Box<dyn TrustJudgement<'o> + 'o>>,
    context: &mut ModuleContext,
) -> bool {
    trust_judgement.is_some_and(|judgement| {
        matches!(judgement.judged(context), Ok(TrustJudged::Trusted { .. }))
    })
}
