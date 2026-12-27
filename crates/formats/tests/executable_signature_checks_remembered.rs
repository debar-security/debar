#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "modules/signature_judged_alone.rs"]
mod signature_judged_alone;

use std::alloc::System;

use cap::Cap;
use debar_formats::{SignatureTrust, TrustMemory};
use debar_image::SecondsSinceTheEpoch;
use debar_matching::{CertificateUses, TrustingRule, WorkMeter};
use signature_judged_alone::{Judged, judged_in_a_scan, trust_through};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const SIGNED_WITH_TRUST: &[u8] =
    include_bytes!("../../../fuzz/seeds/executable_signatures/trusted_through_a_rule");
const SEED_SETTINGS: usize = 2;
const SIGNATURE_BYTES: usize = 128;
const SIGNATURE_HEADER: [u8; 3] = [0x04, 0x81, 0x80];
const DISTINCT_SIGNATURES: usize = 3_000;
const MEMORY_THEY_OUTGROW: u64 = 64 * 1024;
const BYTES_OF_A_TREE_NODE_BEGUN: usize = 1024;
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

fn signed() -> Vec<u8> {
    SIGNED_WITH_TRUST[SEED_SETTINGS..].to_vec()
}

fn signed_by_no_key(number: usize) -> Vec<u8> {
    let mut executable = signed();
    let signature_at = executable
        .windows(SIGNATURE_HEADER.len())
        .rposition(|window| window == SIGNATURE_HEADER)
        .unwrap()
        + SIGNATURE_HEADER.len();
    executable[signature_at] = 0x01;
    executable[signature_at + SIGNATURE_BYTES - 8..signature_at + SIGNATURE_BYTES]
        .copy_from_slice(&number.to_be_bytes());
    executable
}

fn trust_of_a_scan(memory: Option<u64>, work: &WorkMeter) -> SignatureTrust {
    trust_through(
        vec![TrustingRule {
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
        }],
        work,
        TrustMemory::bounded_by(memory),
    )
}

fn judged(executable: Vec<u8>, trust: &SignatureTrust) -> Judged {
    judged_in_a_scan(executable, trust, &WorkMeter::unlimited()).unwrap()
}

fn least_memory_to_judge_alone() -> u64 {
    let fits = |bytes: u64| {
        judged(
            signed(),
            &trust_of_a_scan(Some(bytes), &WorkMeter::unlimited()),
        )
        .trusted
    };
    let (mut too_little, mut enough) = (0, MEMORY_THEY_OUTGROW);
    while too_little + 1 < enough {
        let between = u64::midpoint(too_little, enough);
        if fits(between) {
            enough = between;
        } else {
            too_little = between;
        }
    }
    enough
}

#[test]
fn a_signature_is_worked_through_once_in_a_scan_and_answered_alike_each_time() {
    let work = WorkMeter::unlimited();
    let trust = trust_of_a_scan(None, &work);
    let units_to_judge = |executable: Vec<u8>, trusted: bool| {
        let before = work.spent();
        assert_eq!(judged(executable, &trust).trusted, trusted);
        work.spent() - before
    };
    let first = units_to_judge(signed(), true);
    let again = units_to_judge(signed(), true);
    assert!(2 * again < first, "{first} units, then {again}");
    let another = units_to_judge(signed_by_no_key(1), false);
    let another_again = units_to_judge(signed_by_no_key(1), false);
    assert!(
        again < another && another_again < another,
        "a signature by no key costs {another} units, then {another_again}"
    );
    units_to_judge(signed(), true);
}

#[test]
fn a_check_the_trust_work_cut_short_is_not_remembered() {
    let judged_under = |units: Option<u64>, memory: &TrustMemory| {
        let work = units.map_or_else(WorkMeter::unlimited, WorkMeter::allowing);
        let trust = SignatureTrust {
            memory: memory.clone(),
            ..trust_of_a_scan(None, &work)
        };
        (judged(signed(), &trust).trusted, work.spent())
    };
    let (_, whole) = judged_under(None, &TrustMemory::bounded_by(None));
    for units in (0..whole).step_by(97) {
        let memory = TrustMemory::bounded_by(None);
        assert!(!judged_under(Some(units), &memory).0, "{units} units");
        assert!(
            judged_under(None, &memory).0,
            "after a judgement cut short at {units} units"
        );
    }
}

#[test]
fn what_a_scan_remembers_of_its_signatures_stays_within_the_memory_for_trust() {
    let trust = trust_of_a_scan(Some(MEMORY_THEY_OUTGROW), &WorkMeter::unlimited());
    let held_before = ALLOCATOR.allocated();
    let mut most_remembered = 0;
    for number in 0..DISTINCT_SIGNATURES {
        let judged = judged(signed_by_no_key(number), &trust);
        assert!(!judged.trusted && !judged.named_the_trust_memory);
        let remembered = trust.memory.held();
        let held = ALLOCATOR.allocated().saturating_sub(held_before);
        assert!(
            held <= usize::try_from(remembered).unwrap() + BYTES_OF_A_TREE_NODE_BEGUN,
            "{held} bytes are held after {number} signatures, {remembered} of them counted"
        );
        most_remembered = most_remembered.max(remembered);
    }
    assert!(
        (MEMORY_THEY_OUTGROW / 2..=MEMORY_THEY_OUTGROW).contains(&most_remembered),
        "{most_remembered}"
    );
}

#[test]
fn what_a_scan_remembers_never_takes_the_room_a_judgement_needs() {
    let trust = trust_of_a_scan(Some(least_memory_to_judge_alone()), &WorkMeter::unlimited());
    for number in 0..100 {
        let of_no_key = judged(signed_by_no_key(number), &trust);
        assert!(!of_no_key.trusted && !of_no_key.named_the_trust_memory);
        let trusted = judged(signed(), &trust);
        assert!(
            trusted.trusted && !trusted.named_the_trust_memory,
            "after {number} signatures"
        );
    }
}
