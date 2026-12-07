#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::rc::Rc;

use debar_formats::{
    ContextOfTheObject, FormatModule, ModuleContext, Object, ProducedBytesHeld, Room,
    SignatureTrust, WINDOWS_EXECUTABLE_SIGNATURES,
};
use debar_image::{ObjectKind, SecondsSinceTheEpoch};
use debar_matching::{CertificateUses, TrustingRule, TrustingRules, WorkMeter};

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

fn signed_executable() -> Vec<u8> {
    SIGNED_WITH_TRUST[SEED_SETTINGS..].to_vec()
}

fn rules(count: u8) -> TrustingRules {
    TrustingRules::listed_newest_first(
        (0..count)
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

fn context(rules: TrustingRules) -> ModuleContext<'static> {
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
            found_inside_another: false,
            facts_wanted: false,
            current_kind: ObjectKind::WindowsExecutable,
            text_normalised_in_pieces_of: None,
        },
        None,
        WorkMeter::unlimited(),
        &ProducedBytesHeld::default(),
    )
    .with_signature_trust(Some(SignatureTrust {
        rules: Rc::new(rules),
        moment: Some(JUDGED_AT),
    }))
}

fn work_judging(executable: Vec<u8>, rule_count: u8) -> u64 {
    let work = WorkMeter::unlimited();
    let mut context = context(rules(rule_count));
    let object = Object::held(executable, work.clone());
    let mut certificates = WINDOWS_EXECUTABLE_SIGNATURES
        .open(object, &mut context)
        .unwrap();
    while certificates.next(&mut context).unwrap().is_some() {}
    work.spent()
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

#[test]
fn the_work_charged_for_trust_grows_with_the_trusting_rules() {
    let executable = signed_executable();
    let spent: Vec<u64> = [1, 10, 100]
        .into_iter()
        .map(|count| work_judging(executable.clone(), count))
        .collect();
    assert!(spent[0] < spent[1] && spent[1] < spent[2], "{spent:?}");
}

#[test]
fn the_work_charged_for_trust_grows_with_a_repeated_certificate() {
    let executable = signed_executable();
    let once = work_judging(executable.clone(), 10);
    let repeated = work_judging(with_a_certificate_repeated(&executable, 20), 10);
    assert!(once < repeated, "{once} {repeated}");
}
