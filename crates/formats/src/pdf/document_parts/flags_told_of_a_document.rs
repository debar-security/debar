#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use super::changes_of_programs::encrypted_document;
use super::words_a_program_reads::{
    COMPARED, DECRYPTABLE, ENCRYPTED, Told, Written, pdf, read_changing, read_for, seen, stream,
    stream_of_length,
};
use crate::context::{HookPoints, ScannedFor};
use crate::document_at_a_hook_point::DocumentPhase::{
    BeforeItsObjectsAreFound, ItsObjectsAreFound,
};
use crate::facts::Fact;
use crate::limits::{Limit, Reached};

const CROSS_REFERENCE_NOT_FOUND: u32 = 1 << 2;
const ASCII_DATA_DAMAGED: u32 = 1 << 8;
const FILTERS_MANY: u32 = 1 << 14;
const LENGTH_TOO_SHORT: u32 = 1 << 16;

fn told_at_the_end(document: &[u8]) -> u32 {
    seen(document).ended.0
}

#[test]
fn an_encryption_a_program_took_away_and_nothing_opened_is_named() {
    let encrypted = Written {
        trailer: b"<< /Root 1 0 R /Encrypt 9 0 R >>",
        ..Written::default()
    }
    .with(&[&stream("", b"ciphertext")]);
    for scanned_for in [COMPARED, ScannedFor::NativeMode] {
        let read = |change: fn(u32) -> u32| {
            read_for(
                scanned_for,
                &encrypted,
                HookPoints::Given,
                &mut |phase, document| {
                    if phase == BeforeItsObjectsAreFound {
                        document.set_flags(change(document.flags()));
                    }
                    Told::GoOn
                },
            )
        };
        let is_told = |facts: &[Fact]| {
            facts
                .iter()
                .any(|fact| matches!(fact, Fact::Encrypted { .. }))
        };
        assert!(is_told(&read(|flags| flags).facts));
        let taken_away = read(|flags| flags & !ENCRYPTED);
        assert!(!is_told(&taken_away.facts));
        assert!(
            taken_away
                .named
                .contains(&Reached::Silently(Limit::DamagedStructure))
        );
    }
}

#[test]
fn a_document_opened_with_no_password_is_told_as_decryptable() {
    let found = seen(&encrypted_document()).found.0;
    assert_eq!(
        found & (ENCRYPTED | DECRYPTABLE),
        ENCRYPTED | DECRYPTABLE,
        "{found:#x}"
    );
}

#[test]
fn a_cross_reference_not_found_is_told_once_before_the_objects() {
    let document = Written {
        start_of_the_table: Some(b"99999"),
        ..Written::default()
    }
    .with(&[&stream("", b"plain")]);
    let read = read_changing(&document, |phase, document| {
        if phase == BeforeItsObjectsAreFound {
            assert_eq!(document.flags(), CROSS_REFERENCE_NOT_FOUND);
            document.set_flags(0);
        }
    });
    let (_, (flags, _)) = read
        .points
        .iter()
        .find(|(phase, _)| *phase == ItsObjectsAreFound)
        .unwrap();
    assert_eq!(*flags, 0);
}

#[test]
fn a_cross_reference_may_be_a_stream() {
    for (object, flags) in [
        (&b"<< /Type /XRef /Length 0 >>"[..], 0),
        (b"<< /Type /Else /Length 0 >>", CROSS_REFERENCE_NOT_FOUND),
    ] {
        let document = Written {
            start_of_the_table: Some(b"9"),
            ..Written::default()
        }
        .with(&[object]);
        assert_eq!(seen(&document).found.0, flags);
    }
}

#[test]
fn damaged_ascii_data_of_an_image_is_not_told() {
    let damaged = |dictionary: &str| {
        let filters = format!("{dictionary} /Filter [/ASCIIHexDecode /DCTDecode]");
        told_at_the_end(&pdf(&[&stream(&filters, b"41zz41>")])) & ASCII_DATA_DAMAGED
    };
    assert_eq!(damaged(""), ASCII_DATA_DAMAGED);
    assert_eq!(damaged("/Subtype /Image"), 0);
}

#[test]
fn a_stated_length_may_fall_twenty_bytes_short() {
    let data = [b'x'; 100];
    let data_and_the_line_after_it = data.len() + 1;
    let told = |short_by: usize| {
        let stated = data_and_the_line_after_it - short_by;
        told_at_the_end(&pdf(&[&stream_of_length("", &data, stated)])) & LENGTH_TOO_SHORT
    };
    assert_eq!(told(20), 0);
    assert_eq!(told(21), LENGTH_TOO_SHORT);
}

#[test]
fn three_names_of_filters_are_many() {
    let told = |filters: &str| {
        told_at_the_end(&pdf(&[&stream(&format!("/Filter {filters}"), b"data")])) & FILTERS_MANY
    };
    assert_eq!(told("/FlateDecode"), 0);
    assert_eq!(told("/DCTDecode"), FILTERS_MANY);
}
