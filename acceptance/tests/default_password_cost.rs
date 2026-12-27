#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/default_password_document.rs"]
#[allow(dead_code, reason = "the cost needs only some of the documents")]
mod default_password_document;
mod instructions_a_unit;

use acceptance::THE_PROCESSOR_HASHES_BY_ITSELF_UNDER_THE_COUNTER;
use default_password_document::{
    Information, KEY_OF_ANOTHER_PASSWORD, default_password_document, document, package,
    protected_document,
};
use instructions_a_unit::{Shape, assert_a_unit_costs_what_it_stands_for};

const FILE_TYPES: &str = "0:0:d0cf11e0a1b11ae1:OLE2:CL_TYPE_ANY:CL_TYPE_MSOLE2\n";
const KEYS_TRIED: u8 = 8;
const LEAST_SHARE: f64 = if THE_PROCESSOR_HASHES_BY_ITSELF_UNDER_THE_COUNTER {
    0.1
} else {
    0.5
};
const LEAST_SHARE_OF_BYTES_READ_OFTEN: f64 = 1.0 / 5.0;

fn text(length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of a package\n").into_bytes())
        .take(length)
        .collect()
}

fn padded(salt_size: u32) -> Vec<u8> {
    let salted = Information {
        salt_size,
        ..Information::default()
    };
    protected_document(&salted, &package(&text(5000)), &[])
}

fn in_storages(information: &dyn Fn(u8) -> Vec<u8>) -> Vec<u8> {
    let held = package(&text(5000));
    let streams: Vec<(String, Vec<u8>)> = (0..KEYS_TRIED)
        .flat_map(|number| {
            [
                (format!("Held{number}/EncryptionInfo"), information(number)),
                (format!("Held{number}/EncryptedPackage"), held.clone()),
            ]
        })
        .collect();
    let streams: Vec<(&str, &[u8])> = streams
        .iter()
        .map(|(name, contents)| (name.as_str(), contents.as_slice()))
        .collect();
    document(&streams)
}

#[test]
fn a_unit_costs_what_it_stands_for_on_a_document_the_default_password_opens() {
    let not_tried = Information {
        reserved: 1,
        ..Information::default()
    };
    let information = not_tried.bytes();
    let small = text(5000);
    let large = text(3_000_000);
    let stored = |contents: &[u8]| document(&[("Information", &information), ("Text", contents)]);
    let information_of_its_own = |number: u8| {
        let salted = Information {
            salt: [number; 16],
            ..Information::default()
        };
        salted.bytes()
    };
    let another = Information {
        key: KEY_OF_ANOTHER_PASSWORD,
        ..Information::default()
    };
    assert_a_unit_costs_what_it_stands_for(
        "default-password-cost",
        FILE_TYPES,
        &[
            Shape {
                named: "the rounds of the password",
                document: protected_document(&another, &small, &[]),
                the_same_objects_stored: stored(&small),
                least_share_of_what_a_unit_stands_for: LEAST_SHARE,
            },
            Shape {
                named: "a long salt",
                document: padded(16_000_000),
                the_same_objects_stored: padded(16),
                least_share_of_what_a_unit_stands_for: LEAST_SHARE,
            },
            Shape {
                named: "as many keys as are tried",
                document: in_storages(&information_of_its_own),
                the_same_objects_stored: in_storages(&|_| not_tried.bytes()),
                least_share_of_what_a_unit_stands_for: LEAST_SHARE,
            },
            Shape {
                named: "a large package read both ways",
                document: default_password_document(&package(&large), &[]),
                the_same_objects_stored: document(&[
                    ("Information", &information),
                    ("Text", &large),
                    ("Ciphered", &package(&large)),
                ]),
                least_share_of_what_a_unit_stands_for: LEAST_SHARE_OF_BYTES_READ_OFTEN,
            },
        ],
    );
}
