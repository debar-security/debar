#![forbid(unsafe_code)]
#![no_main]

use debar_clamav_signatures::{Account, DatabaseFile, FileAccount, LineOutcome, compile};
use debar_image::ImageBuilder;

fn fuzzed(data: &[u8]) {
    let account = account_of(data);
    for document in &account.files {
        agrees_with_what_is_named(document, &account);
    }
}

#[expect(clippy::expect_used)]
fn account_of(data: &[u8]) -> Account {
    let files = [DatabaseFile {
        name: "fuzzed.ioc",
        contents: data,
    }];
    compile(&files, &mut ImageBuilder::new()).expect("no document refuses the others")
}

fn agrees_with_what_is_named(document: &FileAccount, account: &Account) {
    let not_read = document.count(LineOutcome::NotYetCompiled) > 0;
    assert_eq!(
        document.count(LineOutcome::PastDamage) > 0,
        !account.damaged.is_empty(),
        "what is not read is named"
    );
    assert_eq!(
        document.count(LineOutcome::Compiled) == 0,
        not_read || !account.without_a_hash.is_empty(),
        "a document that detects nothing is named"
    );
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
