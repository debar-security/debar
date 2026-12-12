#![forbid(unsafe_code)]
#![no_main]

use debar_clamav_signatures::{Account, DatabaseFile, ProgramReadiness, compile};
use debar_image::{Image, ImageBuilder};

fn fuzzed(contents: &[u8]) {
    let files = [DatabaseFile {
        name: "fuzz.cbc",
        contents,
    }];
    let mut builder = ImageBuilder::new();
    let Ok(account) = compile(&files, &mut builder) else {
        return;
    };
    if let Ok(image) = builder.finish() {
        the_image_carries_what_the_account_proved(&account, &image);
    }
}

fn the_image_carries_what_the_account_proved(account: &Account, image: &[u8]) {
    let Ok(opened) = Image::open(image) else {
        return;
    };
    let Some(index) = opened.program_index() else {
        assert_eq!(account.programs.len(), 0);
        return;
    };
    for program in &account.programs {
        let indexed = index.program(program.image_program);
        assert!(indexed.is_some_and(|indexed| {
            indexed.proven_inert == (program.readiness == ProgramReadiness::Inert)
        }));
    }
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
