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
        assert!(
            account
                .programs
                .iter()
                .all(|program| program.image_program.is_none())
        );
        return;
    };
    for program in &account.programs {
        let Some(in_image) = program.image_program else {
            assert!(matches!(
                program.readiness,
                ProgramReadiness::NotYetRunnable(_)
                    | ProgramReadiness::NeverRuns
                    | ProgramReadiness::NotObeyed
            ));
            continue;
        };
        let indexed = index.program(in_image);
        assert!(indexed.is_some_and(|indexed| {
            indexed.proven_inert == (program.readiness == ProgramReadiness::Inert)
        }));
    }
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
