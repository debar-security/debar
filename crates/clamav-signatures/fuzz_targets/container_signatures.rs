#![forbid(unsafe_code)]
#![no_main]

use debar_clamav_signatures::{DatabaseFile, compile};
use debar_image::ImageBuilder;

fn fuzzed(data: &[u8]) {
    for name in ["a.cdb", "a.zmd", "a.rmd"] {
        let files = [DatabaseFile {
            name,
            contents: data,
        }];
        let mut builder = ImageBuilder::new();
        if compile(&files, &mut builder).is_ok() {
            let _ = builder.finish();
        }
    }
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
