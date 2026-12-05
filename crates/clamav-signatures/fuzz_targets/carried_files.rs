#![forbid(unsafe_code)]
#![no_main]

use debar_clamav_signatures::{DatabaseFile, compile};
use debar_image::ImageBuilder;

const NAME_COUNT: usize = 7;
const NAMES: [&str; NAME_COUNT] = [
    "daily.cfg",
    "local.crb",
    "local.idb",
    "local.pdb",
    "local.wdb",
    "local.gdb",
    "local.ign2",
];

fn fuzzed(data: &[u8]) {
    let Some((selector, contents)) = data.split_first() else {
        return;
    };
    let mut names = NAMES;
    names.rotate_left(usize::from(*selector) % NAME_COUNT);
    let [name, ..] = names;
    let files = [
        DatabaseFile { name, contents },
        DatabaseFile {
            name: "other.idb",
            contents: contents.split_at(contents.len() / 2).1,
        },
    ];
    let mut builder = ImageBuilder::new();
    if compile(&files, &mut builder).is_ok() {
        let _ = builder.finish();
    }
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
