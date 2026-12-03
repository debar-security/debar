#![forbid(unsafe_code)]
#![no_main]

use debar_clamav_signatures::{DatabaseFile, compile};
use debar_image::ImageBuilder;

const NAMES: [&str; 7] = [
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
    let Some(name) = usize::from(*selector)
        .checked_rem(NAMES.len())
        .and_then(|at| NAMES.get(at))
        .copied()
    else {
        return;
    };
    let files = [
        DatabaseFile { name, contents },
        DatabaseFile {
            name: "other.idb",
            contents: contents.get(contents.len() / 2..).unwrap_or_default(),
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
