#![forbid(unsafe_code)]
#![no_main]

use debar_clamav_update_rules::version_answer;

fn fuzzed(data: &[u8]) {
    let _ = version_answer(data);
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
