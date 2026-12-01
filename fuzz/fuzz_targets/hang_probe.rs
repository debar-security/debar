#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let mut spins = 0u64;
    while std::hint::black_box(data.len()) < usize::MAX {
        spins = spins.wrapping_add(1);
        std::hint::black_box(spins);
    }
});
