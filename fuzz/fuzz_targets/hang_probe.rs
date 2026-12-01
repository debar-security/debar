#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if data.first() == Some(&b'h') {
        let mut spins = 0u64;
        while std::hint::black_box(data.len()) < usize::MAX {
            spins = spins.wrapping_add(1);
            std::hint::black_box(spins);
        }
    }
});
