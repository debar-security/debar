#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use debar_platform::randomness::fill_with_random_bytes;

#[test]
fn two_draws_of_sixteen_bytes_differ() {
    let mut first = [0; 16];
    let mut second = [0; 16];

    fill_with_random_bytes(&mut first).unwrap();
    fill_with_random_bytes(&mut second).unwrap();

    assert_ne!(first, second);
}

#[test]
fn a_draw_longer_than_the_system_gives_at_once_fills_every_byte() {
    let mut drawn = vec![0; 1000];

    fill_with_random_bytes(&mut drawn).unwrap();

    for part in drawn.chunks(250) {
        assert!(part.iter().any(|byte| *byte != 0));
    }
}

#[test]
fn an_empty_draw_succeeds() {
    fill_with_random_bytes(&mut []).unwrap();
}
