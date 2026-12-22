#![forbid(unsafe_code)]

use xtask::github::percent_encoded;

#[test]
fn a_label_name_is_encoded_so_every_character_outside_the_unreserved_set_is_escaped() {
    assert_eq!(
        percent_encoded("goal: At least 2x the reference's speed"),
        "goal%3A%20At%20least%202x%20the%20reference%27s%20speed"
    );
    assert_eq!(percent_encoded("review: passed"), "review%3A%20passed");
    assert_eq!(percent_encoded("a-b_c.d~e"), "a-b_c.d~e");
}

#[test]
fn a_label_name_with_a_comma_or_a_slash_is_escaped() {
    assert_eq!(percent_encoded("a,b/c"), "a%2Cb%2Fc");
}

#[test]
fn non_ascii_text_is_escaped_byte_by_byte() {
    assert_eq!(percent_encoded("é"), "%C3%A9");
}
