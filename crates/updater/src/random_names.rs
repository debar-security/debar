use std::fmt::Write as _;

use debar_platform::randomness::fill_with_random_bytes;

use crate::update_error::UpdateError;

const RANDOM_NAME_BYTES: usize = 8;
const DIGITS_PER_BYTE: usize = 2;
pub(crate) const RANDOM_NAME_DIGITS: usize = RANDOM_NAME_BYTES.saturating_mul(DIGITS_PER_BYTE);

pub(crate) fn random_name(prefix: &str) -> Result<String, UpdateError> {
    let mut random = [0u8; RANDOM_NAME_BYTES];
    fill_with_random_bytes(&mut random).map_err(UpdateError::Randomness)?;
    Ok(random.iter().fold(prefix.to_owned(), |mut name, byte| {
        let _ = write!(name, "{byte:02x}");
        name
    }))
}

pub(crate) fn is_a_random_name(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(|random| {
        random.len() == RANDOM_NAME_DIGITS
            && random
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_random_name_is_its_prefix_and_sixteen_lowercase_hexadecimal_digits() {
        let made = random_name(".prefix-").unwrap();
        assert!(is_a_random_name(&made, ".prefix-"), "{made}");
        assert!(is_a_random_name(".prefix-0123456789abcdef", ".prefix-"));
        for not_one in [
            ".prefix-notes",
            ".prefix-0123456789ABCDEF",
            ".prefix-0123456789abcde",
            ".prefix-0123456789abcdef0",
            ".other-0123456789abcdef",
            "prefix-0123456789abcdef",
        ] {
            assert!(!is_a_random_name(not_one, ".prefix-"), "{not_one}");
        }
    }
}
