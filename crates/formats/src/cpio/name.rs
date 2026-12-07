pub const LONGEST_NAME_READ: u64 = 513;
const TRAILER_NAME: &[u8] = b"TRAILER!!!";
const REPLACEMENT: u8 = b'_';

pub fn cleaned(read: &[u8]) -> Vec<u8> {
    let without_last = read.split_last().map_or(&[][..], |(_, rest)| rest);
    let text_length = without_last
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(without_last.len());
    without_last
        .iter()
        .take(text_length)
        .map(|byte| {
            if byte.is_ascii() && !matches!(byte, b'%' | b'\\' | b'\t' | b'\n' | b'\r') {
                *byte
            } else {
                REPLACEMENT
            }
        })
        .collect()
}

pub fn is_the_trailer(name: &[u8]) -> bool {
    name == TRAILER_NAME
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_byte_read_is_never_part_of_the_name() {
        assert_eq!(cleaned(b"a.txt\0"), b"a.txt");
        assert_eq!(cleaned(b"abcd"), b"abc");
        assert_eq!(cleaned(b"a"), b"");
    }

    #[test]
    fn a_zero_byte_ends_the_name() {
        assert_eq!(cleaned(b"emb\0edded\0"), b"emb");
    }

    #[test]
    fn bytes_outside_plain_ascii_and_a_few_separators_become_underscores() {
        assert_eq!(
            cleaned("a%b\\c\td\ne\rf\u{e9}g\0".as_bytes()),
            b"a_b_c_d_e_f__g"
        );
        assert_eq!(cleaned(b"dir/file\0"), b"dir/file");
    }

    #[test]
    fn only_the_exact_trailer_name_is_the_trailer() {
        assert!(is_the_trailer(b"TRAILER!!!"));
        assert!(!is_the_trailer(b"trailer!!!"));
        assert!(!is_the_trailer(b"TRAILER!!!x"));
        assert!(!is_the_trailer(b"TRAILER!!"));
    }
}
