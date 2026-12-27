const CHARACTERS_OF_A_GROUP: usize = 4;

#[derive(Debug, Clone, Copy, Default)]
pub struct Base64Groups {
    in_a_line_that_ends_within_one: usize,
    a_longer_line_followed: bool,
}

impl Base64Groups {
    pub fn note(&mut self, line: &[u8]) {
        let characters = line
            .iter()
            .filter(|byte| !byte.is_ascii_whitespace())
            .count();
        let before = self.in_a_line_that_ends_within_one;
        self.a_longer_line_followed |= before > 0 && characters > before;
        self.in_a_line_that_ends_within_one = if characters.is_multiple_of(CHARACTERS_OF_A_GROUP) {
            0
        } else {
            characters
        };
    }

    pub const fn go_on_with_a_line_cut_anywhere(&mut self) {
        self.in_a_line_that_ends_within_one = 0;
    }

    pub const fn go_on_within_one(self) -> bool {
        self.a_longer_line_followed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn go_on_within_one(lines: &[&str]) -> bool {
        let mut groups = Base64Groups::default();
        for line in lines {
            groups.note(line.as_bytes());
        }
        groups.go_on_within_one()
    }

    #[test]
    fn only_a_short_line_among_longer_ones_breaks_a_group() {
        for whole in [
            &["QUJDREVG", "QUJD"][..],
            &["QUJDREV", "GQUJDRE", "VG"],
            &["QUJD", "QUJDREVG"],
        ] {
            assert!(!go_on_within_one(whole), "{whole:?}");
        }
        for broken in [&["QUJDREVG", "X", "QUJDREVG"][..], &["begin b", "QUJDREVG"]] {
            assert!(go_on_within_one(broken), "{broken:?}");
        }
    }
}
