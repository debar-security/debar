const CHARACTERS_OF_A_GROUP: usize = 4;

#[derive(Debug, Clone, Copy, Default)]
pub struct Base64Groups {
    in_a_line_that_ends_within_one: usize,
    a_shorter_line_followed: bool,
    lines_of_another_length_followed: bool,
}

impl Base64Groups {
    pub fn note(&mut self, line: &[u8]) {
        let characters = line
            .iter()
            .filter(|byte| !byte.is_ascii_whitespace())
            .count();
        if characters == 0 {
            return;
        }
        let before = self.in_a_line_that_ends_within_one;
        self.lines_of_another_length_followed |=
            self.a_shorter_line_followed || (before > 0 && characters > before);
        self.a_shorter_line_followed |= characters < before;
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
        self.lines_of_another_length_followed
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
    fn only_a_line_of_another_length_among_the_others_breaks_a_group() {
        for whole in [
            &["QUJDREVG", "QUJD"][..],
            &["QUJDREV", "GQUJDRE", "VG"],
            &["QUJD", "QUJDREVG"],
            &["QUJDREV", "", "GQUJDRE", ""],
        ] {
            assert!(!go_on_within_one(whole), "{whole:?}");
        }
        for broken in [
            &["QUJDREVG", "X", "QUJDREVG"][..],
            &["begin b", "QUJDREVG"],
            &["QUJDREVGaaa", "QUJDREVG", "QUJDREVG"],
        ] {
            assert!(go_on_within_one(broken), "{broken:?}");
        }
    }
}
