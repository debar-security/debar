use crate::regular_expression_syntax::ExpressionFlags;

#[expect(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Options {
    pub caseless: bool,
    pub dot_all: bool,
    pub multiline: bool,
    pub extended: bool,
    pub extended_in_classes: bool,
    pub ungreedy: bool,
    pub plain_groups_unnumbered: bool,
    pub names_may_repeat: bool,
    pub ascii_digits: bool,
    pub ascii_spaces: bool,
    pub ascii_words: bool,
    pub ascii_posix_classes: bool,
    pub ascii_posix_digits: bool,
}

impl From<ExpressionFlags> for Options {
    fn from(flags: ExpressionFlags) -> Self {
        Self {
            caseless: flags.caseless,
            dot_all: flags.dot_all,
            multiline: flags.multiline,
            extended: flags.extended,
            ungreedy: flags.ungreedy,
            ..Self::default()
        }
    }
}

impl Options {
    #[must_use]
    pub fn with(self, set: Self, mut unset: Self) -> Self {
        if unset.extended || (set.extended && !set.extended_in_classes) {
            unset.extended_in_classes = true;
        }
        let settled = |now: bool, set: bool, unset: bool| (now || set) && !unset;
        Self {
            caseless: settled(self.caseless, set.caseless, unset.caseless),
            dot_all: settled(self.dot_all, set.dot_all, unset.dot_all),
            multiline: settled(self.multiline, set.multiline, unset.multiline),
            extended: settled(self.extended, set.extended, unset.extended),
            extended_in_classes: settled(
                self.extended_in_classes,
                set.extended_in_classes,
                unset.extended_in_classes,
            ),
            ungreedy: settled(self.ungreedy, set.ungreedy, unset.ungreedy),
            plain_groups_unnumbered: settled(
                self.plain_groups_unnumbered,
                set.plain_groups_unnumbered,
                unset.plain_groups_unnumbered,
            ),
            names_may_repeat: settled(
                self.names_may_repeat,
                set.names_may_repeat,
                unset.names_may_repeat,
            ),
            ascii_digits: settled(self.ascii_digits, set.ascii_digits, unset.ascii_digits),
            ascii_spaces: settled(self.ascii_spaces, set.ascii_spaces, unset.ascii_spaces),
            ascii_words: settled(self.ascii_words, set.ascii_words, unset.ascii_words),
            ascii_posix_classes: settled(
                self.ascii_posix_classes,
                set.ascii_posix_classes,
                unset.ascii_posix_classes,
            ),
            ascii_posix_digits: settled(
                self.ascii_posix_digits,
                set.ascii_posix_digits,
                unset.ascii_posix_digits,
            ),
        }
    }
}
