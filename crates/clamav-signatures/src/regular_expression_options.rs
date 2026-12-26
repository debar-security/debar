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
    pub names_may_repeat: bool,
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
            names_may_repeat: settled(
                self.names_may_repeat,
                set.names_may_repeat,
                unset.names_may_repeat,
            ),
        }
    }
}
