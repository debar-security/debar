use super::instructions::{all_of, as_count};

const INSTRUCTIONS_FOR_A_LETTER_OF_A_WORD: u64 = 18;
const INSTRUCTIONS_FOR_A_BRACE: u64 = 65;
const INSTRUCTIONS_FOR_ANOTHER_STEP: u64 = 42;
const INSTRUCTIONS_FOR_A_GROUP_KEPT_OPEN: u64 = 600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RichTextWork {
    Read {
        letters: usize,
        braces: usize,
        other_steps: usize,
    },
    GroupKeptOpen,
}

impl RichTextWork {
    pub(super) fn instructions(self) -> u64 {
        match self {
            Self::Read {
                letters,
                braces,
                other_steps,
            } => all_of(&[
                (as_count(letters), INSTRUCTIONS_FOR_A_LETTER_OF_A_WORD),
                (as_count(braces), INSTRUCTIONS_FOR_A_BRACE),
                (as_count(other_steps), INSTRUCTIONS_FOR_ANOTHER_STEP),
            ]),
            Self::GroupKeptOpen => INSTRUCTIONS_FOR_A_GROUP_KEPT_OPEN,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::RichTextWork;

    #[test]
    fn a_letter_a_brace_and_any_other_step_are_each_charged() {
        let read = |letters, braces, other_steps| {
            RichTextWork::Read {
                letters,
                braces,
                other_steps,
            }
            .instructions()
        };
        assert_eq!(read(0, 0, 0), 0);
        assert!(read(1, 0, 0) > 0);
        assert!(read(0, 1, 0) > 0);
        assert!(read(0, 0, 1) > 0);
        assert!(RichTextWork::GroupKeptOpen.instructions() > 0);
    }
}
