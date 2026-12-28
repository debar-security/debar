use super::instructions::{all_of, as_count};

const INSTRUCTIONS_FOR_A_LETTER_OF_A_WORD: u64 = 10;
const INSTRUCTIONS_FOR_A_BRACE: u64 = 90;
const INSTRUCTIONS_FOR_ANOTHER_STEP: u64 = 110;
const INSTRUCTIONS_FOR_A_BYTE_OF_OBJECT_DATA: u64 = 8;
const INSTRUCTIONS_FOR_AN_OBJECT_ENDED: u64 = 600;
const INSTRUCTIONS_FOR_A_GROUP_KEPT_OPEN: u64 = 600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RichTextWork {
    Read {
        letters: usize,
        braces: usize,
        other_steps: usize,
    },
    GroupKeptOpen,
    ObjectData {
        bytes: usize,
    },
    ObjectEnded,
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
            Self::ObjectData { bytes } => {
                all_of(&[(as_count(bytes), INSTRUCTIONS_FOR_A_BYTE_OF_OBJECT_DATA)])
            }
            Self::ObjectEnded => INSTRUCTIONS_FOR_AN_OBJECT_ENDED,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::RichTextWork;

    #[test]
    fn each_step_of_reading_a_document_and_its_objects_is_charged() {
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
        assert!(RichTextWork::ObjectData { bytes: 1 }.instructions() > 0);
        assert!(RichTextWork::ObjectEnded.instructions() > 0);
    }
}
