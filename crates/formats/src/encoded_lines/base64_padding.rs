#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Base64Padding {
    #[default]
    NotYet,
    Seen,
    BeforeMoreData,
}

impl Base64Padding {
    pub fn note(&mut self, text: &[u8]) {
        for run in text.split_inclusive(|byte| *byte == b'=') {
            let more_data = run.iter().any(u8::is_ascii_alphanumeric);
            *self = match *self {
                Self::Seen if more_data => Self::BeforeMoreData,
                Self::NotYet if run.last() == Some(&b'=') => Self::Seen,
                unchanged => unchanged,
            };
        }
    }

    pub const fn goes_on_after_it(self) -> bool {
        matches!(self, Self::BeforeMoreData)
    }
}
