use std::fmt;

pub(crate) const DETACHED_SIGNATURE_SUFFIX: &str = ".cvd.sign";
pub const LONGEST_DETACHED_SIGNATURE_FILE: u64 = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetachedSignatureFile<'a> {
    contents: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetachedSignatureFileTooLong {
    pub file: String,
}

impl fmt::Display for DetachedSignatureFileTooLong {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} is larger than the {LONGEST_DETACHED_SIGNATURE_FILE} bytes it may hold",
            self.file
        )
    }
}

impl std::error::Error for DetachedSignatureFileTooLong {}

impl<'a> DetachedSignatureFile<'a> {
    pub fn new(name: &str, contents: &'a [u8]) -> Result<Self, DetachedSignatureFileTooLong> {
        let within = u64::try_from(contents.len())
            .is_ok_and(|bytes| bytes <= LONGEST_DETACHED_SIGNATURE_FILE);
        if within {
            Ok(Self { contents })
        } else {
            Err(DetachedSignatureFileTooLong {
                file: name.to_owned(),
            })
        }
    }

    pub(crate) const fn contents(&self) -> &'a [u8] {
        self.contents
    }
}

#[must_use]
pub fn is_a_detached_signature_file(file_name: &str) -> bool {
    file_name.ends_with(DETACHED_SIGNATURE_SUFFIX)
}
